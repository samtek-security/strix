"""Tests for the scan-wide budget-stop signal on the agent coordinator."""

from __future__ import annotations

import asyncio
import contextlib
import json
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock

import pytest
from agents import RunConfig
from agents.exceptions import MaxTurnsExceeded
from agents.items import MessageOutputItem
from agents.memory import SQLiteSession
from agents.run_config import CallModelData, ModelInputData
from agents.tool_context import ToolContext
from openai.types.responses import ResponseOutputMessage, ResponseOutputRefusal, ResponseOutputText

from strix.core import execution, runner
from strix.core.agents import AgentCoordinator, WaitKind
from strix.core.execution import (
    _notify_root_on_budget_reserve,
    notify_parent_on_terminal,
)
from strix.core.interception import AuditUnavailableError, InterceptionDecision, InterceptionRule
from strix.core.runner import _budget_stop_exit_reason
from strix.core.sessions import seed_initial_input
from strix.tools.agents_graph.tools import agent_finish, stop_agent
from strix.tools.finish import tool as finish_tool
from strix.tools.finish.tool import finish_scan


_NO_STREAM_EVENTS: list[Any] = []


class _StructuredRefusalStream:
    def __init__(self, refusal: str) -> None:
        self.run_loop_exception: BaseException | None = None
        self.new_items = [
            MessageOutputItem(
                agent=MagicMock(),
                raw_item=ResponseOutputMessage(
                    id="msg-refusal",
                    content=[ResponseOutputRefusal(type="refusal", refusal=refusal)],
                    role="assistant",
                    status="completed",
                    type="message",
                ),
            )
        ]

    async def stream_events(self) -> Any:
        for event in _NO_STREAM_EVENTS:
            yield event

    def cancel(self, mode: str = "immediate") -> None:  # noqa: ARG002
        return


async def _call_finish_scan(
    coordinator: AgentCoordinator, agent_id: str, parent_id: str | None
) -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": agent_id, "parent_id": parent_id},
        tool_name="finish_scan",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    fields = ("executive_summary", "methodology", "technical_analysis", "recommendations")
    result: str = await finish_scan.on_invoke_tool(ctx, json.dumps(dict.fromkeys(fields, "x")))
    parsed: dict[str, Any] = json.loads(result)
    return parsed


async def _call_agent_finish(
    coordinator: AgentCoordinator,
    agent_id: str,
    parent_id: str | None,
    *,
    report_to_parent: bool,
) -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": agent_id, "parent_id": parent_id},
        tool_name="agent_finish",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    result: str = await agent_finish.on_invoke_tool(
        ctx,
        json.dumps({"result_summary": "done", "report_to_parent": report_to_parent}),
    )
    parsed: dict[str, Any] = json.loads(result)
    return parsed


async def _call_stop_agent(
    coordinator: AgentCoordinator, agent_id: str, target_agent_id: str
) -> dict[str, Any]:
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": agent_id},
        tool_name="stop_agent",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    result: str = await stop_agent.on_invoke_tool(
        ctx, json.dumps({"target_agent_id": target_agent_id})
    )
    parsed: dict[str, Any] = json.loads(result)
    return parsed


@pytest.mark.asyncio
async def test_reserve_stop_notifies_root_once(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child-a", "recon", parent_id="root")
    await coordinator.register("child-b", "recon", parent_id="root")

    sent: list[tuple[str, dict[str, Any]]] = []

    async def _record(target_agent_id: str, message: dict[str, Any]) -> bool:
        sent.append((target_agent_id, message))
        return True

    monkeypatch.setattr(coordinator, "send", _record)

    await _notify_root_on_budget_reserve(coordinator)
    await _notify_root_on_budget_reserve(coordinator)

    assert len(sent) == 1
    target, message = sent[0]
    assert target == "root"
    assert message["type"] == "budget_reserve_stop"
    assert "finish_scan" in str(message["content"])


@pytest.mark.asyncio
async def test_reserve_notice_names_the_root_finish_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator = AgentCoordinator()
    coordinator.root_finish_tool = "finish_pr_review"
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child-a", "recon", parent_id="root")

    sent: list[dict[str, Any]] = []

    async def _record(_target_agent_id: str, message: dict[str, Any]) -> bool:
        sent.append(message)
        return True

    monkeypatch.setattr(coordinator, "send", _record)

    await _notify_root_on_budget_reserve(coordinator)

    assert "call finish_pr_review" in str(sent[0]["content"])
    assert "finish_scan" not in str(sent[0]["content"])


@pytest.mark.asyncio
async def test_concurrent_reserve_claims_yield_single_root() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    for i in range(12):
        await coordinator.register(f"child-{i}", "recon", parent_id="root")

    results = await asyncio.gather(*(coordinator.claim_reserve_notification() for _ in range(12)))

    assert results.count("root") == 1
    assert all(r is None for r in results if r != "root")


@pytest.mark.asyncio
async def test_claim_reserve_sets_flag_and_wakes_parked_agents() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")

    flag_before = coordinator.reserve_stopped
    assert flag_before is False
    waiter = asyncio.create_task(coordinator.wait_for_message("child"))
    await asyncio.sleep(0)
    assert not waiter.done()

    await coordinator.claim_reserve_notification()

    flag_after = coordinator.reserve_stopped
    assert flag_after is True
    await asyncio.wait_for(waiter, timeout=1.0)


@pytest.mark.asyncio
async def test_finish_scan_bypasses_active_agent_guard_after_reserve() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.set_status("child", "running")

    blocked = await _call_finish_scan(coordinator, "root", None)
    assert blocked["scan_completed"] is False
    assert blocked["active_agents"]

    await coordinator.claim_reserve_notification()

    finished = await _call_finish_scan(coordinator, "root", None)
    assert finished["scan_completed"] is True
    assert coordinator.statuses["root"] == "completed"


@pytest.mark.asyncio
async def test_finish_scan_gate_ignores_sub_agent_caller() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.set_status("child", "running")

    result = await _call_finish_scan(coordinator, "child", "root")
    assert "active_agents" not in result
    assert result["success"] is False
    assert "root" in result["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "context",
    [
        {"agent_id": "root", "parent_id": None},
        {"coordinator": "coord", "agent_id": None, "parent_id": None},
        {"coordinator": "coord", "agent_id": 7, "parent_id": None},
        {"coordinator": "coord", "agent_id": "ghost", "parent_id": None},
        {"coordinator": "coord", "agent_id": "child", "parent_id": None},
    ],
    ids=["no-coordinator", "no-agent-id", "non-string-agent-id", "unregistered", "not-a-root"],
)
async def test_finish_scan_refuses_a_root_it_cannot_mark_completed(
    context: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unless the caller is a root its coordinator knows, the children go unchecked and the
    # root's status stays running, so reporting success would be a false finish (recon#3753).
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.set_status("child", "running")
    if context.get("coordinator") == "coord":
        context = {**context, "coordinator": coordinator}
    persisted = MagicMock()
    monkeypatch.setattr(finish_tool, "_do_finish", persisted)
    ctx = ToolContext(
        context=context, tool_name="finish_scan", tool_call_id="call-1", tool_arguments="{}"
    )
    fields = ("executive_summary", "methodology", "technical_analysis", "recommendations")
    result = json.loads(
        await finish_scan.on_invoke_tool(ctx, json.dumps(dict.fromkeys(fields, "x")))
    )

    assert result["success"] is False
    assert result["scan_completed"] is False
    assert "coordinator" in result["error"]
    persisted.assert_not_called()
    assert coordinator.statuses["root"] != "completed"


@pytest.mark.asyncio
async def test_reserve_stop_notify_noop_without_root(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("child", "recon", parent_id="missing")

    sent: list[tuple[str, dict[str, Any]]] = []

    async def _record(target_agent_id: str, message: dict[str, Any]) -> bool:
        sent.append((target_agent_id, message))
        return True

    monkeypatch.setattr(coordinator, "send", _record)
    await _notify_root_on_budget_reserve(coordinator)

    assert sent == []


@pytest.mark.asyncio
async def test_snapshot_round_trip_preserves_stop_flags() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.trigger_budget_stop()
    await coordinator.claim_reserve_notification()

    snap = await coordinator.snapshot()
    assert snap["budget_stopped"] is True
    assert snap["reserve_stopped"] is True

    restored = AgentCoordinator()
    await restored.restore(snap)
    assert restored.budget_stopped is True
    assert restored.reserve_stopped is True


@pytest.mark.asyncio
async def test_legacy_snapshot_without_stop_flags_defaults_to_false() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    snap = await coordinator.snapshot()
    del snap["budget_stopped"]
    del snap["reserve_stopped"]

    restored = AgentCoordinator()
    await restored.restore(snap)
    assert restored.budget_stopped is False
    assert restored.reserve_stopped is False


@pytest.mark.asyncio
async def test_randomized_reserve_claim_race_many_interleavings() -> None:
    for seed in range(25):
        coordinator = AgentCoordinator()
        await coordinator.register("root", "strix", parent_id=None)
        child_ids = [f"child-{i}" for i in range(8)]
        for child_id in child_ids:
            await coordinator.register(child_id, "recon", parent_id="root")

        waiters = [asyncio.create_task(coordinator.wait_for_message(cid)) for cid in child_ids]
        await asyncio.sleep(0)

        async def _claim(delay: float, coord: AgentCoordinator = coordinator) -> str | None:
            await asyncio.sleep(delay)
            return await coord.claim_reserve_notification()

        delays = [((seed * 31 + i * 17) % 50) / 10_000 for i in range(len(child_ids))]
        results = await asyncio.gather(*(_claim(delay) for delay in delays))

        assert results.count("root") == 1, f"seed {seed}: expected exactly one winner"
        await asyncio.wait_for(asyncio.gather(*waiters), timeout=1.0)
        assert coordinator.reserve_stopped is True


@pytest.mark.asyncio
async def test_reserve_claim_never_loses_root_wake() -> None:
    for _ in range(10):
        coordinator = AgentCoordinator()
        await coordinator.register("root", "strix", parent_id=None)
        await coordinator.register("child", "recon", parent_id="root")

        root_waiter = asyncio.create_task(coordinator.wait_for_message("root"))
        await asyncio.sleep(0)
        assert not root_waiter.done()

        await coordinator.claim_reserve_notification()
        await asyncio.sleep(0)

        async with coordinator._lock:
            coordinator.pending_counts["root"] = 1
            coordinator.runtimes["root"].wake.set()

        await asyncio.wait_for(root_waiter, timeout=1.0)


@pytest.mark.asyncio
async def test_budget_stop_takes_precedence_over_reserve_for_all_roles() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.claim_reserve_notification()
    await coordinator.trigger_budget_stop()

    await asyncio.wait_for(coordinator.wait_for_message("root"), timeout=1.0)
    await asyncio.wait_for(coordinator.wait_for_message("child"), timeout=1.0)
    assert coordinator.budget_stopped is True
    assert coordinator.reserve_stopped is True


@pytest.mark.asyncio
async def test_root_not_released_by_reserve_alone() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")

    await coordinator.claim_reserve_notification()

    root_waiter = asyncio.create_task(coordinator.wait_for_message("root"))
    await asyncio.sleep(0.02)
    assert not root_waiter.done()

    root_waiter.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await root_waiter


@pytest.mark.asyncio
async def test_snapshot_during_concurrent_claims_is_consistent() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    for i in range(6):
        await coordinator.register(f"child-{i}", "recon", parent_id="root")

    claims = [asyncio.create_task(coordinator.claim_reserve_notification()) for _ in range(6)]
    snap = await coordinator.snapshot()
    await asyncio.gather(*claims)

    assert isinstance(snap["reserve_stopped"], bool)
    final_snap = await coordinator.snapshot()
    assert final_snap["reserve_stopped"] is True

    restored = AgentCoordinator()
    await restored.restore(final_snap)
    assert restored.reserve_stopped is True
    assert await restored.claim_reserve_notification() is None


@pytest.mark.asyncio
async def test_budget_stop_sets_flag() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    assert coordinator.budget_stopped is False
    await coordinator.trigger_budget_stop()
    assert coordinator.budget_stopped is True


@pytest.mark.asyncio
async def test_budget_stop_unblocks_parked_agent() -> None:
    # A parent parked in wait_for_message (awaiting a child) must be released so
    # it can exit, no matter where in the tree the budget limit was hit.
    coordinator = AgentCoordinator()
    await coordinator.register("parent", "strix", parent_id=None)

    waiter = asyncio.create_task(coordinator.wait_for_message("parent"))
    await asyncio.sleep(0)  # let the waiter park
    assert not waiter.done()

    await coordinator.trigger_budget_stop()
    await asyncio.wait_for(waiter, timeout=1.0)


@pytest.mark.asyncio
async def test_wait_for_message_returns_immediately_after_budget_stop() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("agent", "recon", parent_id="parent")
    await coordinator.trigger_budget_stop()

    # No pending messages, but the stop flag short-circuits the wait.
    await asyncio.wait_for(coordinator.wait_for_message("agent"), timeout=1.0)


@pytest.mark.asyncio
async def test_pause_for_budget_sets_flag_and_status() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    await coordinator.pause_for_budget("root")
    assert coordinator.budget_paused is True
    assert coordinator.statuses["root"] == "budget_paused"


@pytest.mark.asyncio
async def test_resume_from_budget_pause_extends_and_nudges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child-a", "recon", parent_id="root")
    await coordinator.register("child-b", "recon", parent_id="root")
    await coordinator.pause_for_budget("root")
    await coordinator.pause_for_budget("child-a")
    await coordinator.pause_for_budget("child-b")

    extensions: list[int] = []
    coordinator.set_budget_extender(lambda: extensions.append(1))

    sent: list[tuple[str, dict[str, Any]]] = []

    async def _record(target_agent_id: str, message: dict[str, Any]) -> bool:
        sent.append((target_agent_id, message))
        return True

    monkeypatch.setattr(coordinator, "send", _record)

    await coordinator.resume_from_budget_pause(exclude="root")

    assert coordinator.budget_paused is False
    assert len(extensions) == 1
    assert all(coordinator.statuses[aid] == "waiting" for aid in ("root", "child-a", "child-b"))
    assert sorted(target for target, _ in sent) == ["child-a", "child-b"]
    assert all(message["type"] == "budget_extended" for _, message in sent)

    await coordinator.resume_from_budget_pause(exclude="root")
    assert len(extensions) == 1


@pytest.mark.asyncio
async def test_user_send_resumes_budget_pause(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)
    await coordinator.pause_for_budget("root")

    extensions: list[int] = []
    coordinator.set_budget_extender(lambda: extensions.append(1))

    delivered = await coordinator.send("root", {"from": "user", "content": "keep going"})

    assert delivered is True
    assert coordinator.budget_paused is False
    assert len(extensions) == 1
    assert coordinator.statuses["root"] == "waiting"
    assert coordinator.pending_counts["root"] == 1
    session.close()


@pytest.mark.asyncio
async def test_non_user_send_does_not_resume_budget_pause(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)
    await coordinator.pause_for_budget("root")

    extensions: list[int] = []
    coordinator.set_budget_extender(lambda: extensions.append(1))

    await coordinator.send("root", {"from": "system", "content": "status"})

    assert coordinator.budget_paused is True
    assert extensions == []
    assert coordinator.statuses["root"] == "budget_paused"
    session.close()


@pytest.mark.asyncio
async def test_user_send_starts_fresh_resume_attempt_after_failure() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    task = asyncio.create_task(asyncio.Event().wait())
    await coordinator.attach_runtime("child", task=task)
    await coordinator.park_waiting("child", wait_kind="stalled")
    await coordinator.record_recovery("child")
    await coordinator.record_idle_resume("child")
    await coordinator.set_status("child", "failed", error="provider rejected request")
    assert await coordinator.claim_parent_notice("child") is True

    delivered = await coordinator.send("child", {"from": "user", "content": "try again"})

    assert delivered is True
    assert coordinator.statuses["child"] == "waiting"
    assert coordinator.pending_counts["child"] == 1
    assert "child" not in coordinator.errors
    assert "child" not in coordinator.wait_kinds
    assert "child" not in coordinator.recovery_counts
    assert "child" not in coordinator.idle_resume_counts
    assert await coordinator.claim_parent_notice("child") is True
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_non_user_send_preserves_failed_resume_state() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    task = asyncio.create_task(asyncio.Event().wait())
    await coordinator.attach_runtime("child", task=task)
    await coordinator.park_waiting("child", wait_kind="stalled")
    await coordinator.record_recovery("child")
    await coordinator.record_idle_resume("child")
    await coordinator.set_status("child", "failed", error="provider rejected request")

    delivered = await coordinator.send("child", {"from": "root", "content": "status"})

    assert delivered is False
    assert coordinator.statuses["child"] == "failed"
    assert coordinator.errors["child"] == "provider rejected request"
    assert coordinator.wait_kinds["child"] == "stalled"
    assert coordinator.recovery_counts["child"] == 1
    assert coordinator.idle_resume_counts["child"] == 1
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_reset_budget_stops_clears_pause_and_normalizes_statuses() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.trigger_budget_stop()
    await coordinator.claim_reserve_notification()
    await coordinator.pause_for_budget("root")

    await coordinator.reset_budget_stops(budget_stopped=False, reserve_stopped=False)

    assert coordinator.budget_stopped is False
    assert coordinator.reserve_stopped is False
    assert coordinator.budget_paused is False
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_reset_budget_stops_can_preserve_pause() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.pause_for_budget("root")

    await coordinator.reset_budget_stops(
        budget_stopped=False, reserve_stopped=False, budget_paused=True
    )

    assert coordinator.budget_paused is True
    assert coordinator.statuses["root"] == "budget_paused"


@pytest.mark.asyncio
async def test_snapshot_round_trip_preserves_budget_pause() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.pause_for_budget("root")

    snap = await coordinator.snapshot()
    assert snap["budget_paused"] is True

    restored = AgentCoordinator()
    await restored.restore(snap)
    assert restored.budget_paused is True
    assert restored.statuses["root"] == "budget_paused"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["completed", "stopped", "failed", "crashed"])
async def test_terminal_child_wakes_parked_parent(tmp_path: Any, status: str) -> None:
    # Regression for #870 and #947: a child reaching any terminal state - including a
    # plain "completed" - must wake the parent parked in wait_for_agents, so the root
    # can finalize the scan instead of hanging for a report that never arrives.
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "SQL Injection", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    root_waiter = asyncio.create_task(coordinator.wait_for_message("root"))
    await asyncio.sleep(0)
    assert not root_waiter.done()

    await coordinator.set_status("child", status, error="Max turns (500) exceeded")
    await notify_parent_on_terminal(coordinator, "child", status)

    await asyncio.wait_for(root_waiter, timeout=1.0)
    assert coordinator.pending_counts.get("root", 0) > 0
    session.close()


@pytest.mark.asyncio
async def test_agent_finish_without_report_still_wakes_parent(tmp_path: Any) -> None:
    # Regression for #947: a child that completes with report_to_parent=False owes its
    # parent a terminal notice, otherwise the parent waits out its full timeout.
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    root_waiter = asyncio.create_task(coordinator.wait_for_message("root"))
    await asyncio.sleep(0)

    await _call_agent_finish(coordinator, "child", "root", report_to_parent=False)

    await asyncio.wait_for(root_waiter, timeout=1.0)
    assert coordinator.statuses["child"] == "completed"
    assert coordinator.pending_counts.get("root", 0) == 1
    session.close()


@pytest.mark.asyncio
async def test_agent_finish_report_suppresses_the_terminal_notice(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    await _call_agent_finish(coordinator, "child", "root", report_to_parent=True)
    # The exit backstop must not duplicate the report the child already delivered.
    await execution._notify_parent_on_exit(coordinator, "child")

    assert coordinator.pending_counts.get("root", 0) == 1
    session.close()


@pytest.mark.asyncio
async def test_stop_agent_notifies_a_parent_that_is_not_the_stopper(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.register("grandchild", "sqli", parent_id="child")
    session = SQLiteSession("child", tmp_path / "agents.db")
    await coordinator.attach_runtime("child", session=session)

    await _call_stop_agent(coordinator, "root", "grandchild")

    assert coordinator.statuses["grandchild"] == "stopped"
    assert coordinator.pending_counts.get("child", 0) == 1
    # The stopper already knows; only the waiting parent needs telling.
    assert coordinator.pending_counts.get("root", 0) == 0
    session.close()


@pytest.mark.asyncio
async def test_stop_agent_does_not_notify_the_stopping_parent(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    await _call_stop_agent(coordinator, "root", "child")

    assert coordinator.pending_counts.get("root", 0) == 0
    session.close()


@pytest.mark.asyncio
async def test_notify_parent_on_terminal_ignores_non_terminal_status(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    await notify_parent_on_terminal(coordinator, "child", "waiting")

    assert coordinator.pending_counts.get("root", 0) == 0
    session.close()


class _RecordingStream:
    def __init__(self) -> None:
        self.cancelled = False
        self.cancel_mode: str | None = None

    def cancel(self, mode: str = "immediate") -> None:
        self.cancelled = True
        self.cancel_mode = mode


@pytest.mark.asyncio
async def test_terminal_notice_does_not_cancel_parent_stream(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    stream = _RecordingStream()
    await coordinator.attach_runtime("root", session=session, interrupt_on_message=True)
    await coordinator.attach_stream("root", stream)

    await notify_parent_on_terminal(coordinator, "child", "crashed")

    assert stream.cancelled is False
    assert coordinator.pending_counts.get("root", 0) > 0
    session.close()


@pytest.mark.asyncio
async def test_send_queues_without_session_and_drains_on_consume(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    assert await coordinator.send("root", {"from": "user", "content": "hello"}) is True
    assert coordinator.pending_counts["root"] == 1

    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    count, items = await coordinator.consume_pending("root", include_items=True)
    assert count == 1
    assert items[0]["content"] == "hello"
    stored = await session.get_items()
    last = cast("dict[str, Any]", stored[-1])
    assert last["content"] == "hello"
    session.close()


@pytest.mark.asyncio
async def test_error_parked_agent_only_released_by_user_message(tmp_path: Any) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("child", tmp_path / "agents.db")
    task = asyncio.create_task(asyncio.Event().wait())
    await coordinator.attach_runtime("child", session=session, task=task)
    await coordinator.set_status("child", "crashed", error="boom")

    assert not await coordinator.send("child", {"from": "root", "content": "peer nudge"})
    waiter = asyncio.create_task(coordinator.wait_for_message("child"))
    await asyncio.sleep(0.05)
    assert not waiter.done()

    assert await coordinator.send("child", {"from": "user", "content": "wake up"})
    assert await asyncio.wait_for(waiter, timeout=1.0) is True

    count, items = await coordinator.consume_pending("child", include_items=True)
    assert count == 1
    assert items[0]["content"] == "wake up"
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    session.close()


@pytest.mark.asyncio
async def test_wait_for_message_timeout_returns_false() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("child", "recon", parent_id="root")

    assert await coordinator.wait_for_message("child", timeout=0.05) is False


@pytest.mark.asyncio
async def test_snapshot_round_trip_preserves_mailboxes() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.send("root", {"from": "user", "content": "queued"})

    snap = await coordinator.snapshot()
    restored = AgentCoordinator()
    await restored.restore(snap)

    assert restored.pending_counts["root"] == 1
    message = restored.runtimes["root"].mailbox[0]
    assert message["from"] == "user"
    assert message["content"] == "queued"
    assert message["_delivery_id"] == coordinator.runtimes["root"].mailbox[0]["_delivery_id"]


@pytest.mark.asyncio
async def test_run_cycle_parked_parks_instead_of_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("unexpected explosion")

    monkeypatch.setattr(execution, "_run_cycle", _boom)

    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    result = await execution._run_cycle_parked(
        object(),
        coordinator,
        "root",
        input_data=[],
        run_config=None,  # type: ignore[arg-type]
        context={},
        max_turns=5,
        session=None,
        event_sink=None,
        hooks=None,
    )

    assert result is None
    assert coordinator.statuses["root"] == "failed"
    assert coordinator.errors["root"] == "unexpected explosion"


class _SalvageStream:
    def __init__(self, replay: list[dict[str, Any]]) -> None:
        self._replay = replay

    def to_input_list(self) -> list[dict[str, Any]]:
        return self._replay


@pytest.mark.asyncio
async def test_salvage_stream_to_session_preserves_full_history(tmp_path: Any) -> None:
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "identity + task"}])
    pre_run = list(await session.get_items())

    # A crash mid-run: the stream produced two turns the SDK never committed.
    stream = _SalvageStream(
        [
            {"role": "assistant", "content": "recon turn 1"},
            {"role": "assistant", "content": "recon turn 2"},
        ]
    )
    await execution._salvage_stream_to_session(session, pre_run, stream, "child")

    stored = [cast("dict[str, Any]", i) for i in await session.get_items()]
    assert [i["content"] for i in stored] == [
        "identity + task",
        "recon turn 1",
        "recon turn 2",
    ]

    # A crash with nothing new to salvage leaves the session untouched.
    await execution._salvage_stream_to_session(
        session, list(await session.get_items()), _SalvageStream([]), "child"
    )
    assert len(await session.get_items()) == 3
    session.close()


@pytest.mark.asyncio
async def test_seed_initial_input_persists_and_is_idempotent(tmp_path: Any) -> None:
    session = SQLiteSession("child", tmp_path / "agents.db")
    identity = [{"role": "user", "content": "You are agent recon (abc); do X."}]

    assert await seed_initial_input(session, identity) is True
    assert len(await session.get_items()) == 1

    # A populated session is left untouched (no duplicate identity message).
    assert await seed_initial_input(session, identity) is False
    assert len(await session.get_items()) == 1

    assert await seed_initial_input(session, []) is False
    session.close()


@pytest.mark.asyncio
async def test_structured_provider_refusal_fails_interactive_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    refusal = "This request was blocked under the provider's usage policy."
    stream = _StructuredRefusalStream(refusal)
    sent: list[Any] = []

    def run_streamed(*_args: Any, **kwargs: Any) -> Any:
        sent.append(kwargs["input"])
        return stream

    monkeypatch.setattr("strix.core.execution.Runner.run_streamed", run_streamed)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    result = await execution._run_cycle(
        MagicMock(),
        coordinator,
        "root",
        input_data="task",
        run_config=MagicMock(),
        context={},
        max_turns=5,
        session=None,
        interactive=True,
        event_sink=None,
        hooks=None,
    )

    assert result is None
    assert coordinator.statuses["root"] == "failed"
    assert coordinator.errors["root"] == f"{execution.PROVIDER_REFUSAL_ERROR_PREFIX}{refusal}"
    # No session, so nothing to change the refused request: it is sent once, never resent (#4090).
    assert sent == ["task"]
    assert coordinator.provider_refusals == {"root": 1}


@pytest.mark.asyncio
async def test_structured_provider_refusal_stops_a_sessionless_child(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    refusal = "This request was blocked under the provider's usage policy."
    stream = _StructuredRefusalStream(refusal)
    monkeypatch.setattr(
        "strix.core.execution.Runner.run_streamed", lambda *_args, **_kwargs: stream
    )
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)

    result = await execution._run_cycle(
        MagicMock(),
        coordinator,
        "child",
        input_data="task",
        run_config=MagicMock(),
        context={"parent_id": "root"},
        max_turns=5,
        session=None,
        interactive=False,
        event_sink=None,
        hooks=None,
    )

    assert result is None
    assert coordinator.statuses["child"] == "stopped"
    assert coordinator.errors["child"] == f"{execution.PROVIDER_REFUSAL_ERROR_PREFIX}{refusal}"
    [notice] = coordinator.runtimes["root"].mailbox
    assert notice["type"] == "provider_refusal"
    assert notice["parked"] is False
    session.close()


class _TransientErrorStream:
    def __init__(self, exc: BaseException) -> None:
        self.run_loop_exception: BaseException | None = exc
        self.new_items: list[Any] = []

    async def stream_events(self) -> Any:
        for event in _NO_STREAM_EVENTS:
            yield event

    def cancel(self, mode: str = "immediate") -> None:  # noqa: ARG002
        return


@pytest.mark.asyncio
async def test_shutdown_during_transient_retry_backoff_raises_instead_of_returning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A transient model error's own retry backoff can straddle a shutdown request.
    start_cycle refuses the retried cycle once shutdown lands, and _run_cycle must raise
    rather than return None: _run_until_lifecycle treats a None result from a still-
    "running" agent as a missing tool call, which would otherwise drive a perfectly
    resumable child into the exhausted-recovery crash path instead."""
    stream = _TransientErrorStream(ConnectionError("boom"))
    monkeypatch.setattr(
        "strix.core.execution.Runner.run_streamed", lambda *_args, **_kwargs: stream
    )
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    async def _request_shutdown_instead_of_sleeping(_delay: float) -> None:
        coordinator.request_shutdown()

    monkeypatch.setattr(execution.asyncio, "sleep", _request_shutdown_instead_of_sleeping)

    with pytest.raises(asyncio.CancelledError):
        await execution._run_cycle(
            MagicMock(),
            coordinator,
            "root",
            input_data="task",
            run_config=MagicMock(),
            context={},
            max_turns=5,
            session=None,
            interactive=True,
            event_sink=None,
            hooks=None,
        )

    assert coordinator.statuses["root"] == "running"


@pytest.mark.asyncio
async def test_shutdown_skips_retry_recovery_and_raises_instead_of_failing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A transient error landing mid-shutdown must not sleep out a retry backoff
    (start_cycle will refuse the replay anyway) nor fall through to the failure path,
    which would mark a perfectly resumable agent crashed/failed - overwriting the
    status cancel_descendants is counting on being left alone."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    stream = _TransientErrorStream(ConnectionError("boom"))

    # Shutdown lands while this very turn's stream is in flight, not before the
    # cycle even starts - start_cycle's own shutdown check must not be what's doing
    # the work here.
    async def _events_then_shutdown() -> Any:
        coordinator.request_shutdown()
        for event in _NO_STREAM_EVENTS:
            yield event

    stream.stream_events = _events_then_shutdown
    monkeypatch.setattr(
        "strix.core.execution.Runner.run_streamed", lambda *_args, **_kwargs: stream
    )

    slept = False

    async def _fail_if_slept(_delay: float) -> None:
        nonlocal slept
        slept = True

    monkeypatch.setattr(execution.asyncio, "sleep", _fail_if_slept)

    with pytest.raises(asyncio.CancelledError):
        await execution._run_cycle(
            MagicMock(),
            coordinator,
            "root",
            input_data="task",
            run_config=MagicMock(),
            context={},
            max_turns=5,
            session=None,
            interactive=True,
            event_sink=None,
            hooks=None,
        )

    assert slept is False
    assert coordinator.statuses["root"] == "running"


@pytest.mark.asyncio
async def test_shutdown_during_overflow_recovery_raises_instead_of_failing(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """maybe_compact's own is_cancelled check (strix.llm.compaction) can be what
    makes a forced compaction return False - not a genuine compaction failure. Either
    way, falling through to the failure path on that False must not happen once
    shutdown is why: it would overwrite the resumable status cancel_descendants
    depends on being left alone."""
    # Not a ConnectionError/APIError: _is_transient_model_error must not also match
    # this, or the transient-retry branch (with its own real sleep) would run first
    # and reach start_cycle's shutdown check on its own, masking whether the check
    # this test targets is the one actually doing the work.
    stream = _TransientErrorStream(RuntimeError("overflow, not really"))
    monkeypatch.setattr(
        "strix.core.execution.Runner.run_streamed", lambda *_args, **_kwargs: stream
    )
    monkeypatch.setattr("strix.core.execution.is_context_overflow", lambda _exc: True)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    session = SQLiteSession("root", tmp_path / "agents.db")

    async def _compact_requests_shutdown_and_fails(*_args: Any, **kwargs: Any) -> bool:
        # _compact_session is also the proactive (force=False) call at the top of
        # every cycle; only the forced overflow-recovery call is under test here.
        if not kwargs.get("force"):
            return False
        # Stands in for maybe_compact's own is_cancelled check returning False once
        # shutdown lands during its session.get_items() await, not before this call.
        coordinator.request_shutdown()
        return False

    monkeypatch.setattr(
        "strix.core.execution._compact_session", _compact_requests_shutdown_and_fails
    )

    with pytest.raises(asyncio.CancelledError):
        await execution._run_cycle(
            MagicMock(),
            coordinator,
            "root",
            input_data="task",
            run_config=MagicMock(),
            context={},
            max_turns=5,
            session=session,
            interactive=True,
            event_sink=None,
            hooks=None,
        )

    assert coordinator.statuses["root"] == "running"
    session.close()


@pytest.mark.asyncio
async def test_crashing_noninteractive_child_settles_and_wakes_its_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The exception ends the child's task, so its status and the parent's wake-up
    # have to be settled on the way out or the parent waits on a dead child.
    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("sandbox died mid-turn")

    monkeypatch.setattr("strix.core.execution.Runner.run_streamed", _boom)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")

    with pytest.raises(RuntimeError, match="sandbox died mid-turn"):
        await execution._run_cycle(
            MagicMock(),
            coordinator,
            "child",
            input_data="task",
            run_config=MagicMock(),
            context={"parent_id": "root"},
            max_turns=5,
            session=None,
            interactive=False,
            event_sink=None,
            hooks=None,
        )

    assert coordinator.statuses["child"] == "crashed"
    assert coordinator.pending_counts.get("root", 0) > 0
    # A crash is still a true exit: nothing more will be written for this turn.
    assert coordinator.runtimes["child"].turn_settled.is_set() is True


class _CleanStream:
    """A turn that streams no events and completes with nothing to report."""

    def __init__(self) -> None:
        self.run_loop_exception: BaseException | None = None
        self.new_items: list[Any] = []

    async def stream_events(self) -> Any:
        for event in _NO_STREAM_EVENTS:
            yield event

    def cancel(self, mode: str = "after_turn") -> None:  # noqa: ARG002
        return


@pytest.mark.asyncio
async def test_run_cycle_unsettles_at_entry_and_settles_only_on_true_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stop landing between cycles must not see a stale "settled" signal
    from the previous cycle while this one's pre-stream work is still
    running — and a clean cycle must settle once it truly finishes."""
    stream = _CleanStream()
    monkeypatch.setattr(
        "strix.core.execution.Runner.run_streamed", lambda *_args, **_kwargs: stream
    )
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.mark_turn_settled("root")  # as if a prior cycle already settled

    real_attach_stream = coordinator.attach_stream
    settled_once_the_new_cycle_starts_work = []

    async def _spy_attach_stream(agent_id: str, s: Any) -> None:
        settled_once_the_new_cycle_starts_work.append(
            coordinator.runtimes[agent_id].turn_settled.is_set()
        )
        await real_attach_stream(agent_id, s)

    monkeypatch.setattr(coordinator, "attach_stream", _spy_attach_stream)

    result = await execution._run_cycle(
        MagicMock(),
        coordinator,
        "root",
        input_data="task",
        run_config=MagicMock(),
        context={},
        max_turns=5,
        session=None,
        interactive=True,
        event_sink=None,
        hooks=None,
    )

    assert result is stream
    assert settled_once_the_new_cycle_starts_work == [False]
    assert coordinator.runtimes["root"].turn_settled.is_set() is True


@pytest.mark.asyncio
async def test_run_until_lifecycle_settles_on_a_global_budget_stop() -> None:
    """The scan-wide budget stop raises immediately, with nothing more to
    write - a concurrent stop_agent must not wait out the full evidence
    timeout only to find exactly that true anyway."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.trigger_budget_stop()

    with pytest.raises(execution.BudgetExceededError):
        await execution._run_until_lifecycle(
            MagicMock(),
            coordinator,
            "root",
            initial_input="task",
            run_config=MagicMock(),
            context={},
            max_turns=5,
            session=None,
            interactive=False,
            event_sink=None,
            hooks=None,
        )

    assert coordinator.runtimes["root"].turn_settled.is_set() is True


@pytest.mark.asyncio
async def test_run_agent_loop_seeds_identity_before_first_cycle(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("child", tmp_path / "agents.db")

    captured: dict[str, Any] = {}

    async def _crash_first_turn(*_args: Any, **kwargs: Any) -> Any:
        captured["input_data"] = kwargs.get("input_data")
        captured["items_at_start"] = await session.get_items()
        raise RuntimeError("first-turn crash")

    monkeypatch.setattr(execution, "_run_cycle", _crash_first_turn)

    identity = [{"role": "user", "content": "You are agent recon (abc); maintain your identity."}]
    with pytest.raises(RuntimeError, match="first-turn crash"):
        await execution.run_agent_loop(
            agent=object(),
            initial_input=identity,
            run_config=None,  # type: ignore[arg-type]
            context={"agent_id": "child", "parent_id": "root"},
            max_turns=5,
            coordinator=coordinator,
            agent_id="child",
            interactive=False,
            session=session,
        )

    # The first cycle ran with an empty input against the pre-seeded session.
    assert captured["input_data"] == []
    assert captured["items_at_start"]
    # The identity/task survives the first-turn crash, so a revival can resume it.
    stored = await session.get_items()
    assert any("recon" in str(cast("dict[str, Any]", i).get("content", "")) for i in stored)
    session.close()


@pytest.mark.asyncio
async def test_run_agent_loop_unsettles_before_the_identity_seed(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """turn_settled defaults to settled; without an explicit unsettle at the
    top of _run_agent_loop, a stop landing before the identity seed below
    would read that stale default instead of "a write is in flight"."""
    coordinator = AgentCoordinator()
    await coordinator.register("child", "recon", parent_id="root")
    session = SQLiteSession("child", tmp_path / "agents.db")

    seen_unsettled_before_first_cycle = []

    async def _record_and_crash(*_args: Any, **_kwargs: Any) -> Any:
        seen_unsettled_before_first_cycle.append(
            coordinator.runtimes["child"].turn_settled.is_set()
        )
        raise RuntimeError("first-turn crash")

    monkeypatch.setattr(execution, "_run_cycle", _record_and_crash)

    identity = [{"role": "user", "content": "You are agent recon (abc)."}]
    with pytest.raises(RuntimeError, match="first-turn crash"):
        await execution.run_agent_loop(
            agent=object(),
            initial_input=identity,
            run_config=None,  # type: ignore[arg-type]
            context={"agent_id": "child", "parent_id": "root"},
            max_turns=5,
            coordinator=coordinator,
            agent_id="child",
            interactive=False,
            session=session,
        )

    # Unsettled by the time the first cycle runs - the identity seed (which
    # ran just before it) is covered, not read back as stale-settled.
    assert seen_unsettled_before_first_cycle == [False]
    session.close()


@pytest.mark.asyncio
async def test_run_agent_loop_leaves_turn_settled_alone_for_a_parked_resume(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """start_parked + interactive skips the seed and _run_until_lifecycle
    entirely, going straight to parking for a message - nothing will write
    before then, so turn_settled's default (settled) must survive, not get
    stuck cleared with nothing left to ever set it again."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    async def _cancel_immediately(*_args: Any, **_kwargs: Any) -> bool:
        raise asyncio.CancelledError

    monkeypatch.setattr(coordinator, "wait_for_message", _cancel_immediately)

    result = await execution._run_agent_loop(
        agent=MagicMock(),
        initial_input="task",
        run_config=MagicMock(),
        context={},
        max_turns=5,
        coordinator=coordinator,
        agent_id="root",
        interactive=True,
        session=None,
        start_parked=True,
        event_sink=None,
        hooks=None,
    )

    assert result is None
    assert coordinator.runtimes["root"].turn_settled.is_set() is True


def _scripted_cycle(
    coordinator: AgentCoordinator,
    agent_id: str,
    statuses: list[str],
    calls: list[Any],
) -> Any:
    """Fake run cycle that leaves ``agent_id`` in a scripted status per call."""

    async def _cycle(*_args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs.get("input_data"))
        status = statuses[min(len(calls) - 1, len(statuses) - 1)]
        await coordinator.set_status(agent_id, status)
        return MagicMock(final_output="plain text, no tool call")

    return _cycle


async def _drive(
    coordinator: AgentCoordinator,
    agent_id: str,
    *,
    interactive: bool,
    max_turns: int = 5,
) -> Any:
    return await execution._run_until_lifecycle(
        MagicMock(),
        coordinator,
        agent_id,
        initial_input=[],
        run_config=MagicMock(),
        context={"agent_id": agent_id, "parent_id": None},
        max_turns=max_turns,
        session=None,
        interactive=interactive,
        event_sink=None,
        hooks=None,
    )


@pytest.mark.asyncio
async def test_interactive_text_only_turn_is_nudged_instead_of_parking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A no-tool-call turn must not silently hand control back to the user."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "root", ["running", "completed"], calls),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 2
    # The retry carries an explicit "call a tool" nudge rather than empty input.
    nudge = calls[1][0]["content"]
    assert "without a tool call" in nudge
    assert "wait_for_user" in nudge
    assert coordinator.statuses["root"] == "completed"


@pytest.mark.asyncio
async def test_interactive_explicit_park_gets_no_nudge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``waiting`` is only reachable via wait_for_user / wait_for_agents."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "root", ["waiting"], calls),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 1
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_interactive_recovery_exhaustion_parks_instead_of_crashing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A human can resume an interactive scan, so exhaustion parks rather than dies."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "root", ["running"], calls),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == execution._INTERACTIVE_TOOL_RECOVERY_LIMIT
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_interactive_subagent_exhaustion_tells_its_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A parked child must report up so its parent stops waiting on it.

    The parent is an agent, not a watching human, so a parent blocked in
    wait_for_agents otherwise burns its whole timeout on a completion
    report the child can no longer send.
    """
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "child", ["running"], calls),
    )

    await _drive(coordinator, "child", interactive=True)

    assert coordinator.statuses["child"] == "waiting"
    pending, items = await coordinator.consume_pending("root", include_items=True)
    assert pending == 1
    notice = str(items[0])
    assert "child" in notice
    assert "parked" in notice


@pytest.mark.asyncio
async def test_interactive_root_exhaustion_notifies_nobody(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The root has no parent to report to, so parking stays silent."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "root", ["running"], []),
    )

    await _drive(coordinator, "root", interactive=True)

    pending, _ = await coordinator.consume_pending("root")
    assert pending == 0


@pytest.mark.asyncio
async def test_noninteractive_recovery_exhaustion_crashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No user is present to resume an autonomous run, so it still fails loudly."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle",
        _scripted_cycle(coordinator, "root", ["running"], calls),
    )

    with pytest.raises(MaxTurnsExceeded):
        await _drive(coordinator, "root", interactive=False, max_turns=2)

    assert len(calls) == 2
    assert coordinator.statuses["root"] == "crashed"


@pytest.mark.asyncio
async def test_tool_required_message_is_persisted_to_the_session(tmp_path: Any) -> None:
    session = SQLiteSession("root", tmp_path / "agents.db")

    assert (
        await execution._append_tool_required_message(
            session=session,
            context={"parent_id": None},
            attempt=1,
            limit=3,
            interactive=True,
        )
        == []
    )

    stored = [cast("dict[str, Any]", i) for i in await session.get_items()]
    assert "finish_scan" in stored[0]["content"]
    assert "wait_for_user" in stored[0]["content"]
    session.close()


@pytest.mark.asyncio
async def test_recovery_count_survives_a_snapshot_round_trip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A resumed agent must not earn a fresh nudge budget and loop forever."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "root", ["running"], calls),
    )

    await _drive(coordinator, "root", interactive=True)
    assert coordinator.recovery_counts["root"] == execution._INTERACTIVE_TOOL_RECOVERY_LIMIT

    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())
    assert restored.recovery_counts["root"] == execution._INTERACTIVE_TOOL_RECOVERY_LIMIT

    # The restored agent is already at its cap, so it parks after a single
    # further text-only cycle instead of starting the whole budget over.
    resumed_calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(restored, "root", ["running"], resumed_calls),
    )
    await _drive(restored, "root", interactive=True)

    assert len(resumed_calls) == 1
    assert restored.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_recovery_count_is_cleared_by_a_lifecycle_tool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _scripted_cycle(coordinator, "root", ["running", "completed"], calls),
    )

    await _drive(coordinator, "root", interactive=True)

    assert "root" not in coordinator.recovery_counts


@pytest.mark.asyncio
async def test_agent_awaiting_a_human_is_never_auto_resumed() -> None:
    """The user can message any agent, so parking for one is not root-only."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")

    for agent_id in ("root", "child"):
        await coordinator.park_waiting(agent_id, wait_kind="user")
        assert await execution._plain_waiting_timeout(coordinator, agent_id) is None


@pytest.mark.asyncio
async def test_agent_awaiting_other_agents_is_re_checked_on_a_timer() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.park_waiting("root", wait_kind="agents")

    timeout = await execution._plain_waiting_timeout(coordinator, "root")
    assert timeout == execution._WAITING_AUTO_RESUME_TIMEOUT_S


@pytest.mark.asyncio
async def test_idle_auto_resumes_stop_after_their_budget() -> None:
    """A wedged agent must not burn a model turn per timeout for the whole scan."""
    coordinator = AgentCoordinator()
    await coordinator.register("child", "recon", parent_id="root")
    await coordinator.park_waiting("child", wait_kind="agents")

    for _ in range(execution._MAX_IDLE_AUTO_RESUMES):
        assert await execution._plain_waiting_timeout(coordinator, "child") is not None
        await coordinator.record_idle_resume("child")

    assert await execution._plain_waiting_timeout(coordinator, "child") is None

    # A real message is real progress, so the budget starts over.
    await coordinator.reset_idle_resumes("child")
    assert await execution._plain_waiting_timeout(coordinator, "child") is not None


@pytest.mark.asyncio
async def test_wait_kind_survives_a_snapshot_round_trip() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.park_waiting("root", wait_kind="user")
    await coordinator.record_idle_resume("root")

    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())

    assert restored.wait_kinds["root"] == "user"
    assert restored.idle_resume_counts["root"] == 1
    assert await execution._plain_waiting_timeout(restored, "root") is None


@pytest.mark.asyncio
async def test_interactive_nudge_offers_waiting_without_repeating() -> None:
    """The nudge is the instruction an agent reads when it is stranded here.

    An agent that ended a turn on plain text reasons off this text, and without
    the clause it restates its answer to reach a tool call, so the user reads it
    twice.
    """
    items = await execution._append_tool_required_message(
        session=None,
        context={"parent_id": None},
        attempt=1,
        limit=3,
        interactive=True,
    )

    assert "call wait_for_user" in items[0]["content"]
    assert "do not repeat it" in items[0]["content"]


@pytest.mark.asyncio
async def test_nudge_names_the_root_finish_tool() -> None:
    items = await execution._append_tool_required_message(
        session=None,
        context={"parent_id": None},
        attempt=1,
        limit=3,
        interactive=False,
        root_finish_tool="finish_pr_review",
    )

    assert "call finish_pr_review" in items[0]["content"]
    assert "finish_scan" not in items[0]["content"]


def _cycle_with_items(
    coordinator: AgentCoordinator,
    agent_id: str,
    script: list[tuple[str, WaitKind | None, list[Any]]],
    calls: list[Any],
) -> Any:
    """Fake run cycle scripted as (status, wait_kind, new_items) per call."""

    async def _cycle(*_args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs.get("input_data"))
        status, wait_kind, new_items = script[min(len(calls) - 1, len(script) - 1)]
        if wait_kind is not None:
            await coordinator.park_waiting(agent_id, wait_kind=wait_kind)
        else:
            await coordinator.set_status(agent_id, status)
        return MagicMock(final_output="", new_items=new_items)

    return _cycle


def _text_item(text: str) -> MessageOutputItem:
    return MessageOutputItem(
        agent=MagicMock(),
        raw_item=ResponseOutputMessage(
            id="msg-1",
            content=[ResponseOutputText(type="output_text", text=text, annotations=[])],
            role="assistant",
            status="completed",
            type="message",
        ),
    )


@pytest.mark.asyncio
async def test_silent_wait_for_user_is_sent_back_to_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``wait_for_user`` carries no text, so a park with nothing said is a silent turn.

    The driver undoes the park and nudges the agent to write its reply; the
    second cycle, which does say something, parks for real.
    """
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _cycle_with_items(
            coordinator,
            "root",
            [("waiting", "user", []), ("waiting", "user", [_text_item("Here is the answer.")])],
            calls,
        ),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 2
    nudge = calls[1][0]["content"]
    assert "without having written anything" in nudge
    assert "wait_for_user" in nudge
    assert coordinator.statuses["root"] == "waiting"
    assert coordinator.wait_kinds["root"] == "user"


@pytest.mark.asyncio
async def test_wait_for_user_after_text_parks_without_a_nudge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Text written in the same turn as the call is the reply; the park stands."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _cycle_with_items(
            coordinator, "root", [("waiting", "user", [_text_item("Done, see above.")])], calls
        ),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 1
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_text_from_an_earlier_nudged_turn_counts_as_the_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A text-only turn is nudged; the bare ``wait_for_user`` that follows is right.

    The words already reached the user in the first cycle, so the second must
    not be bounced back for repeating them.
    """
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _cycle_with_items(
            coordinator,
            "root",
            [
                ("running", None, [_text_item("The scan found two issues.")]),
                ("waiting", "user", []),
            ],
            calls,
        ),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 2
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_whitespace_only_text_does_not_count_as_a_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _cycle_with_items(
            coordinator,
            "root",
            [("waiting", "user", [_text_item(" \n")]), ("waiting", "user", [_text_item("ok")])],
            calls,
        ),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 2


@pytest.mark.asyncio
async def test_a_stop_during_a_silent_yield_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An operator stop that lands while the agent is parked must survive the bounce."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []

    async def _park_then_get_stopped(*_args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs.get("input_data"))
        await coordinator.park_waiting("root", wait_kind="user")
        await coordinator.request_stop("root")
        return MagicMock(final_output="", new_items=[])

    monkeypatch.setattr(execution, "_run_cycle_parked", _park_then_get_stopped)

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 1
    assert coordinator.statuses["root"] == "stopped"


@pytest.mark.asyncio
async def test_resume_silent_user_wait_only_touches_a_user_park() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    await coordinator.park_waiting("root", wait_kind="user")
    assert await coordinator.resume_silent_user_wait("root") is True
    assert coordinator.statuses["root"] == "running"
    assert "root" not in coordinator.wait_kinds

    await coordinator.park_waiting("root", wait_kind="agents")
    assert await coordinator.resume_silent_user_wait("root") is False
    assert coordinator.statuses.get("root") == "waiting"

    await coordinator.request_stop("root")
    assert await coordinator.resume_silent_user_wait("root") is False
    assert coordinator.statuses.get("root") == "stopped"


@pytest.mark.asyncio
async def test_a_wait_on_agents_is_never_a_silent_yield(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the human wait needs words first; waiting on a child says nothing by design."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _cycle_with_items(coordinator, "root", [("waiting", "agents", [])], calls),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == 1
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_repeated_silent_yields_exhaust_the_recovery_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An agent that never writes anything is parked as stalled, not looped forever."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    calls: list[Any] = []
    monkeypatch.setattr(
        execution,
        "_run_cycle_parked",
        _cycle_with_items(coordinator, "root", [("waiting", "user", [])], calls),
    )

    await _drive(coordinator, "root", interactive=True)

    assert len(calls) == execution._INTERACTIVE_TOOL_RECOVERY_LIMIT
    assert coordinator.statuses["root"] == "waiting"
    assert coordinator.wait_kinds["root"] == "stalled"


@pytest.mark.asyncio
async def test_autonomous_nudge_does_not_offer_the_user() -> None:
    """There is nobody attached to an autonomous run to wait for."""
    items = await execution._append_tool_required_message(
        session=None,
        context={"parent_id": None},
        attempt=1,
        limit=3,
        interactive=False,
    )

    assert "wait_for_user" not in items[0]["content"]


@pytest.mark.asyncio
async def test_text_only_filter_scrubs_images_then_chains_existing_filter() -> None:
    run_config = RunConfig(model="m")
    assert execution._with_image_scrub(run_config, {"supports_images": True}) is run_config

    seen: list[ModelInputData] = []

    def _inner(data: CallModelData[Any]) -> ModelInputData:
        seen.append(data.model_data)
        return data.model_data

    run_config = RunConfig(model="m", call_model_input_filter=_inner)
    scrub: Any = execution._with_image_scrub(run_config, {"supports_images": False})
    image = {"type": "input_image", "image_url": "data:image/png;base64,aGk="}
    output = {"type": "function_call_output", "call_id": "c1", "output": [image]}
    data = CallModelData(
        model_data=ModelInputData(input=[cast("Any", output)], instructions="sys"),
        agent=MagicMock(),
        context=None,
    )

    result = await scrub.call_model_input_filter(data)
    assert result is seen[0]
    assert result.input[0]["output"] == [
        {"type": "input_text", "text": execution._TEXT_ONLY_IMAGE_TEXT}
    ]
    assert data.model_data.input[0]["output"] == [image]


@pytest.mark.asyncio
async def test_budget_stop_defaults_to_budget_exceeded() -> None:
    coordinator = AgentCoordinator()
    await coordinator.trigger_budget_stop()
    assert coordinator.stop_reason == "budget_exceeded"
    assert _budget_stop_exit_reason(coordinator) == "budget_exceeded"
    # A BudgetExceededError with no recorded stop (raised by the hooks) is still the dollar budget.
    assert _budget_stop_exit_reason(AgentCoordinator()) == "budget_exceeded"


@pytest.mark.asyncio
async def test_elapsed_stop_reports_its_own_exit_reason() -> None:
    coordinator = AgentCoordinator()
    await coordinator.trigger_budget_stop("elapsed_budget")
    assert coordinator.budget_stopped is True
    assert _budget_stop_exit_reason(coordinator) == "elapsed_budget"


@pytest.mark.asyncio
async def test_first_stop_reason_is_kept() -> None:
    coordinator = AgentCoordinator()
    await coordinator.trigger_budget_stop("elapsed_budget")
    # The agent loop re-triggers with the default when its BudgetExceededError unwinds.
    await coordinator.trigger_budget_stop()
    assert coordinator.stop_reason == "elapsed_budget"

    dollars = AgentCoordinator()
    await dollars.trigger_budget_stop()
    await dollars.trigger_budget_stop("elapsed_budget")
    assert dollars.stop_reason == "budget_exceeded"


@pytest.mark.asyncio
async def test_stop_reason_survives_snapshot_and_clears_on_reset() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.trigger_budget_stop("elapsed_budget")
    snap = await coordinator.snapshot()
    assert snap["stop_reason"] == "elapsed_budget"

    restored = AgentCoordinator()
    await restored.restore(snap)
    assert restored.stop_reason == "elapsed_budget"

    await restored.reset_budget_stops(budget_stopped=False, reserve_stopped=False)
    assert restored.budget_stopped is False
    assert restored.stop_reason is None

    legacy = dict(snap)
    del legacy["stop_reason"]
    older = AgentCoordinator()
    await older.restore(legacy)
    assert older.budget_stopped is True
    assert older.stop_reason is None


def test_stop_artifacts_are_saved_once_the_scan_has_wound_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    saved: list[tuple[str | None, str | None]] = []
    state = SimpleNamespace(
        scan_ended_exit_reason=None,
        save_run_data=lambda status=None: saved.append((state.scan_ended_exit_reason, status)),
    )
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)

    # Recording the reason does not save: finalization is still to come.
    runner._note_exit_reason("elapsed_budget")
    runner._note_exit_reason("budget_exceeded")  # the first reason stays
    assert state.scan_ended_exit_reason == "elapsed_budget"
    assert saved == []

    runner._save_stop_artifacts()
    assert saved == [("elapsed_budget", "stopped")]


def test_no_stop_reason_means_no_stop_save(monkeypatch: pytest.MonkeyPatch) -> None:
    saved: list[object] = []
    state = SimpleNamespace(
        scan_ended_exit_reason=None, save_run_data=lambda status=None: saved.append(status)
    )
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)
    runner._save_stop_artifacts()
    assert saved == []


@pytest.mark.asyncio
@pytest.mark.parametrize("interactive", [False, True])
async def test_child_audit_failure_stops_active_root(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, interactive: bool
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    root_started = asyncio.Event()
    root_cancelled = asyncio.Event()
    sessions: list[Any] = []
    monkeypatch.setattr(execution, "open_agent_session", lambda *_args: None)
    stream = _CleanStream()
    stream.interruptions = [object()]
    monkeypatch.setattr(execution.Runner, "run_streamed", lambda *_a, **_kw: stream)

    async def fail_audit(*_args: Any, **_kwargs: Any) -> Any:
        await root_started.wait()
        raise AuditUnavailableError("audit unavailable")

    monkeypatch.setattr(execution, "_resolve_interruptions", fail_audit)

    async def root() -> None:
        root_started.set()
        try:
            await asyncio.Event().wait()
        finally:
            root_cancelled.set()

    await execution._start_child_runner(
        parent_ctx={},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=sessions,
        run_config=MagicMock(),
        max_turns=5,
        interactive=interactive,
        child_agent=MagicMock(),
        child_id="child",
        name="recon",
        parent_id="root",
        task="task",
        skills=[],
        initial_input="task",
    )
    try:
        with pytest.raises(AuditUnavailableError, match="audit unavailable"):
            await asyncio.wait_for(runner._run_root_until_fatal(coordinator, root(), "root"), 5)
        assert root_cancelled.is_set()
        await asyncio.wait_for(coordinator.runtimes["child"].task, 5)
    finally:
        child_task = coordinator.runtimes["child"].task
        if child_task is not None and not child_task.done():
            child_task.cancel()
            await asyncio.gather(child_task, return_exceptions=True)
        for session in sessions:
            if session is not None:
                session.close()


@pytest.mark.asyncio
async def test_audit_failure_survives_swallowed_stream_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    started = asyncio.Event()

    class Stream:
        run_loop_exception = None

        def __init__(self) -> None:
            self.interruptions: list[Any] = []

        async def stream_events(self):
            started.set()
            try:  # noqa: SIM105
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                pass
            if False:
                yield None

        def cancel(self, mode: str) -> None:
            pass

    monkeypatch.setattr(execution.Runner, "run_streamed", lambda *_a, **_kw: Stream())
    cycle = asyncio.create_task(
        execution._run_cycle(
            MagicMock(),
            coordinator,
            "root",
            input_data="task",
            run_config=MagicMock(),
            context={},
            max_turns=5,
            session=None,
            interactive=True,
            event_sink=None,
            hooks=None,
        )
    )
    await coordinator.attach_runtime("root", task=cycle)
    await started.wait()
    coordinator.fail_scan(AuditUnavailableError("audit unavailable"))
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        await asyncio.wait_for(cycle, timeout=1)


@pytest.mark.asyncio
async def test_shutdown_survives_swallowed_stream_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    started = asyncio.Event()

    class Stream:
        run_loop_exception = None
        interruptions: tuple[Any, ...] = ()

        async def stream_events(self):
            started.set()
            try:  # noqa: SIM105
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                pass
            if False:
                yield None

        def cancel(self, mode: str) -> None:
            pass

    monkeypatch.setattr(execution.Runner, "run_streamed", lambda *_a, **_kw: Stream())
    cycle = execution._run_cycle(
        MagicMock(),
        coordinator,
        "root",
        input_data="task",
        run_config=MagicMock(),
        context={},
        max_turns=5,
        session=None,
        interactive=True,
        event_sink=None,
        hooks=None,
    )
    scan = asyncio.create_task(runner._run_root_until_fatal(coordinator, cycle, "root"))
    await started.wait()
    scan.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(scan, timeout=1)
    assert coordinator.shutdown_requested
    assert coordinator.root_task is None


@pytest.mark.asyncio
async def test_shutdown_wakes_parked_root() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    waiter = asyncio.create_task(coordinator.wait_for_message("root"))
    await asyncio.sleep(0)
    coordinator.request_shutdown()
    assert await asyncio.wait_for(waiter, timeout=1)


@pytest.mark.asyncio
async def test_root_rechecks_audit_failure_during_watcher_cleanup() -> None:
    coordinator = AgentCoordinator()

    class FatalEvent:
        async def wait(self) -> None:
            try:
                await asyncio.Event().wait()
            finally:
                coordinator.fatal_error = AuditUnavailableError("audit unavailable")

    coordinator.fatal_error_event = FatalEvent()  # type: ignore[assignment]

    async def root() -> None:
        await asyncio.sleep(0)

    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        await runner._run_root_until_fatal(coordinator, root(), "root")


@pytest.mark.asyncio
async def test_audit_failure_cancels_sibling_before_root_cleanup() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "child", parent_id="root")
    await coordinator.register("sibling", "sibling", parent_id="root")
    sibling_stopped = asyncio.Event()
    root_stopping = asyncio.Event()
    release_root = asyncio.Event()

    async def sibling() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            sibling_stopped.set()

    async def root() -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            root_stopping.set()
            await release_root.wait()

    sibling_task = asyncio.create_task(sibling())
    await coordinator.attach_runtime("sibling", task=sibling_task)
    root_task = asyncio.create_task(runner._run_root_until_fatal(coordinator, root(), "root"))
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    coordinator.fail_scan(AuditUnavailableError("audit unavailable"))
    await asyncio.wait_for(root_stopping.wait(), 1)
    await asyncio.wait_for(sibling_stopped.wait(), 1)
    release_root.set()
    with pytest.raises(AuditUnavailableError):
        await root_task


@pytest.mark.asyncio
async def test_audit_failure_overrides_root_error_during_cleanup() -> None:
    coordinator = AgentCoordinator()

    class FatalEvent:
        async def wait(self) -> None:
            try:
                await asyncio.Event().wait()
            finally:
                coordinator.fatal_error = AuditUnavailableError("audit unavailable")

    coordinator.fatal_error_event = FatalEvent()  # type: ignore[assignment]

    async def root() -> None:
        await asyncio.sleep(0)
        raise RuntimeError("root failed")

    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        await runner._run_root_until_fatal(coordinator, root(), "root")


@pytest.mark.asyncio
async def test_interrupted_stream_attachment_cancels_and_joins_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    attaching = asyncio.Event()
    settled = asyncio.Event()

    async def background() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            settled.set()

    class Stream:
        def __init__(self) -> None:
            self.run_loop_task = asyncio.create_task(background())

        def cancel(self, mode: str) -> None:
            assert mode == "immediate"
            self.run_loop_task.cancel()

    stream = Stream()
    monkeypatch.setattr(execution.Runner, "run_streamed", lambda *_a, **_kw: stream)

    async def attach(*_args: Any) -> None:
        attaching.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(coordinator, "attach_stream", attach)
    cycle = asyncio.create_task(
        execution._run_cycle(
            MagicMock(),
            coordinator,
            "root",
            input_data="task",
            run_config=MagicMock(),
            context={},
            max_turns=5,
            session=None,
            interactive=False,
            event_sink=None,
            hooks=None,
        )
    )
    await attaching.wait()
    await asyncio.sleep(0)
    cycle.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cycle
    assert settled.is_set()
    assert stream.run_loop_task.done()


@pytest.mark.asyncio
async def test_audit_failure_waits_for_root_cleanup_without_recancelling() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    started, cleaning, release, settled = (asyncio.Event() for _ in range(4))

    async def root() -> None:
        try:
            started.set()
            await asyncio.Event().wait()
        finally:
            cleaning.set()
            await release.wait()
            settled.set()

    run = asyncio.create_task(runner._run_root_until_fatal(coordinator, root(), "root"))
    await started.wait()
    coordinator.fail_scan(AuditUnavailableError("audit unavailable"))
    await cleaning.wait()
    await asyncio.sleep(0)
    assert not run.done()
    release.set()
    with pytest.raises(AuditUnavailableError):
        await run
    assert settled.is_set()


@pytest.mark.asyncio
async def test_tool_audit_error_escapes_generic_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    stream = _CleanStream()
    stream.run_loop_exception = AuditUnavailableError("tool audit unavailable")
    monkeypatch.setattr(execution.Runner, "run_streamed", lambda *_a, **_kw: stream)

    async def root() -> None:
        try:
            await execution._run_cycle(
                MagicMock(),
                coordinator,
                "root",
                input_data="task",
                run_config=MagicMock(),
                context={},
                max_turns=5,
                session=None,
                interactive=False,
                event_sink=None,
                hooks=None,
            )
        except Exception:  # noqa: BLE001
            pytest.fail("ordinary exception handler swallowed the audit failure")

    with pytest.raises(AuditUnavailableError, match="tool audit unavailable"):
        await runner._run_root_until_fatal(coordinator, root(), "root")


@pytest.mark.asyncio
async def test_child_mailbox_audit_error_stops_root(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    monkeypatch.setattr(execution, "open_agent_session", lambda *_args: None)

    async def fail_mailbox(*_args: Any, **_kwargs: Any) -> None:
        raise AuditUnavailableError("mailbox audit unavailable")

    monkeypatch.setattr(coordinator, "consume_pending", fail_mailbox)
    await execution._start_child_runner(
        parent_ctx={},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=MagicMock(),
        max_turns=5,
        interactive=False,
        child_agent=MagicMock(),
        child_id="child",
        name="recon",
        parent_id="root",
        task="task",
        skills=[],
        initial_input="task",
    )

    async def root() -> None:
        await asyncio.Event().wait()

    with pytest.raises(AuditUnavailableError, match="mailbox audit unavailable"):
        await asyncio.wait_for(runner._run_root_until_fatal(coordinator, root(), "root"), 5)


@pytest.mark.asyncio
async def test_cancelled_audit_handoff_stops_scan() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    class Gateway:
        async def record_expired_ask(self, **_kwargs: Any) -> None:
            raise asyncio.CancelledError

    decision = InterceptionDecision(
        rule=InterceptionRule(id="r", field="tool_name", pattern="x", action="ask"),
        action="ask",
    )
    with pytest.raises(AuditUnavailableError, match="timeout audit unavailable"):
        await execution._record_expired_ask(Gateway(), decision, "x", "{}", coordinator)
    assert isinstance(coordinator.fatal_error, AuditUnavailableError)
    assert not coordinator.audit_handoffs


@pytest.mark.asyncio
async def test_success_waits_for_inflight_audit_handoff() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    started, release = asyncio.Event(), asyncio.Event()

    class Gateway:
        async def record_expired_ask(self, **_kwargs: Any) -> None:
            started.set()
            await release.wait()

    decision = InterceptionDecision(
        rule=InterceptionRule(id="r", field="tool_name", pattern="x", action="ask"),
        action="ask",
    )

    async def child() -> None:
        await execution._record_expired_ask(Gateway(), decision, "x", "{}", coordinator)

    child_task = asyncio.create_task(child())
    await coordinator.attach_runtime("child", task=child_task)

    async def root() -> None:
        await started.wait()

    run = asyncio.create_task(runner._run_root_until_fatal(coordinator, root(), "root"))
    await started.wait()
    await asyncio.sleep(0)
    assert not run.done()
    release.set()
    await asyncio.wait_for(run, 5)
    assert not coordinator.audit_handoffs


@pytest.mark.asyncio
async def test_cancellation_during_cleanup_preserves_audit_failure() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    started, cleaning, release = (asyncio.Event() for _ in range(3))

    async def root() -> None:
        try:
            started.set()
            await asyncio.Event().wait()
        finally:
            cleaning.set()
            await release.wait()

    run = asyncio.create_task(runner._run_root_until_fatal(coordinator, root(), "root"))
    await started.wait()
    coordinator.fail_scan(AuditUnavailableError("audit unavailable"))
    await cleaning.wait()
    run.cancel()
    release.set()
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        await asyncio.wait_for(run, 5)


@pytest.mark.asyncio
async def test_parallel_tool_audit_error_reaches_root(monkeypatch: pytest.MonkeyPatch) -> None:
    from strix.tools.exploitation import tool as exploitation  # noqa: PLC0415
    from strix.tools.proxy import tools as proxy_tools  # noqa: PLC0415
    from strix.tools.reporting import tool as reporting  # noqa: PLC0415

    async def audit_failure(*_args: Any, **_kwargs: Any) -> None:
        raise AuditUnavailableError("tool audit unavailable")

    async def client(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(reporting, "_verify_http_exchange_ids", audit_failure)
    monkeypatch.setattr(proxy_tools, "resolve_proxy_client", client)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    with pytest.raises(AuditUnavailableError, match="tool audit unavailable"):
        await runner._run_root_until_fatal(
            coordinator, exploitation._verify_all(MagicMock(), ["exchange"]), "root"
        )


@pytest.mark.asyncio
async def test_failed_inflight_handoff_overrides_root_success() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    started, release = asyncio.Event(), asyncio.Event()

    class Gateway:
        async def record_expired_ask(self, **_kwargs: Any) -> None:
            started.set()
            await release.wait()
            raise RuntimeError("write failed")

    decision = InterceptionDecision(
        rule=InterceptionRule(id="r", field="tool_name", pattern="x", action="ask"),
        action="ask",
    )

    async def child() -> None:
        await execution._record_expired_ask(Gateway(), decision, "x", "{}", coordinator)

    task = asyncio.create_task(child())
    await coordinator.attach_runtime("child", task=task)

    async def root() -> None:
        await started.wait()

    run = asyncio.create_task(runner._run_root_until_fatal(coordinator, root(), "root"))
    await started.wait()
    await asyncio.sleep(0)
    release.set()
    with pytest.raises(AuditUnavailableError, match="timeout audit unavailable"):
        await asyncio.wait_for(run, 5)


@pytest.mark.asyncio
async def test_completed_root_signals_shutdown_before_joining_descendants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    joined = False

    async def join(_root_id: str) -> None:
        nonlocal joined
        assert coordinator.shutdown_requested
        joined = True

    async def root() -> None:
        return None

    monkeypatch.setattr(coordinator, "cancel_descendants", join)
    await runner._run_root_until_fatal(coordinator, root(), "root")
    assert joined
