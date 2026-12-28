"""The ``pre_agent`` hook runs on a ready sandbox before any model turn."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import types
from typing import Any

import httpx
import pytest
from openai import RateLimitError

from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.hooks import BudgetExceededError
from strix.core.interception import AuditUnavailableError
from strix.report.state import ReportState
from strix.runtime import session_manager
from strix.tools.mcp import McpRegistry


_wiring: Any = importlib.import_module("tests.test_runner_mcp")


class _RefusedError(Exception):
    def __init__(self, message: str, *, role: str) -> None:
        super().__init__(message)
        self.role = role


def _scan_coro(hook: Any, **kwargs: Any) -> Any:
    return runner.run_recon_scan(
        scan_config={
            "targets": [],
            "user_instructions": "base",
            "run_rules": "Stay in scope.",
            "barred_skills": {},
            "barred_skills": {},
        },
        scan_id="pre-agent",
        image="img",
        model="openai/gpt-4o",
        mcp_connection_requests=[],
        pre_agent=hook,
        **kwargs,
    )


def _scan(hook: Any, **kwargs: Any) -> Any:
    return asyncio.run(_scan_coro(hook, **kwargs))


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> dict[str, Any]:
    _wiring._wire_runner(monkeypatch, tmp_path)
    bundle = {"client": object(), "session": "box", "caido_client": None}
    record: dict[str, Any] = {"bundle": bundle}

    class Session:
        def __init__(self) -> None:
            self.items: list[Any] = []

        async def get_items(self, limit: int | None = None) -> list[Any]:
            return self.items[-limit:] if limit else list(self.items)

        async def add_items(self, items: list[Any]) -> None:
            self.items.extend(items)

        def close(self) -> None:
            pass

    sessions: dict[str, Session] = {}
    monkeypatch.setattr(
        runner, "open_agent_session", lambda aid, _path: sessions.setdefault(aid, Session())
    )

    async def _create(*_a: Any, **_k: Any) -> dict[str, Any]:
        return record["bundle"]

    def _task(config: dict[str, Any]) -> str:
        record["config"] = config
        return "task"

    async def _loop(**_kwargs: Any) -> None:
        record["agent_ran"] = True

    async def _coverage(*_a: Any, **_k: Any) -> None:
        record["coverage_ran"] = True

    async def _capture(*_a: Any, **_k: Any) -> None:
        record["traffic_captured"] = True

    monkeypatch.setattr(session_manager, "create_or_reuse", _create)
    monkeypatch.setattr(runner, "build_root_task", _task)
    monkeypatch.setattr(runner, "run_agent_loop", _loop)
    monkeypatch.setattr(runner, "_run_coverage_on_exit", _coverage)
    monkeypatch.setattr(runner, "_capture_gateway_coverage", _capture)
    return record


def test_saved_operator_message_wakes_resumed_interactive_root(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]

    class Session:
        def __init__(self) -> None:
            self.items: list[Any] = []

        async def add_items(self, items: list[Any]) -> None:
            self.items.extend(items)

        def close(self) -> None:
            pass

    sessions: dict[str, Session] = {}
    monkeypatch.setattr(
        runner, "open_agent_session", lambda aid, _path: sessions.setdefault(aid, Session())
    )
    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "waiting"},
                "parent_of": {"root": None},
                "names": {"root": "Root Agent"},
                "metadata": {"root": {"task": "task", "skills": []}},
                "pending_counts": {"root": 1},
                "mailboxes": {"root": [{"from": "user", "content": "Do not use the network"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()

    _scan(None, interactive=True, cleanup_on_exit=False)

    assert loop["start_parked"] is False
    assert loop["coordinator"].statuses["root"] == "running"
    assert sessions["root"].items == [{"role": "user", "content": "Do not use the network"}]


def test_resume_after_exit_at_delivery_snapshot(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    path = tmp_path / "agents.json"
    path.write_text(
        json.dumps(
            {
                "statuses": {"root": "waiting"},
                "parent_of": {"root": None},
                "names": {"root": "Root Agent"},
                "metadata": {"root": {"task": "task", "skills": []}},
                "pending_counts": {"root": 1},
                "mailboxes": {"root": [{"from": "user", "content": "Continue"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()
    original = AgentCoordinator.consume_pending
    saved: dict[str, Any] = {}

    async def exit_after_delivery(self: Any, agent_id: str, **kwargs: Any) -> Any:
        result = await original(self, agent_id, **kwargs)
        saved.update(json.loads(path.read_text()))
        return result

    monkeypatch.setattr(AgentCoordinator, "consume_pending", exit_after_delivery)
    _scan(None, interactive=True, cleanup_on_exit=False)

    assert saved["statuses"]["root"] == "running"
    assert not saved["mailboxes"].get("root")
    path.write_text(json.dumps(saved))
    monkeypatch.setattr(AgentCoordinator, "consume_pending", original)
    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    _scan(None, interactive=True, cleanup_on_exit=False)
    assert loop["start_parked"] is False
    assert loop["coordinator"].statuses["root"] == "running"


def test_resume_instruction_survives_exit_before_delivery(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    path = tmp_path / "agents.json"
    path.write_text(
        json.dumps(
            {
                "statuses": {"root": "waiting"},
                "parent_of": {"root": None},
                "names": {"root": "root"},
                "metadata": {"root": {}},
            }
        )
    )
    (tmp_path / "agents.db").touch()
    original = AgentCoordinator.queue_resume_instruction
    consume = AgentCoordinator.consume_pending
    saved: dict[str, Any] = {}
    delivered: dict[str, Any] = {}

    async def capture_queue(self: Any, agent_id: str, instruction: str) -> None:
        await original(self, agent_id, instruction)
        saved.update(json.loads(path.read_text()))

    async def instruction(_session: Any, _new_sandbox: bool) -> str:
        return "exclude target A"

    async def capture_delivery(self: Any, agent_id: str, **kwargs: Any) -> Any:
        result = await consume(self, agent_id, **kwargs)
        delivered.update(json.loads(path.read_text()))
        return result

    monkeypatch.setattr(AgentCoordinator, "queue_resume_instruction", capture_queue)
    monkeypatch.setattr(AgentCoordinator, "consume_pending", capture_delivery)
    _scan(instruction, interactive=True, cleanup_on_exit=False)
    assert saved["mailboxes"]["root"][0]["content"] == "exclude target A"
    assert delivered["statuses"]["root"] == "running"
    assert not delivered["mailboxes"].get("root")
    path.write_text(json.dumps(saved))
    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    _scan(None, interactive=True, cleanup_on_exit=False)
    assert not loop["start_parked"]
    assert loop["session"].items[-1]["content"] == "exclude target A"


def test_operator_paused_resume_blocks_exit_coverage(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    teardown_calls: list[bool] = []
    monkeypatch.setattr(
        runner, "setup_scan_logging", lambda _path: lambda: teardown_calls.append(True)
    )
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "budget_paused"},
                "parent_of": {"root": None},
                "names": {"root": "Root Agent"},
                "metadata": {"root": {"task": "task", "skills": []}},
                "budget_paused": True,
                "operator_paused": True,
            }
        )
    )
    (tmp_path / "agents.db").touch()

    with pytest.raises(RuntimeError, match="operator-paused scan in headless mode"):
        _scan(None, cleanup_on_exit=False, run_coverage_worker_on_exit=True)

    assert "coverage_ran" not in seen
    assert teardown_calls == [True]
    assert json.loads((tmp_path / "agents.json").read_text())["statuses"]["root"] == "budget_paused"


async def test_failure_capture_preserves_retry_state(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = types.ModuleType("recon_engine.backends.gateway_capture_client")

    async def persist(_scan_id: str, run_dir: Any) -> None:
        (run_dir / "gateway_endpoints.json").write_text("traffic")

    module.persist_gateway_coverage = persist  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    previous = tmp_path / "gateway_endpoints.json"
    previous.write_text("previous")
    await runner._capture_gateway_coverage("scan", tmp_path, failed_attempt=True)
    await runner._capture_gateway_coverage("scan", tmp_path, failed_attempt=True)
    assert previous.read_text() == "previous"
    captures = list((tmp_path / "failed-attempt-traffic").glob("*/gateway_endpoints.json"))
    assert len(captures) == 2
    assert all(capture.read_text() == "traffic" for capture in captures)


def test_saved_messages_wake_children_and_reset_root_recovery(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    observed: dict[str, Any] = {}

    async def capture_children(**kwargs: Any) -> None:
        coordinator = kwargs["coordinator"]
        observed["status"] = coordinator.statuses["child"]
        observed["mail"] = coordinator.runtimes["child"].session.items[:]
        observed["recovery"] = dict(coordinator.recovery_counts)
        observed["idle"] = dict(coordinator.idle_resume_counts)

    monkeypatch.setattr(runner, "respawn_subagents", capture_children)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "waiting", "child": "waiting"},
                "parent_of": {"root": None, "child": "root"},
                "names": {"root": "root", "child": "child"},
                "metadata": {"root": {}, "child": {}},
                "pending_counts": {"root": 1, "child": 1},
                "mailboxes": {
                    "root": [{"from": "user", "content": "continue"}],
                    "child": [{"from": "root", "content": "check again"}],
                },
                "recovery_counts": {"root": 3},
                "idle_resume_counts": {"root": 3},
            }
        )
    )
    (tmp_path / "agents.db").touch()

    _scan(None, interactive=True, cleanup_on_exit=False)

    assert observed["status"] == "running"
    assert "check again" in observed["mail"][0]["content"]
    assert "root" not in observed["recovery"]
    assert "root" not in observed["idle"]


def test_saved_child_messages_precede_new_scope(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    observed: list[Any] = []

    async def capture_children(**kwargs: Any) -> None:
        observed.extend(kwargs["coordinator"].runtimes["child"].session.items)

    monkeypatch.setattr(runner, "respawn_subagents", capture_children)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "running", "child": "running"},
                "parent_of": {"root": None, "child": "root"},
                "names": {"root": "root", "child": "child"},
                "metadata": {"root": {}, "child": {}},
                "pending_counts": {"child": 1},
                "mailboxes": {"child": [{"from": "root", "content": "include target A"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()
    asyncio.run(
        runner.run_recon_scan(
            scan_config={
                "targets": [],
                "resume_child_instruction": "exclude target A",
                "run_rules": "Stay in scope.",
                "barred_skills": {},
            },
            scan_id="pre-agent",
            image="img",
            model="openai/gpt-4o",
            mcp_connection_requests=[],
            interactive=True,
            cleanup_on_exit=False,
        )
    )
    assert "include target A" in observed[0]["content"]
    assert observed[1]["content"] == "exclude target A"


@pytest.mark.parametrize("status", ["failed", "crashed", "stopped"])
def test_budget_pause_preserves_root_gate(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    assert seen["bundle"]
    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": status},
                "parent_of": {"root": None},
                "names": {"root": "root"},
                "metadata": {"root": {}},
                "budget_paused": True,
                "operator_paused": True,
                "pending_counts": {"root": 1},
                "mailboxes": {"root": [{"from": "child", "content": "finished"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()
    _scan(None, interactive=True, cleanup_on_exit=False)
    coordinator = loop["coordinator"]
    assert loop["start_parked"]
    assert coordinator.statuses["root"] == status
    assert coordinator.pending_counts["root"] == 1
    asyncio.run(coordinator.resume_budget())
    assert coordinator.statuses["root"] == status


@pytest.mark.parametrize("sender, wakes", [("child", False), ("user", True)])
def test_failed_root_waits_for_user_on_restore(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch, sender: str, wakes: bool
) -> None:
    assert seen["bundle"]
    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "failed"},
                "parent_of": {"root": None},
                "names": {"root": "root"},
                "metadata": {"root": {}},
                "pending_counts": {"root": 1},
                "mailboxes": {"root": [{"from": sender, "content": "new information"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()

    _scan(None, interactive=True, cleanup_on_exit=False)

    coordinator = loop["coordinator"]
    assert loop["start_parked"] is not wakes
    assert coordinator.statuses["root"] == ("running" if wakes else "failed")
    assert coordinator.pending_counts["root"] == (0 if wakes else 1)


def test_resume_instruction_extends_legacy_budget_pause(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]

    class Report:
        scan_ended_exit_reason = None

        def get_total_llm_cost(self) -> float:
            return 1.0

    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    async def instruction(_session: Any, _new_sandbox: bool) -> str:
        return "continue"

    monkeypatch.setattr(runner, "get_global_report_state", Report)
    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "budget_paused"},
                "parent_of": {"root": None},
                "names": {"root": "Root Agent"},
                "metadata": {"root": {"task": "task", "skills": []}},
                "budget_paused": True,
            }
        )
    )
    (tmp_path / "agents.db").touch()

    _scan(instruction, interactive=True, cleanup_on_exit=False)

    assert loop["start_parked"] is False
    assert loop["coordinator"].statuses["root"] == "running"
    assert not loop["coordinator"].budget_paused
    assert loop["session"].items[-1]["content"] == "continue"


def test_saved_user_message_extends_legacy_budget_pause(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]

    class Report:
        scan_ended_exit_reason = None

        def get_total_llm_cost(self) -> float:
            return 1.0

    loop: dict[str, Any] = {}

    async def capture_loop(**kwargs: Any) -> None:
        loop.update(kwargs)

    monkeypatch.setattr(runner, "get_global_report_state", Report)
    monkeypatch.setattr(runner, "run_agent_loop", capture_loop)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "budget_paused"},
                "parent_of": {"root": None},
                "names": {"root": "root"},
                "metadata": {"root": {}},
                "budget_paused": True,
                "pending_counts": {"root": 1},
                "mailboxes": {"root": [{"from": "user", "content": "continue"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()

    _scan(None, interactive=True, cleanup_on_exit=False)

    assert loop["start_parked"] is False
    assert loop["coordinator"].statuses["root"] == "running"
    assert not loop["coordinator"].budget_paused
    assert loop["session"].items[-1]["content"] == "continue"


def test_saved_child_user_message_extends_legacy_budget_pause(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]

    class Report:
        scan_ended_exit_reason = None

        def get_total_llm_cost(self) -> float:
            return 1.0

    observed: dict[str, Any] = {}

    async def capture_children(**kwargs: Any) -> None:
        coordinator = kwargs["coordinator"]
        observed["coordinator"] = coordinator
        observed["items"] = coordinator.runtimes["child"].session.items[:]

    monkeypatch.setattr(runner, "get_global_report_state", Report)
    monkeypatch.setattr(runner, "respawn_subagents", capture_children)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "budget_paused", "child": "waiting"},
                "parent_of": {"root": None, "child": "root"},
                "names": {"root": "root", "child": "child"},
                "metadata": {"root": {}, "child": {}},
                "budget_paused": True,
                "pending_counts": {"child": 1},
                "mailboxes": {"child": [{"from": "user", "content": "continue child"}]},
            }
        )
    )
    (tmp_path / "agents.db").touch()

    _scan(None, interactive=True, cleanup_on_exit=False)

    assert not observed["coordinator"].budget_paused
    assert observed["coordinator"].statuses["child"] == "running"
    assert observed["items"][-1]["content"] == "continue child"


def test_its_text_joins_the_instructions_and_only_one_call_sees_a_new_sandbox(
    seen: dict[str, Any], tmp_path: Any
) -> None:
    calls: list[tuple[Any, bool]] = []

    async def hook(session: Any, new_sandbox: bool) -> str:
        calls.append((session, new_sandbox))
        return "signed in as admin"

    _scan(hook, cleanup_on_exit=False)
    assert seen["config"]["user_instructions"] == "base\n\nsigned in as admin"
    assert seen["agent_ran"]

    (tmp_path / "agents.db").touch()  # the second call resumes the first
    _scan(hook, cleanup_on_exit=False)
    assert calls == [("box", True), ("box", False)]
    assert seen["config"]["resume_instruction"] == "signed in as admin"


def test_failed_resume_instruction_blocks_agent_and_coverage(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def hook(_session: Any, _new_sandbox: bool) -> str:
        return "restrict scope"

    _scan(hook, cleanup_on_exit=False)
    (tmp_path / "agents.db").touch()
    seen.pop("agent_ran")

    async def fail_delivery(*_args: Any) -> None:
        raise RuntimeError("instruction write failed")

    monkeypatch.setattr(AgentCoordinator, "queue_resume_instruction", fail_delivery)
    with pytest.raises(RuntimeError, match="instruction write failed"):
        _scan(hook, run_coverage_worker_on_exit=True)
    assert "agent_ran" not in seen
    assert "coverage_ran" not in seen
    assert seen["traffic_captured"]


def test_failed_saved_message_delivery_blocks_agent_and_coverage(
    seen: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def hook(_session: Any, _new_sandbox: bool) -> str:
        return "restrict scope"

    _scan(hook, cleanup_on_exit=False)
    (tmp_path / "agents.db").touch()
    seen.pop("agent_ran")

    async def fail_delivery(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("mailbox write failed")

    monkeypatch.setattr(runner.AgentCoordinator, "consume_pending", fail_delivery)
    with pytest.raises(RuntimeError, match="mailbox write failed"):
        _scan(hook, run_coverage_worker_on_exit=True)
    assert "agent_ran" not in seen
    assert "coverage_ran" not in seen


def test_a_refusal_leaves_unchanged_and_nothing_else_runs(seen: dict[str, Any]) -> None:
    refusal = _RefusedError("login check failed", role="admin")

    async def hook(_session: Any, _new_sandbox: bool) -> str:
        raise refusal

    with pytest.raises(_RefusedError) as raised:
        _scan(hook, run_coverage_worker_on_exit=True)

    assert raised.value is refusal
    assert "agent_ran" not in seen
    assert "coverage_ran" not in seen
    assert "config" not in seen


def _rate_limited() -> RateLimitError:
    request = httpx.Request("POST", "http://model.invalid")
    return RateLimitError("slow down", response=httpx.Response(429, request=request), body=None)


@pytest.mark.parametrize("error", [BudgetExceededError("spent"), _rate_limited()])
def test_a_hook_error_the_scan_normally_absorbs_still_reaches_the_caller(
    seen: dict[str, Any], error: Exception
) -> None:
    async def hook(_session: Any, _new_sandbox: bool) -> str:
        raise error

    with pytest.raises(type(error)) as raised:
        _scan(hook, run_coverage_worker_on_exit=True)

    assert raised.value is error
    assert "agent_ran" not in seen
    assert "coverage_ran" not in seen


@pytest.mark.parametrize("error", [BudgetExceededError("spent"), _rate_limited()])
def test_an_interrupt_inside_a_stop_handler_stays_the_scans_outcome(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """A budget or rate-limit stop absorbs its error, so an interrupt there is the outcome."""
    order: list[str] = []
    coordinator = AgentCoordinator()
    original_set_status = coordinator.set_status

    async def stop_loop(**_kwargs: Any) -> None:
        raise error

    async def set_status(agent_id: str, status: str) -> None:
        if status != "stopped":
            await original_set_status(agent_id, status)
            return
        # The operator cancels while the handler writes its final status.
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    def failing_snapshot() -> None:
        order.append("snapshot")
        raise OSError("cannot write the snapshot")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "run_agent_loop", stop_loop)
    monkeypatch.setattr(coordinator, "set_status", set_status)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    with pytest.raises(asyncio.CancelledError):
        _scan(
            None,
            coordinator=coordinator,
            cleanup_on_exit=False,
            run_coverage_worker_on_exit=True,
            post_scan=failing_snapshot,
        )

    assert order == ["snapshot", "cleanup"]
    assert not seen.get("coverage_ran")
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.mark.parametrize("coverage_enabled", [False, True])
def test_audit_failure_captures_passive_traffic_without_active_coverage(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, coverage_enabled: bool
) -> None:
    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(runner._SandboxHeartbeat, "start", lambda *_args: None)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(None, run_coverage_worker_on_exit=coverage_enabled)
    assert seen.get("traffic_captured") is True
    assert not seen.get("coverage_ran")


def test_cancellation_during_passive_capture_preserves_audit_failure(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    async def cancel_capture(*_args: Any, **_kwargs: Any) -> None:
        seen["traffic_captured"] = True
        order.append("passive_capture")
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(runner, "_capture_gateway_coverage", cancel_capture)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(
            None,
            run_coverage_worker_on_exit=True,
            post_scan=lambda: order.append("snapshot"),
        )
    assert seen["traffic_captured"]
    assert not seen.get("coverage_ran")
    assert order == ["passive_capture", "snapshot", "cleanup"]
    assert seen["bundle"]["_heartbeat"].stopped


def test_post_scan_runs_before_cleanup_when_scan_fails(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    order: list[str] = []

    async def fail_loop(**_kwargs: Any) -> None:
        raise RuntimeError("scan failed")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(RuntimeError, match="scan failed"):
        _scan(None, post_scan=lambda: order.append("snapshot"))
    assert order == ["snapshot", "cleanup"]


def test_cancellation_during_coverage_snapshots_then_cleans_up(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    order: list[str] = []

    async def cancel_coverage(*_args: Any, **_kwargs: Any) -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "_run_coverage_on_exit", cancel_coverage)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(asyncio.CancelledError):
        _scan(
            None,
            run_coverage_worker_on_exit=True,
            post_scan=lambda: order.append("snapshot"),
        )
    assert order == ["snapshot", "cleanup"]


def test_operator_cancellation_stops_coverage_before_snapshot_and_teardown(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    async def coverage(*_args: Any, **_kwargs: Any) -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            order.append("coverage_cancelled")
            raise

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("sandbox_cleanup")

    original_heartbeat_stop = runner._SandboxHeartbeat.stop

    async def heartbeat_stop(heartbeat: Any) -> None:
        order.append("heartbeat_stop")
        await original_heartbeat_stop(heartbeat)

    monkeypatch.setattr(runner, "_run_coverage_on_exit", coverage)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    monkeypatch.setattr(runner._SandboxHeartbeat, "stop", heartbeat_stop)
    with pytest.raises(asyncio.CancelledError):
        _scan(
            None,
            run_coverage_worker_on_exit=True,
            post_scan=lambda: order.append("snapshot"),
        )

    assert order == [
        "coverage_cancelled",
        "snapshot",
        "sandbox_cleanup",
        "heartbeat_stop",
    ]
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.mark.parametrize("cancel_at", ["mcp_close", "coordinator_snapshot"])
def test_cancellation_before_coverage_still_snapshots_and_cleans_up(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, cancel_at: str
) -> None:
    assert seen["bundle"]

    order: list[str] = []

    async def cancel(*_args: Any, **_kwargs: Any) -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    coordinator = AgentCoordinator()
    if cancel_at == "mcp_close":
        monkeypatch.setattr(McpRegistry, "close", cancel)
    else:
        monkeypatch.setattr(coordinator, "_maybe_snapshot", cancel)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(asyncio.CancelledError):
        _scan(
            None,
            coordinator=coordinator,
            post_scan=lambda: order.append("snapshot"),
        )
    assert order == ["snapshot", "cleanup"]


def test_post_scan_cancellation_still_cleans_up(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    def cancel_snapshot() -> None:
        order.append("snapshot")
        raise asyncio.CancelledError

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(asyncio.CancelledError):
        _scan(None, cleanup_on_exit=False, post_scan=cancel_snapshot)
    assert order == ["snapshot", "cleanup"]
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.mark.parametrize(
    "cancel_at",
    ["cancel_descendants", "mcp_close", "coordinator_snapshot", "coverage", "cleanup", "heartbeat"],
)
def test_every_teardown_await_settles_after_cancellation(  # noqa: PLR0915 - await matrix
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, cancel_at: str
) -> None:

    order: list[str] = []
    coordinator = AgentCoordinator()

    async def cancel(name: str) -> None:
        order.append(name)
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    original_cancel_descendants = coordinator.cancel_descendants
    descendant_calls = 0

    async def cancel_descendants(agent_id: str) -> None:
        nonlocal descendant_calls
        descendant_calls += 1
        if cancel_at == "cancel_descendants" and descendant_calls == 3:
            await cancel("cancel_descendants")
            return
        await original_cancel_descendants(agent_id)

    original_close = McpRegistry.close

    async def close(registry: McpRegistry) -> None:
        if cancel_at == "mcp_close":
            await cancel("mcp_close")
            return
        await original_close(registry)

    original_snapshot = coordinator._maybe_snapshot

    async def snapshot() -> None:
        if cancel_at == "coordinator_snapshot":
            await cancel("coordinator_snapshot")
            return
        await original_snapshot()

    async def coverage(*_args: Any, **_kwargs: Any) -> None:
        if cancel_at == "coverage":
            await cancel("coverage")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")
        if cancel_at == "cleanup":
            await cancel("cleanup_cancel")

    original_heartbeat_stop = runner._SandboxHeartbeat.stop

    async def heartbeat_stop(heartbeat: Any) -> None:
        order.append("heartbeat")
        await original_heartbeat_stop(heartbeat)
        if cancel_at == "heartbeat":
            await cancel("heartbeat_cancel")

    monkeypatch.setattr(coordinator, "cancel_descendants", cancel_descendants)
    monkeypatch.setattr(McpRegistry, "close", close)
    monkeypatch.setattr(coordinator, "_maybe_snapshot", snapshot)
    monkeypatch.setattr(runner, "_run_coverage_on_exit", coverage)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    monkeypatch.setattr(runner._SandboxHeartbeat, "stop", heartbeat_stop)

    with pytest.raises(asyncio.CancelledError):
        _scan(
            None,
            coordinator=coordinator,
            run_coverage_worker_on_exit=True,
            post_scan=lambda: order.append("snapshot"),
        )

    assert "snapshot" in order
    assert "cleanup" in order
    assert "heartbeat" in order
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("raise_at", ["mcp_close", "coordinator_snapshot", "cleanup"])
def test_process_interrupt_in_teardown_finishes_the_remaining_steps(
    seen: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    raise_at: str,
    interrupt: type[BaseException],
) -> None:
    """asyncio rethrows these out of a task, so teardown has to catch them inside it."""
    order: list[str] = []
    coordinator = AgentCoordinator()

    async def close(_registry: McpRegistry) -> None:
        if raise_at == "mcp_close":
            raise interrupt

    async def snapshot() -> None:
        if raise_at == "coordinator_snapshot":
            raise interrupt

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")
        if raise_at == "cleanup":
            raise interrupt

    original_heartbeat_stop = runner._SandboxHeartbeat.stop

    async def heartbeat_stop(heartbeat: Any) -> None:
        order.append("heartbeat")
        await original_heartbeat_stop(heartbeat)

    monkeypatch.setattr(McpRegistry, "close", close)
    monkeypatch.setattr(coordinator, "_maybe_snapshot", snapshot)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    monkeypatch.setattr(runner._SandboxHeartbeat, "stop", heartbeat_stop)

    async def drive() -> str:
        with pytest.raises(interrupt):
            await _scan_coro(
                None,
                coordinator=coordinator,
                # An interrupt before the release marks the phase abnormal, which releases a
                # retained sandbox on its own; interrupting the release itself needs one
                # asked for.
                cleanup_on_exit=(raise_at == "cleanup"),
                post_scan=lambda: order.append("snapshot"),
            )
        return "the scan carried the interrupt"

    try:
        carried = asyncio.run(drive())
    except BaseException as exc:  # noqa: BLE001 - what a rethrow out of a task looks like
        # An interrupt raised inside a teardown task and not caught there reaches the event
        # loop, leaves through run_until_complete, and abandons the rest of teardown.
        pytest.fail(f"{type(exc).__name__} left the event loop; teardown reached {order}")
    assert carried == "the scan carried the interrupt"
    assert order == ["snapshot", "cleanup", "heartbeat"]
    assert seen["bundle"]["_heartbeat"].stopped


def test_scan_cancelled_from_outside_waits_for_pending_cleanup(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelling the scan task joins the teardown step that is already in flight."""
    order: list[str] = []
    cleanup_running = asyncio.Event()

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup_started")
        cleanup_running.set()
        await asyncio.sleep(0.05)
        order.append("cleanup_finished")

    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    async def drive() -> None:
        scan = asyncio.ensure_future(_scan_coro(None, post_scan=lambda: order.append("snapshot")))
        await cleanup_running.wait()
        scan.cancel()
        with pytest.raises(asyncio.CancelledError):
            await scan

    asyncio.run(drive())

    assert order == ["snapshot", "cleanup_started", "cleanup_finished"]
    assert seen["bundle"]["_heartbeat"].stopped


def test_teardown_failure_surfaces_while_the_caller_handles_its_own_exception(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan's own outcome decides this, not the caller's ambient exception state."""
    assert seen["bundle"]
    order: list[str] = []

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")
        raise RuntimeError("cleanup failed")

    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    def caller_fails() -> None:
        raise ValueError("the caller's own failure")

    async def drive() -> None:
        try:
            caller_fails()
        except ValueError:
            await _scan_coro(None, post_scan=lambda: order.append("snapshot"))

    with pytest.raises(RuntimeError, match="cleanup failed"):
        asyncio.run(drive())
    assert order == ["snapshot", "cleanup"]


def test_post_scan_failure_releases_the_sandbox_and_surfaces_after_cleanup(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    def failing_snapshot() -> None:
        order.append("snapshot")
        raise OSError("cannot write the snapshot")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(OSError, match="cannot write the snapshot"):
        _scan(None, cleanup_on_exit=False, post_scan=failing_snapshot)
    assert order == ["snapshot", "cleanup"]
    assert seen["bundle"]["_heartbeat"].stopped


def test_scan_failure_stays_primary_over_a_post_scan_failure(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert seen["bundle"]
    order: list[str] = []

    async def fail_loop(**_kwargs: Any) -> None:
        raise RuntimeError("scan failed")

    def failing_snapshot() -> None:
        order.append("snapshot")
        raise OSError("cannot write the snapshot")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(RuntimeError, match="scan failed"):
        _scan(None, post_scan=failing_snapshot)
    assert order == ["snapshot", "cleanup"]


def test_audit_failure_stays_primary_over_post_scan_cancellation(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    def cancel_snapshot() -> None:
        order.append("snapshot")
        raise asyncio.CancelledError

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(None, cleanup_on_exit=False, post_scan=cancel_snapshot)
    assert order == ["snapshot", "cleanup"]
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.fixture
def quick_teardown_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_TEARDOWN_STEP_DEADLINE_S", 0.05)
    monkeypatch.setattr(runner, "_TEARDOWN_ABANDON_GRACE_S", 0.05)


@pytest.mark.usefixtures("quick_teardown_deadline")
def test_a_hung_step_before_the_snapshot_is_abandoned_and_fails_the_phase(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that never finishes must not cost the snapshot, or keep the sandbox."""
    order: list[str] = []

    async def never_closes(_registry: McpRegistry) -> None:
        order.append("mcp_close_started")
        await asyncio.Event().wait()

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(McpRegistry, "close", never_closes)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    # cleanup_on_exit=False: the abandoned step may still be working inside the sandbox, so
    # the phase is abnormal and the sandbox is released rather than kept for the next phase.
    with pytest.raises(TimeoutError, match="did not finish within"):
        _scan(
            None,
            cleanup_on_exit=False,
            run_coverage_worker_on_exit=True,
            post_scan=lambda: order.append("snapshot"),
        )

    assert order == ["mcp_close_started", "snapshot", "cleanup"]
    # The probes would mix their traffic into the evidence next to the abandoned step.
    assert not seen.get("coverage_ran")
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.mark.usefixtures("quick_teardown_deadline")
def test_the_sandbox_release_is_waited_out_rather_than_abandoned(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A deadline on the release would hand a half-deleted sandbox back to the reaper."""
    order: list[str] = []

    async def slow_cleanup(*_args: Any, **_kwargs: Any) -> None:
        # Far past the step deadline this fixture sets for the steps that have one.
        await asyncio.sleep(0.2)
        order.append("cleanup_finished")

    original_heartbeat_stop = runner._SandboxHeartbeat.stop

    async def heartbeat_stop(heartbeat: Any) -> None:
        order.append("heartbeat")
        await original_heartbeat_stop(heartbeat)

    monkeypatch.setattr(session_manager, "cleanup", slow_cleanup)
    monkeypatch.setattr(runner._SandboxHeartbeat, "stop", heartbeat_stop)

    _scan(None, post_scan=lambda: order.append("snapshot"))

    assert order == ["snapshot", "cleanup_finished", "heartbeat"]
    assert seen["bundle"]["_heartbeat"].stopped


def test_an_interrupt_in_the_last_callback_releases_a_retained_sandbox(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The phase failed after the release decision, so the sandbox cannot stay cached."""
    order: list[str] = []

    def teardown_logging() -> None:
        order.append("logging_teardown")
        raise SystemExit(1)

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        order.append("cleanup")

    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: teardown_logging)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)

    with pytest.raises(SystemExit):
        _scan(None, cleanup_on_exit=False, post_scan=lambda: order.append("snapshot"))

    assert order == ["snapshot", "logging_teardown", "cleanup"]
    assert seen["bundle"]["_heartbeat"].stopped


@pytest.mark.parametrize("initial_status", ["running", "completed"])
def test_audit_failure_persists_failed_status(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Any, initial_status: str
) -> None:
    assert seen["bundle"]
    state = ReportState("pre-agent")
    state._run_dir = tmp_path
    state.run_record["status"] = initial_status
    state.vulnerability_reports = []
    coordinator = AgentCoordinator()
    record_failure = state.record_audit_failure
    recorded_statuses: list[str] = []

    def record_after_root_status() -> None:
        roots = [agent for agent, parent in coordinator.parent_of.items() if parent is None]
        recorded_statuses.append(coordinator.statuses[roots[0]])
        record_failure()

    monkeypatch.setattr(state, "record_audit_failure", record_after_root_status)
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    with pytest.raises(AuditUnavailableError):
        _scan(None, coordinator=coordinator)

    assert recorded_statuses and all(status == "failed" for status in recorded_statuses)
    record = json.loads((tmp_path / "run.json").read_text())
    assert record["status"] == "failed"
    assert record["end_time"] is not None


@pytest.mark.parametrize("cleanup_on_exit", [True, False])
def test_cancellation_during_teardown_preserves_audit_failure(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Any, cleanup_on_exit: bool
) -> None:
    assert seen["bundle"]
    state = ReportState("pre-agent")
    state._run_dir = tmp_path
    state.run_record["status"] = "completed"
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    async def cancel_cleanup(*_args: Any, **_kwargs: Any) -> None:
        assert json.loads((tmp_path / "run.json").read_text())["status"] == "failed"
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cancel_cleanup)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(None, cleanup_on_exit=cleanup_on_exit)

    assert json.loads((tmp_path / "run.json").read_text())["status"] == "failed"


@pytest.mark.parametrize("cleanup_on_exit", [True, False])
@pytest.mark.asyncio
async def test_audit_failure_joins_teardown_after_cancellation(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, cleanup_on_exit: bool
) -> None:
    assert seen["bundle"]
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        started.set()
        await release.wait()
        finished.set()

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    task = asyncio.create_task(
        runner.run_recon_scan(
            scan_config={
                "targets": [],
                "user_instructions": "base",
                "run_rules": "Stay in scope.",
                "barred_skills": {},
                "barred_skills": {},
            },
            scan_id="pre-agent",
            image="img",
            model="openai/gpt-4o",
            mcp_connection_requests=[],
            cleanup_on_exit=cleanup_on_exit,
        )
    )
    await asyncio.wait_for(started.wait(), 1)
    task.cancel()
    await asyncio.sleep(0)
    assert not task.done()
    release.set()
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        await asyncio.wait_for(task, 1)
    assert finished.is_set()
