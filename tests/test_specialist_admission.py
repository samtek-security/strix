"""Admission and cycle-entry checks for specialist agents."""

import asyncio
import json

import pytest

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.execution import spawn_child_agent
from strix.core.runner import _stage_resume_instruction
from strix.core.sessions import open_agent_session


@pytest.mark.asyncio
async def test_simultaneous_spawns_reserve_at_most_the_limit(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "2")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)

    async def admit(number):
        return await coordinator.register_specialist(
            str(number), str(number), "root", task="test", skills=[], class_key=None
        )

    errors = await asyncio.gather(*(admit(n) for n in range(5)))
    assert sum(error is None for error in errors) == 2
    assert sum(parent == "root" for parent in coordinator.parent_of.values()) == 2


@pytest.mark.asyncio
async def test_cycle_entry_does_not_revive_a_stopped_agent():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.request_stop("root")

    assert not await coordinator.start_cycle("root")
    assert coordinator.statuses["root"] == "stopped"


@pytest.mark.asyncio
async def test_specialist_registration_refused_once_shutdown_is_requested():
    """A specialist admitted during cancel_descendants' grace period would seed a
    session and start a task outside its own live-descendant snapshot, outliving
    teardown entirely; it must be refused at admission, the same gate a revived
    terminal child goes through."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    coordinator.request_shutdown()

    error = await coordinator.register_specialist(
        "spawned-during-teardown", "s", "root", task="test", skills=[], class_key=None
    )

    assert error is not None
    assert "spawned-during-teardown" not in coordinator.parent_of


@pytest.mark.asyncio
async def test_peer_message_reopens_completed_root_but_not_failed_root():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.set_status("root", "completed")

    assert await coordinator.send("root", {"from": "child", "content": "new evidence"})
    assert await coordinator.wait_for_message("root", timeout=0.1)
    assert await coordinator.start_cycle("root")

    await coordinator.set_status("root", "failed", error="failure")
    assert await coordinator.send("root", {"from": "child", "content": "more evidence"})
    assert not await coordinator.wait_for_message("root", timeout=0.01)
    assert coordinator.statuses["root"] == "failed"


@pytest.mark.asyncio
async def test_nested_limit_and_unsettled_completion(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)

    async def admit(aid, parent):
        return await coordinator.register_specialist(
            aid, aid, parent, task="test", skills=[], class_key=None
        )

    assert await admit("a", "root") is None
    assert await admit("b", "a") is None
    assert await admit("c", "a") is not None
    assert await admit("d", "b") is not None
    await coordinator.set_status("a", "completed")
    await coordinator.mark_turn_settled("a")
    assert await admit("e", "root") is not None
    await coordinator.set_status("b", "completed")
    assert await admit("e", "root") is not None
    await coordinator.mark_turn_settled("b")
    assert await admit("e", "root") is None


@pytest.mark.asyncio
async def test_stale_timer_cannot_reopen_stopped_agent():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.park_waiting("child", wait_kind="agents")
    generation = await coordinator.waiting_generation("child")
    await coordinator.request_stop("child")
    assert await coordinator.expire_wait("child", generation, 3) == "stale"
    assert coordinator.statuses["child"] == "stopped"


@pytest.mark.asyncio
async def test_final_wait_timeout_persists_stalled_state(tmp_path):
    coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(tmp_path / "agents.json")
    await coordinator.register("root", "root", None)
    await coordinator.park_waiting("root", wait_kind="agents")
    generation = await coordinator.waiting_generation("root")

    assert await coordinator.expire_wait("root", generation, 1) == "stalled"
    restored = AgentCoordinator()
    await restored.restore(json.loads((tmp_path / "agents.json").read_text()))
    assert restored.wait_kinds["root"] == "stalled"
    assert restored.idle_resume_counts["root"] == 1


@pytest.mark.asyncio
async def test_restore_refuses_graph_over_current_limit(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("a", "a", "root")
    await coordinator.register("b", "b", "root")
    with pytest.raises(ValueError, match="direct specialist limit"):
        await coordinator.validate_restored_specialists("root")


@pytest.mark.asyncio
async def test_reactivation_refused_without_capacity_or_runner(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("old", "old", "root")
    await coordinator.set_status("old", "completed")
    assert not await coordinator.send("old", {"from": "root", "content": "retry"})
    task = asyncio.create_task(asyncio.Event().wait())
    try:
        await coordinator.attach_runtime("old", task=task)
        await coordinator.register("new", "new", "root")
        assert not await coordinator.send("old", {"from": "root", "content": "retry"})
        assert coordinator.statuses["old"] == "completed"
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_user_can_reactivate_child_of_completed_root(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    task = asyncio.create_task(asyncio.Event().wait())
    try:
        await coordinator.attach_runtime("child", task=task)
        await coordinator.set_status("child", "completed")
        await coordinator.mark_turn_settled("child")
        await coordinator.set_status("root", "completed")

        assert await coordinator.send("child", {"from": "user", "content": "continue"})
        assert await coordinator.wait_for_message("child", timeout=0.1)
        assert await coordinator.start_cycle("child")
        await coordinator.set_status("child", "completed")
        await coordinator.mark_turn_settled("child")
        await coordinator.register("other", "other", "root")
        assert not await coordinator.send("child", {"from": "user", "content": "again"})
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_nested_reactivation_respects_root_capacity(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("a", "a", "root")
    await coordinator.register("b", "b", "a")
    task = asyncio.create_task(asyncio.Event().wait())
    try:
        await coordinator.attach_runtime("b", task=task)
        await coordinator.set_status("a", "completed")
        await coordinator.set_status("b", "completed")
        await coordinator.mark_turn_settled("a")
        await coordinator.mark_turn_settled("b")
        await coordinator.register("c", "c", "root")

        assert not await coordinator.send("b", {"from": "user", "content": "continue"})
        await coordinator.set_status("c", "completed")
        await coordinator.mark_turn_settled("c")
        assert await coordinator.send("b", {"from": "user", "content": "continue"})
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_resume_instruction_is_persisted_once_after_retry():
    class Session:
        def __init__(self):
            self.items = []

        async def get_items(self, limit=None):
            return self.items[-limit:] if limit else self.items[:]

        async def add_items(self, items):
            self.items.extend(items)

    session = Session()
    await _stage_resume_instruction(session, "limit the scope")
    await _stage_resume_instruction(session, "limit the scope")
    assert session.items == [{"role": "user", "content": "limit the scope"}]


@pytest.mark.parametrize("value", ["0", "9", "text"])
def test_invalid_capacity_is_rejected(monkeypatch, value):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", value)
    with pytest.raises(ValueError, match="integer from 1 to 8"):
        AgentCoordinator()


@pytest.mark.asyncio
async def test_failed_factory_releases_capacity(monkeypatch, tmp_path):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)

    def fail_factory(**_kwargs):
        raise RuntimeError("factory failed")

    with pytest.raises(RuntimeError, match="factory failed"):
        await spawn_child_agent(
            coordinator=coordinator,
            factory=fail_factory,
            agents_db_path=tmp_path / "agents.db",
            sessions_to_close=[],
            run_config=None,
            max_turns=1,
            interactive=False,
            parent_ctx={"agent_id": "root"},
            name="failed",
            task="test",
            skills=[],
            parent_history=[],
        )
    assert (
        await coordinator.register_specialist(
            "next", "next", "root", task="test", skills=[], class_key=None
        )
        is None
    )


@pytest.mark.asyncio
async def test_stop_between_cycle_entry_and_stream_attachment_cancels_stream():
    class Stream:
        cancelled = False

        def cancel(self, *, mode):
            assert mode == "immediate"
            self.cancelled = True

    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    assert await coordinator.start_cycle("root")
    await coordinator.request_stop("root")
    stream = Stream()
    await coordinator.attach_stream("root", stream)
    assert stream.cancelled
    assert coordinator.statuses["root"] == "stopped"


@pytest.mark.asyncio
async def test_paused_root_waits_for_budget_and_stop_remains_responsive():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.pause_budget()
    assert await coordinator.park_for_budget("root")
    assert await coordinator.send("root", {"from": "user", "content": "restrict scope"})
    await coordinator.prepare_root_resume("root", "budget_paused", run=True)
    assert coordinator.statuses["root"] == "budget_paused"
    waiter = asyncio.create_task(coordinator.wait_for_restored_budget("root"))
    await asyncio.sleep(0.02)
    assert not waiter.done()
    assert not await coordinator.wait_for_message("root", timeout=0.02)
    await coordinator.request_stop("root")
    await asyncio.wait_for(waiter, timeout=1)
    assert coordinator.statuses["root"] == "stopped"
    assert coordinator.pending_counts["root"] == 1


@pytest.mark.asyncio
async def test_budget_hold_requires_explicit_resume_before_starting():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.pause_budget()
    assert await coordinator.park_for_budget("root")
    await coordinator.prepare_root_resume("root", "budget_paused", run=True)
    assert not await coordinator.start_cycle("root")
    waiter = asyncio.create_task(coordinator.wait_for_restored_budget("root"))
    await coordinator.resume_budget()
    await asyncio.wait_for(waiter, timeout=1)
    assert await coordinator.start_cycle("root")


@pytest.mark.asyncio
async def test_released_restored_budget_hold_reenters_agent_loop(monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.pause_budget()
    assert await coordinator.park_for_budget("root")
    calls = []

    async def capture(*_args, **_kwargs):
        calls.append(_kwargs["initial_input"])
        await coordinator.park_waiting("root", wait_kind="user")

    async def cancel_mailbox_wait(*_args, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(execution, "_run_until_lifecycle", capture)
    monkeypatch.setattr(coordinator, "wait_for_message", cancel_mailbox_wait)
    loop = asyncio.create_task(
        execution._run_agent_loop(
            agent=None,
            initial_input=[],
            run_config=None,
            context={},
            max_turns=1,
            coordinator=coordinator,
            agent_id="root",
            interactive=True,
            session=None,
            start_parked=True,
            event_sink=None,
            hooks=None,
        )
    )
    await asyncio.sleep(0)
    assert calls == []

    await coordinator.resume_budget()
    await asyncio.wait_for(loop, timeout=1)

    assert calls == [[]]
    assert coordinator.statuses["root"] == "waiting"


@pytest.mark.asyncio
async def test_legacy_budget_pause_survives_new_resume_instruction():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.pause_for_budget("root")
    await coordinator.prepare_root_resume("root", "budget_paused", run=True)
    assert coordinator.budget_paused
    assert coordinator.statuses["root"] == "budget_paused"
    assert not await coordinator.start_cycle("root")


@pytest.mark.asyncio
async def test_saved_scope_message_reaches_session_before_first_turn(monkeypatch):
    class Session:
        def __init__(self):
            self.items = []

        async def get_items(self, limit=None):
            return self.items[-limit:] if limit else self.items[:]

        async def add_items(self, items):
            self.items.extend(items)

    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    assert await coordinator.send("root", {"from": "user", "content": "Do not use the network"})
    session = Session()
    await _stage_resume_instruction(session, "Continue the review")
    observed = []

    async def capture(*_args, **_kwargs):
        observed.extend(session.items)

    monkeypatch.setattr(execution, "_run_until_lifecycle", capture)
    await execution._run_agent_loop(
        agent=None,
        initial_input=[],
        run_config=None,
        context={},
        max_turns=1,
        coordinator=coordinator,
        agent_id="root",
        interactive=False,
        session=session,
        start_parked=False,
        event_sink=None,
        hooks=None,
    )
    assert {item["content"] for item in observed} == {
        "Do not use the network",
        "Continue the review",
    }
    assert coordinator.pending_counts["root"] == 0


@pytest.mark.asyncio
async def test_failed_strict_delivery_keeps_scope_message_queued():
    class Session:
        async def add_items(self, _items):
            raise RuntimeError("session unavailable")

    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.attach_runtime("root", session=Session())
    await coordinator.send("root", {"from": "user", "content": "restrict scope"})
    with pytest.raises(RuntimeError, match="session unavailable"):
        await coordinator.consume_pending("root", strict=True)
    assert coordinator.pending_counts["root"] == 1
    assert coordinator.runtimes["root"].mailbox[0]["content"] == "restrict scope"


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [False, True])
async def test_snapshot_failure_does_not_duplicate_mailbox_delivery(monkeypatch, tmp_path, legacy):
    graph = tmp_path / "agents.json"
    coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(graph)
    await coordinator.register("root", "root", None)
    session = open_agent_session("root", tmp_path / "agents.db")
    await coordinator.attach_runtime("root", session=session)
    await coordinator.send("root", {"from": "user", "content": "restrict scope"})
    if legacy:
        coordinator.runtimes["root"].mailbox[0].pop("_delivery_id")

    write = coordinator._write_snapshot
    calls = 0

    def fail_after_append(data):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("disk full")
        write(data)

    monkeypatch.setattr(coordinator, "_write_snapshot", fail_after_append)
    with pytest.raises(OSError, match="disk full"):
        await coordinator.consume_pending("root", strict=True)
    assert coordinator.pending_counts["root"] == 1
    assert len(await session.get_items()) == 1

    restored = AgentCoordinator()
    restored.set_snapshot_path(graph)
    await restored.restore(json.loads(graph.read_text()))
    await restored.attach_runtime("root", session=session)
    assert await restored.consume_pending("root", strict=True, include_items=True) == (1, [])
    assert len(await session.get_items()) == 1
    assert restored.pending_counts["root"] == 0
    session.close()


@pytest.mark.asyncio
async def test_failed_strict_child_delivery_settles_and_notifies_parent(monkeypatch, tmp_path):
    class Session:
        async def add_items(self, _items):
            raise RuntimeError("session unavailable")

        def close(self):
            pass

    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.send("child", {"from": "root", "content": "restrict scope"})
    session = Session()
    monkeypatch.setattr(execution, "open_agent_session", lambda *_args: session)

    await execution._start_child_runner(
        parent_ctx={"agent_id": "root"},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=None,
        max_turns=1,
        interactive=False,
        child_agent=None,
        child_id="child",
        name="child",
        parent_id="root",
        task="test",
        skills=[],
        initial_input=[],
    )
    await asyncio.wait_for(coordinator.runtimes["child"].task, timeout=1)

    assert coordinator.statuses["child"] == "failed"
    assert "session unavailable" in coordinator.errors["child"]
    assert coordinator.runtimes["child"].turn_settled.is_set()
    assert coordinator.pending_counts["child"] == 1
    assert coordinator.runtimes["child"].mailbox[0]["content"] == "restrict scope"
    assert coordinator.pending_counts["root"] == 1
    assert coordinator.runtimes["root"].mailbox[0]["type"] == "failed"


@pytest.mark.asyncio
async def test_failed_delivery_settles_child_stopped_during_write(monkeypatch, tmp_path):
    started = asyncio.Event()
    release = asyncio.Event()

    class Session:
        async def add_items(self, _items):
            started.set()
            await release.wait()
            raise RuntimeError("session unavailable")

        def close(self):
            pass

    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.send("child", {"from": "root", "content": "restrict scope"})
    monkeypatch.setattr(execution, "open_agent_session", lambda *_args: Session())
    await execution._start_child_runner(
        parent_ctx={"agent_id": "root"},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=None,
        max_turns=1,
        interactive=False,
        child_agent=None,
        child_id="child",
        name="child",
        parent_id="root",
        task="test",
        skills=[],
        initial_input=[],
    )
    await asyncio.wait_for(started.wait(), timeout=1)
    await coordinator.request_stop("child")
    assert not coordinator.runtimes["child"].turn_settled.is_set()
    release.set()
    assert await coordinator.join_stopped("child", timeout=1)
    await asyncio.wait_for(coordinator.runtimes["child"].task, timeout=1)
    assert coordinator.statuses["child"] == "stopped"
    assert coordinator.pending_counts["child"] == 1
