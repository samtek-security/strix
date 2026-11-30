"""Admission and cycle-entry checks for specialist agents."""

import asyncio

import pytest

from strix.core.agents import AgentCoordinator
from strix.core.execution import spawn_child_agent
from strix.core.runner import _stage_resume_instruction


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
