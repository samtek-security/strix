import asyncio

import pytest

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.execution import spawn_child_agent


async def register(coordinator, agent_id, parent):
    return await coordinator.register_specialist(
        agent_id, agent_id, parent, task="task", skills=[], class_key=None
    )


@pytest.mark.asyncio
async def test_concurrent_admission_and_nesting(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    results = await asyncio.gather(*(register(coordinator, str(i), "root") for i in range(10)))
    assert results.count(None) == 1
    child = str(results.index(None))
    assert len(coordinator.statuses) == 2
    assert await register(coordinator, "nested", child) is None
    assert "One-child" in await register(coordinator, "other", child)
    assert "depth" in await register(coordinator, "deep", "nested")
    await coordinator.set_status(child, "completed")
    await coordinator.mark_turn_settled(child)
    assert "limit" in await register(coordinator, "next", "root")
    await coordinator.set_status("nested", "completed")
    await coordinator.mark_turn_settled("nested")
    assert await register(coordinator, "next", "root") is None


@pytest.mark.asyncio
async def test_waiting_paused_settling_and_restored_limit(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "2")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await register(coordinator, "one", "root")
    await register(coordinator, "two", "root")
    await coordinator.set_status("one", "waiting")
    await coordinator.set_status("two", "budget_paused")
    assert await register(coordinator, "three", "root")
    await coordinator.set_status("one", "completed")
    assert await register(coordinator, "three", "root")
    await coordinator.mark_turn_settled("one")
    assert await register(coordinator, "three", "root") is None
    snapshot = await coordinator.snapshot()
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    restored = AgentCoordinator()
    await restored.restore(snapshot)
    assert await register(restored, "four", "root")
    assert await register(restored, "nested", "two")


@pytest.mark.asyncio
async def test_interactive_wake_obeys_limit(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await register(coordinator, "one", "root")
    await coordinator.set_status("one", "completed")
    await coordinator.mark_turn_settled("one")
    assert await register(coordinator, "two", "root") is None
    assert not await coordinator.send("one", {"from": "user", "content": "again"})
    await coordinator.set_status("two", "completed")
    await coordinator.mark_turn_settled("two")
    assert await coordinator.send("one", {"from": "user", "content": "again"})
    assert await register(coordinator, "three", "root")


@pytest.mark.parametrize("value", ["0", "9", "-1", "bad", "1.5"])
def test_invalid_limit(monkeypatch, value):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", value)
    with pytest.raises(ValueError, match="STRIX_MAX_DIRECT_SPECIALISTS"):
        AgentCoordinator()


@pytest.mark.asyncio
async def test_spawn_refusal_and_startup_failure(monkeypatch, tmp_path):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await register(coordinator, "occupied", "root")
    calls = []

    def factory(**kwargs):
        calls.append(kwargs)
        raise RuntimeError("startup failed")

    kwargs = {
        "coordinator": coordinator,
        "factory": factory,
        "agents_db_path": tmp_path / "agents.db",
        "sessions_to_close": [],
        "run_config": None,
        "max_turns": 1,
        "interactive": False,
        "parent_ctx": {"agent_id": "root"},
        "name": "test",
        "task": "test",
        "skills": [],
        "parent_history": [],
    }
    result = await spawn_child_agent(**kwargs)
    assert result["success"] is False and result["agent_id"] is None
    assert not calls and len(coordinator.statuses) == 2
    await coordinator.set_status("occupied", "completed")
    await coordinator.mark_turn_settled("occupied")
    with pytest.raises(RuntimeError, match="startup failed"):
        await spawn_child_agent(**kwargs)
    failed = next(aid for aid, status in coordinator.statuses.items() if status == "failed")
    assert coordinator.runtimes[failed].turn_settled.is_set()
    assert not await coordinator.send(failed, {"from": "user", "content": "retry"})
    assert await register(coordinator, "retry", "root") is None


@pytest.mark.asyncio
async def test_cancelled_startup_releases_capacity(monkeypatch, tmp_path):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    started = asyncio.Event()

    async def stalled_start(**_kwargs):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(execution, "_start_child_runner", stalled_start)
    spawn = asyncio.create_task(
        execution.spawn_child_agent(
            coordinator=coordinator,
            factory=lambda **_kwargs: object(),
            agents_db_path=tmp_path / "agents.db",
            sessions_to_close=[],
            run_config=None,
            max_turns=1,
            interactive=False,
            parent_ctx={"agent_id": "root"},
            name="test",
            task="test",
            skills=[],
            parent_history=[],
        )
    )
    await started.wait()
    assert await register(coordinator, "refused", "root")
    spawn.cancel()
    with pytest.raises(asyncio.CancelledError):
        await spawn
    assert await register(coordinator, "retry", "root") is None


@pytest.mark.asyncio
async def test_default_capacity_retries_all_classes(monkeypatch):
    monkeypatch.delenv("STRIX_MAX_DIRECT_SPECIALISTS", raising=False)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    pending = [f"class-{i}" for i in range(9)]
    running = []
    attempted = []
    while pending:
        name = pending[0]
        if await register(coordinator, name, "root"):
            finished = running.pop(0)
            await coordinator.set_status(finished, "completed")
            await coordinator.mark_turn_settled(finished)
        else:
            pending.pop(0)
            running.append(name)
            attempted.append(name)
        assert len(running) <= 4
    assert attempted == [f"class-{i}" for i in range(9)]


def test_maximum_limit(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "8")
    assert AgentCoordinator().specialist_limit == 8


@pytest.mark.asyncio
async def test_restored_pending_wake_cannot_bypass_capacity(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await register(coordinator, "old", "root")
    await coordinator.set_status("old", "completed")
    await coordinator.mark_turn_settled("old")
    assert await register(coordinator, "live", "root") is None
    coordinator.pending_counts["old"] = 1
    assert not await coordinator.wait_for_message("old", timeout=0.01)
    assert coordinator.statuses["old"] == "completed"
    assert coordinator.pending_counts["old"] == 1


@pytest.mark.asyncio
async def test_rejected_wake_does_not_extend_budget(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await register(coordinator, "old", "root")
    await coordinator.set_status("old", "completed")
    await coordinator.mark_turn_settled("old")
    assert await register(coordinator, "live", "root") is None
    await coordinator.pause_for_budget("live")
    assert coordinator.budget_paused
    assert not await coordinator.send("old", {"from": "user", "content": "resume"})
    assert coordinator.budget_paused
    assert coordinator.statuses["live"] == "budget_paused"
