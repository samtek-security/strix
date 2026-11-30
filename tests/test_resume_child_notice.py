"""A restored child sees the new sandbox before its first resumed turn."""

from unittest.mock import AsyncMock

import pytest
from agents import RunConfig

from strix.core import execution
from strix.core.agents import AgentCoordinator


@pytest.mark.asyncio
@pytest.mark.parametrize("parked", [False, True])
async def test_notice_reaches_session_before_child_starts(tmp_path, monkeypatch, parked):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    observed = []

    async def run_loop(**kwargs):
        observed.extend(await kwargs["session"].get_items())

    monkeypatch.setattr(execution, "run_agent_loop", run_loop)
    sessions = []
    await execution._start_child_runner(
        parent_ctx={},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=sessions,
        run_config=RunConfig(),
        max_turns=1,
        interactive=parked,
        child_agent=object(),
        child_id="child",
        name="child",
        parent_id="root",
        task="task",
        skills=[],
        initial_input=[],
        start_parked=parked,
        resume_instruction="Sandbox recreated.",
    )
    await coordinator.runtimes["child"].task
    assert observed[-1] == {"role": "user", "content": "Sandbox recreated."}
    for session in sessions:
        session.close()


@pytest.mark.asyncio
async def test_respawn_passes_notice_only_to_restored_children(tmp_path, monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.register("finished", "finished", "root")
    await coordinator.set_status("finished", "completed")
    start = AsyncMock()
    monkeypatch.setattr(execution, "_start_child_runner", start)
    await execution.respawn_subagents(
        coordinator=coordinator,
        factory=lambda **_: object(),
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=False,
        parent_ctx={},
        root_id="root",
        resume_instruction="Sandbox recreated.",
    )
    assert start.await_count == 1
    assert start.await_args.kwargs["child_id"] == "child"
    assert start.await_args.kwargs["resume_instruction"] == "Sandbox recreated."


@pytest.mark.asyncio
async def test_failed_notice_does_not_start_child(tmp_path, monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    monkeypatch.setattr(execution, "open_agent_session", lambda *_: session)
    monkeypatch.setattr(session, "add_items", AsyncMock(side_effect=OSError("write failed")))
    run_loop = AsyncMock()
    monkeypatch.setattr(execution, "run_agent_loop", run_loop)
    with pytest.raises(OSError, match="write failed"):
        await execution._start_child_runner(
            parent_ctx={},
            coordinator=coordinator,
            agents_db_path=tmp_path / "agents.db",
            sessions_to_close=[],
            run_config=RunConfig(),
            max_turns=1,
            interactive=False,
            child_agent=object(),
            child_id="child",
            name="child",
            parent_id="root",
            task="task",
            skills=[],
            initial_input=[],
            resume_instruction="Sandbox recreated.",
        )
    run_loop.assert_not_awaited()
    await coordinator.set_status("child", "crashed")
    assert await coordinator.writes_are_final("child")
    session.close()


@pytest.mark.asyncio
async def test_stop_during_notice_does_not_restart_child(tmp_path, monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    original_add = session.add_items

    async def stop_during_write(items):
        await coordinator.request_stop("child")
        assert not await coordinator.join_stopped("child", timeout=0.01)
        await original_add(items)

    monkeypatch.setattr(execution, "open_agent_session", lambda *_: session)
    monkeypatch.setattr(session, "add_items", stop_during_write)
    monkeypatch.setattr(execution.Runner, "run_streamed", AsyncMock())
    await execution._start_child_runner(
        parent_ctx={},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=False,
        child_agent=object(),
        child_id="child",
        name="child",
        parent_id="root",
        task="task",
        skills=[],
        initial_input=[],
        resume_instruction="Sandbox recreated.",
    )
    await coordinator.runtimes["child"].task
    assert coordinator.statuses["child"] == "stopped"
    assert await coordinator.writes_are_final("child")
    execution.Runner.run_streamed.assert_not_called()
    session.close()
