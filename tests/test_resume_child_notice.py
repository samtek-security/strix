"""A restored child sees the new sandbox before its first resumed turn."""

import asyncio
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
    assert start.await_args.kwargs["restored_status"] == "running"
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


@pytest.mark.asyncio
async def test_stopped_root_can_resume_without_new_instruction():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.request_stop("root")

    await coordinator.prepare_root_resume("root", "stopped", run=True)
    assert await coordinator.start_cycle("root")
    assert coordinator.statuses["root"] == "running"


@pytest.mark.asyncio
async def test_stopped_interactive_child_can_process_peer_followup():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.attach_runtime(
        "child", task=asyncio.current_task(), resumable=True, guard_stopped_start=True
    )
    assert await coordinator.send("child", {"from": "root", "content": "Before stop"})
    await coordinator.request_stop("child")
    assert not await coordinator.start_cycle("child")
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(coordinator.wait_for_message("child", timeout=0.01), 0.03)

    assert await coordinator.send("child", {"from": "root", "content": "Continue"})
    assert await coordinator.wait_for_message("child", timeout=0.1)
    await coordinator.consume_pending("child")
    assert await coordinator.start_cycle("child")
    assert coordinator.statuses["child"] == "running"


@pytest.mark.asyncio
async def test_audit_failure_blocks_stopped_child_followup():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.attach_runtime(
        "child", task=asyncio.current_task(), resumable=True, guard_stopped_start=True
    )
    await coordinator.request_stop("child")
    assert not await coordinator.start_cycle("child")
    assert await coordinator.send("child", {"from": "root", "content": "Continue"})

    coordinator.fail_scan(RuntimeError("audit unavailable"))
    assert not await coordinator.start_cycle("child")
    assert coordinator.statuses["child"] == "stopped"
    assert coordinator.runtimes["child"].turn_settled.is_set()


@pytest.mark.asyncio
@pytest.mark.parametrize("parked", [False, True])
async def test_stop_before_attachment_skips_notice(tmp_path, monkeypatch, parked):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.request_stop("child")
    assert await coordinator.join_stopped("child", timeout=0.01)
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    await session.add_items([{"role": "assistant", "content": "saved evidence"}])
    monkeypatch.setattr(execution, "open_agent_session", lambda *_: session)
    run_loop = AsyncMock()
    monkeypatch.setattr(execution, "run_agent_loop", run_loop)

    await execution._start_child_runner(
        parent_ctx={},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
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
        restored_status="waiting" if parked else "running",
        resume_instruction="Sandbox recreated.",
    )
    assert await coordinator.session_items("child") == [
        {"role": "assistant", "content": "saved evidence"}
    ]
    assert coordinator.runtimes["child"].task is None
    assert not await coordinator.send("child", {"from": "root", "content": "Continue"})
    run_loop.assert_not_awaited()
    session.close()


@pytest.mark.asyncio
async def test_parked_child_waits_for_message_after_startup_stop():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.attach_runtime(
        "child", task=asyncio.current_task(), resumable=True, guard_stopped_start=True
    )
    assert await coordinator.send("child", {"from": "root", "content": "Before stop"})
    await coordinator.request_stop("child")
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(coordinator.wait_for_message("child", timeout=0.01), 0.03)
    assert await coordinator.send("child", {"from": "root", "content": "After stop"})
    assert await coordinator.wait_for_message("child", timeout=0.1)
    await coordinator.consume_pending("child")
    assert await coordinator.start_cycle("child")


@pytest.mark.asyncio
async def test_startup_stop_cutoff_survives_snapshot_restore():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    await coordinator.attach_runtime(
        "child", task=asyncio.current_task(), resumable=True, guard_stopped_start=True
    )
    assert await coordinator.send("child", {"from": "root", "content": "Before stop"})
    await coordinator.request_stop("child")
    assert not await coordinator.start_cycle("child")

    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(restored.wait_for_message("child", timeout=0.01), 0.03)
    await restored.attach_runtime("child", task=asyncio.current_task(), resumable=True)
    assert await restored.send("child", {"from": "root", "content": "After stop"})
    assert await restored.wait_for_message("child", timeout=0.1)
    await restored.consume_pending("child")
    assert await restored.start_cycle("child")


@pytest.mark.asyncio
async def test_startup_stop_suppresses_existing_wait_timeout():
    coordinator = AgentCoordinator()
    await coordinator.register("child", "child", None)
    await coordinator.attach_runtime(
        "child", task=asyncio.current_task(), resumable=True, guard_stopped_start=True
    )
    waiter = asyncio.create_task(coordinator.wait_for_message("child", timeout=0.02))
    await asyncio.sleep(0)
    await coordinator.request_stop("child")
    await asyncio.sleep(0.04)
    assert not waiter.done()
    assert await coordinator.send("child", {"from": "user", "content": "Continue"})
    assert await asyncio.wait_for(waiter, 0.1)


@pytest.mark.asyncio
async def test_second_stop_during_mailbox_write_does_not_restart(tmp_path, monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("child", "child", None)
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    await coordinator.attach_runtime(
        "child",
        session=session,
        task=asyncio.current_task(),
        resumable=True,
        guard_stopped_start=True,
    )
    await coordinator.request_stop("child")
    assert await coordinator.send("child", {"from": "user", "content": "Continue"})
    assert await coordinator.wait_for_message("child", timeout=0.1)
    original_add = session.add_mailbox_messages

    async def stop_during_write(items, ids):
        await coordinator.request_stop("child")
        assert not await coordinator.join_stopped("child", timeout=0.01)
        return await original_add(items, ids)

    monkeypatch.setattr(session, "add_mailbox_messages", stop_during_write)
    await coordinator.consume_pending("child")
    assert not await coordinator.start_cycle("child")
    assert coordinator.statuses["child"] == "stopped"
    assert await coordinator.join_stopped("child", timeout=0.1)
    session.close()


@pytest.mark.asyncio
async def test_stop_before_attachment_survives_another_restore():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    assert await coordinator.send("child", {"from": "root", "content": "Before stop"})
    await coordinator.request_stop("child")
    assert not await coordinator.attach_runtime("child", guard_stopped_start=True)

    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())
    assert restored.statuses["child"] == "stopped"
    assert restored.runtimes["child"].stop_pending_count == 1
    assert [m["content"] for m in restored.runtimes["child"].mailbox] == ["Before stop"]
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(restored.wait_for_message("child", timeout=0.01), 0.03)


@pytest.mark.asyncio
async def test_failed_protected_delivery_preserves_startup_stop(tmp_path, monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    await coordinator.attach_runtime(
        "child", session=session, task=asyncio.current_task(), guard_stopped_start=True
    )
    await coordinator.request_stop("child")
    coordinator._snapshot_protected = True
    coordinator._snapshot_sealer = session._session_sealer()
    assert await coordinator.send("child", {"from": "root", "content": "Continue"})
    assert await coordinator.wait_for_message("child", timeout=0.1)

    async def fail(*_args):
        raise RuntimeError("delivery failed")

    monkeypatch.setattr(session, "add_protected_messages", fail)
    with pytest.raises(RuntimeError, match="delivery failed"):
        await coordinator.consume_pending("child")
    assert coordinator.statuses["child"] == "stopped"
    assert await coordinator.join_stopped("child", timeout=0.01)
    restored = AgentCoordinator()
    await restored.restore(await coordinator.snapshot())
    assert restored.statuses["child"] == "stopped"
    assert restored.runtimes["child"].stop_pending_count == 0
    session.close()


@pytest.mark.asyncio
async def test_interactive_startup_stop_processes_accepted_followup(tmp_path, monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    entered = asyncio.Event()

    async def run_cycle(*_args, **_kwargs):
        entered.set()
        raise asyncio.CancelledError

    monkeypatch.setattr(execution, "_run_until_lifecycle", run_cycle)
    await coordinator.attach_runtime("child", session=session, guard_stopped_start=True)
    await coordinator.request_stop("child")
    task = asyncio.create_task(
        execution.run_agent_loop(
            agent=object(),
            initial_input=[],
            run_config=RunConfig(),
            context={"parent_id": "root"},
            max_turns=1,
            coordinator=coordinator,
            agent_id="child",
            interactive=True,
            session=session,
            start_parked=True,
            event_sink=None,
            hooks=None,
        )
    )
    await coordinator.attach_runtime("child", task=task, resumable=True)
    assert await coordinator.send("child", {"from": "root", "content": "Continue"})
    await asyncio.wait_for(entered.wait(), 1)
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (await session.get_items())[-1]["content"].endswith("Continue")
    session.close()


@pytest.mark.asyncio
async def test_strict_delivery_advances_startup_stop_cutoff(tmp_path):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    session = execution.open_agent_session("child", tmp_path / "agents.db")
    await coordinator.attach_runtime(
        "child",
        session=session,
        task=asyncio.current_task(),
        resumable=True,
        guard_stopped_start=True,
    )
    assert await coordinator.send("child", {"from": "root", "content": "Before stop"})
    await coordinator.request_stop("child")
    assert await coordinator.consume_pending("child", strict=True) == (1, [])
    assert coordinator.runtimes["child"].stop_pending_count == 0
    assert await coordinator.send("child", {"from": "root", "content": "Continue"})
    assert await coordinator.wait_for_message("child", timeout=0.1)
    assert await coordinator.start_cycle("child")
    await coordinator.consume_pending("child", strict=True)
    assert (await session.get_items())[-1]["content"].endswith("Continue")
    session.close()


@pytest.mark.asyncio
async def test_stop_before_specialist_attachment_releases_slot(monkeypatch):
    monkeypatch.setenv("STRIX_MAX_DIRECT_SPECIALISTS", "1")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    assert (
        await coordinator.register_specialist(
            "child", "child", "root", task="test", skills=[], class_key=None
        )
        is None
    )
    await coordinator.request_stop("child")
    assert not await coordinator.attach_runtime("child", guard_stopped_start=True)
    assert await coordinator.join_stopped("child", timeout=0.01)
    assert (
        await coordinator.register_specialist(
            "next", "next", "root", task="test", skills=[], class_key=None
        )
        is None
    )


@pytest.mark.asyncio
async def test_peer_message_after_pre_attachment_stop_is_rejected():
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", "root")
    assert await coordinator.send("child", {"from": "root", "content": "queued"})
    await coordinator.request_stop("child")
    assert not await coordinator.send("child", {"from": "root", "content": "too late"})
    assert [m["content"] for m in coordinator.runtimes["child"].mailbox] == ["queued"]
    assert not await coordinator.attach_runtime("child", guard_stopped_start=True)
