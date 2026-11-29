"""Execution slots for specialist agents."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from agents import RunContextWrapper
from agents.tool_context import ToolContext

from strix.core import execution, hooks, runner
from strix.core.agents import AgentCoordinator, SpecialistSlots
from strix.tools.agents_graph.tools import wait_for_agents


@pytest.mark.asyncio
async def test_nested_wait_releases_slot_and_resumes(monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("parent", "parent", "root")
    await coordinator.register("child", "child", "parent")
    slots = SpecialistSlots(1)
    seen = []
    started = asyncio.Event()

    async def run(_agent, coord, agent_id, **kwargs):
        seen.append(agent_id)
        if agent_id == "parent":
            started.set()
            inner = kwargs["context"]
            ctx = ToolContext(
                context=inner, tool_name="wait_for_agents", tool_call_id="one", tool_arguments="{}"
            )
            result = await wait_for_agents.on_invoke_tool(ctx, json.dumps({"timeout_seconds": 3}))
            assert json.loads(result)["wait_outcome"] == "message_arrived"
            seen.append("parent resumed")
        else:
            await coord.send("parent", {"from": "child", "content": "done"})

    monkeypatch.setattr(execution, "_run_cycle_inner", run)
    parent_context = {
        "agent_id": "parent",
        "parent_id": "root",
        "coordinator": coordinator,
        "specialist_slots": slots,
    }
    child_context = {
        "agent_id": "child",
        "parent_id": "parent",
        "coordinator": coordinator,
        "specialist_slots": slots,
    }
    parent = asyncio.create_task(
        execution._run_cycle(None, coordinator, "parent", context=parent_context)
    )
    await started.wait()
    child = asyncio.create_task(
        execution._run_cycle(None, coordinator, "child", context=child_context)
    )
    await asyncio.wait_for(asyncio.gather(parent, child), timeout=2)
    assert seen == ["parent", "child", "parent resumed"]


@pytest.mark.asyncio
async def test_slot_limits_execution_and_cancelled_waiter_does_not_leak():
    slots = SpecialistSlots(1)
    entered = asyncio.Event()

    async def waiting():
        async with slots.slot():
            entered.set()

    async with slots.slot():
        task = asyncio.create_task(waiting())
        await asyncio.sleep(0)
        assert not entered.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    await asyncio.wait_for(waiting(), timeout=1)
    assert entered.is_set()


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "4"])
def test_invalid_limit_is_rejected(value):
    with pytest.raises(ValueError):
        SpecialistSlots(value)


@pytest.mark.asyncio
async def test_stopped_queued_specialist_never_runs(monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("child", "child", "root")
    slots = SpecialistSlots(1)
    ran = False

    async def run(*_args, **_kwargs):
        nonlocal ran
        ran = True

    monkeypatch.setattr(execution, "_run_cycle_inner", run)
    context = {"parent_id": "root", "specialist_slots": slots}
    async with slots.slot():
        task = asyncio.create_task(
            execution._run_cycle(None, coordinator, "child", context=context)
        )
        await asyncio.sleep(0)
        await coordinator.request_stop("child")
    await asyncio.wait_for(task, timeout=1)
    assert not ran
    assert coordinator.statuses["child"] == "stopped"


@pytest.mark.asyncio
async def test_recon_entrypoint_forwards_limit(monkeypatch):
    received = {}

    async def run(**kwargs):
        received.update(kwargs)

    monkeypatch.setattr(runner, "_run_scan", run)
    await runner.run_recon_scan(scan_config={}, image="test", max_active_specialists=4)
    assert received["max_active_specialists"] == 4


@pytest.mark.asyncio
async def test_cancelled_parked_specialist_does_not_wait_for_slot():
    slots = SpecialistSlots(1)
    parked = asyncio.Event()
    hold = asyncio.Event()

    async def parent():
        async with slots.slot() as lease, lease.while_waiting():
            parked.set()
            await asyncio.Event().wait()

    async def child():
        async with slots.slot():
            await hold.wait()

    task = asyncio.create_task(parent())
    await parked.wait()
    child_task = asyncio.create_task(child())
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    assert not task.done()
    hold.set()
    await child_task
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=1)
    async with slots.slot():
        pass


@pytest.mark.asyncio
async def test_stopped_queued_agent_settles_without_a_free_slot(monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("child", "child", "root")
    slots = SpecialistSlots(1)
    ran = False

    async def run(*_args, **_kwargs):
        nonlocal ran
        ran = True

    monkeypatch.setattr(execution, "_run_cycle_inner", run)
    async with slots.slot():
        context = {"parent_id": "root", "specialist_slots": slots}
        task = asyncio.create_task(
            execution._run_cycle(None, coordinator, "child", context=context)
        )
        await asyncio.sleep(0)
        await coordinator.request_stop("child")
        await asyncio.wait_for(task, timeout=1)
        assert coordinator.runtimes["child"].turn_settled.is_set()
        assert not ran


@pytest.mark.asyncio
async def test_woken_waiting_specialist_runs(monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("child", "child", "root")
    await coordinator.park_waiting("child", wait_kind="agents")
    ran = False

    async def run(*_args, **_kwargs):
        nonlocal ran
        ran = True

    monkeypatch.setattr(execution, "_run_cycle_inner", run)
    context = {"parent_id": "root", "specialist_slots": SpecialistSlots(1)}
    await execution._run_cycle(None, coordinator, "child", context=context)
    assert ran
    assert coordinator.statuses["child"] == "running"


@pytest.mark.asyncio
async def test_queued_specialist_cannot_start_after_budget_stop(monkeypatch):
    coordinator = AgentCoordinator()
    await coordinator.register("child", "child", "root")
    slots = SpecialistSlots(1)
    ran = False

    async def run(*_args, **_kwargs):
        nonlocal ran
        ran = True

    monkeypatch.setattr(execution, "_run_cycle_inner", run)
    async with slots.slot():
        context = {"parent_id": "root", "specialist_slots": slots}
        task = asyncio.create_task(
            execution._run_cycle(None, coordinator, "child", context=context)
        )
        await asyncio.sleep(0)
        await coordinator.trigger_budget_stop()
    with pytest.raises(execution.BudgetExceededError):
        await asyncio.wait_for(task, timeout=1)
    assert not ran


@pytest.mark.asyncio
async def test_wait_is_rejected_when_response_contains_other_output():
    coordinator = AgentCoordinator()
    await coordinator.register("parent", "parent", "root")
    await coordinator.register("child", "child", "parent")
    slots = SpecialistSlots(1)
    async with slots.slot() as lease:
        inner = {
            "agent_id": "parent",
            "coordinator": coordinator,
            "specialist_lease": lease,
            "specialist_multi_output": True,
        }
        ctx = ToolContext(
            context=inner, tool_name="wait_for_agents", tool_call_id="one", tool_arguments="{}"
        )
        result = json.loads(await wait_for_agents.on_invoke_tool(ctx, "{}"))
        assert result["success"] is False
        assert "alone" in result["error"]


@pytest.mark.asyncio
async def test_timed_out_wait_does_not_restart_stopped_parent():
    coordinator = AgentCoordinator()
    await coordinator.register("parent", "parent", "root")
    await coordinator.register("child", "child", "parent")
    slots = SpecialistSlots(1)
    child_started = asyncio.Event()
    release_child = asyncio.Event()

    async def child():
        async with slots.slot():
            child_started.set()
            await release_child.wait()

    async with slots.slot() as lease:
        inner = {"agent_id": "parent", "coordinator": coordinator, "specialist_lease": lease}
        ctx = ToolContext(
            context=inner, tool_name="wait_for_agents", tool_call_id="one", tool_arguments="{}"
        )
        waiting = asyncio.create_task(
            wait_for_agents.on_invoke_tool(ctx, json.dumps({"timeout_seconds": 1}))
        )
        worker = asyncio.create_task(child())
        await child_started.wait()
        await asyncio.sleep(1.1)
        await coordinator.request_stop("parent")
        release_child.set()
        await worker
        result = json.loads(await asyncio.wait_for(waiting, timeout=1))
        assert result["wait_outcome"] == "stopped"
        assert coordinator.statuses["parent"] == "stopped"


@pytest.mark.asyncio
async def test_multi_output_guard_is_set_even_without_report_state(monkeypatch):
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: None)
    context = {"parent_id": "root", "specialist_slots": SpecialistSlots(1)}
    report_hooks = hooks.ReportUsageHooks(model="test")
    await report_hooks.on_llm_end(
        RunContextWrapper(context=context), SimpleNamespace(), SimpleNamespace(output=[1, 2])
    )
    assert context["specialist_multi_output"] is True
    await report_hooks.on_llm_end(
        RunContextWrapper(context=context), SimpleNamespace(), SimpleNamespace(output=[1])
    )
    assert context["specialist_multi_output"] is False
