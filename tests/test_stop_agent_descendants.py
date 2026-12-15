"""stop_agent acts only on the caller's own descendants."""

from __future__ import annotations

import json
from typing import Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.core.agents import AgentCoordinator
from strix.tools.agents_graph.tools import STOP_DESCENDANTS_ONLY_KEY, stop_agent


async def _tree() -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("bola", "authz-bola", parent_id="root")
    await coordinator.register("bfla", "authz-bfla", parent_id="root")
    await coordinator.register("worker", "bola-worker", parent_id="bola")
    for agent_id in ("root", "bola", "bfla", "worker"):
        await coordinator.attach_runtime(agent_id, resumable=False)
        await coordinator.set_status(agent_id, "running")
    return coordinator


async def _stop(
    coordinator: AgentCoordinator, caller: str, target: str, *, descendants_only: bool = True
) -> dict[str, Any]:
    ctx = ToolContext(
        context={
            "coordinator": coordinator,
            "agent_id": caller,
            STOP_DESCENDANTS_ONLY_KEY: descendants_only,
        },
        tool_name="stop_agent",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    args = json.dumps({"target_agent_id": target, "reason": "redundant with another agent"})
    return cast("dict[str, Any]", json.loads(await stop_agent.on_invoke_tool(ctx, args)))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("caller", "target"),
    [("bola", "bfla"), ("worker", "bola"), ("worker", "root"), ("bfla", "worker")],
)
async def test_a_non_descendant_cannot_be_stopped(caller: str, target: str) -> None:
    coordinator = await _tree()

    result = await _stop(coordinator, caller, target)

    assert result["success"] is False
    assert "not one of your descendants" in result["error"]
    assert coordinator.statuses[target] == "running"


@pytest.mark.asyncio
async def test_a_parent_still_reaches_its_own_child() -> None:
    coordinator = await _tree()

    result = await _stop(coordinator, "bola", "worker")

    assert "not one of your descendants" not in json.dumps(result)


@pytest.mark.asyncio
async def test_without_the_limit_a_peer_stop_is_still_allowed() -> None:
    coordinator = await _tree()

    result = await _stop(coordinator, "bola", "bfla", descendants_only=False)

    assert "not one of your descendants" not in json.dumps(result)
