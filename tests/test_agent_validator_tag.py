# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A child created to validate a queued candidate carries its id from the first turn."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.core import execution, hooks
from strix.core.agents import AgentCoordinator
from strix.tools.agents_graph import tools as agents_graph
from strix.tools.agents_graph.tools import create_agent
from strix.tools.exploitation import tool as exploitation


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def queue(monkeypatch: pytest.MonkeyPatch) -> dict[str, dict[str, Any]]:
    items = {
        "q-0007": {"id": "q-0007", "status": "queued", "class_key": "sqli", "confidence": "high"},
        "q-0008": {"id": "q-0008", "status": "exploited", "class_key": "xss", "confidence": "high"},
    }
    monkeypatch.setattr(exploitation, "_queue", items)
    return items


async def _create(spawner: Any, **args: Any) -> dict[str, Any]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    ctx = ToolContext(
        context={"coordinator": coordinator, "agent_id": "root", "spawn_child_agent": spawner},
        tool_name=create_agent.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    payload = {"name": "SQLi Validator", "task": "confirm q-0007", **args}
    return cast(
        "dict[str, Any]", json.loads(await create_agent.on_invoke_tool(ctx, json.dumps(payload)))
    )


@pytest.mark.usefixtures("queue")
async def test_a_validator_is_spawned_with_its_candidate_and_the_candidates_class() -> None:
    seen: dict[str, Any] = {}

    async def _spawner(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"success": True, "agent_id": "child"}

    result = await _create(_spawner, validates="q-0007")

    assert result["success"] is True
    assert seen[agents_graph.VALIDATES_TAG] == "q-0007"
    assert seen["class_key"] == "sqli"


@pytest.mark.usefixtures("queue")
@pytest.mark.parametrize(("given", "booked"), [(None, "sqli"), ("idor", "idor")])
async def test_a_continued_validator_books_to_its_candidates_class_unless_told_otherwise(
    monkeypatch: pytest.MonkeyPatch, given: str | None, booked: str
) -> None:
    async def _continuation(*_: Any) -> tuple[None, str, list[str], str]:
        return None, "handoff", [], "xss"

    monkeypatch.setattr(agents_graph, "_continuation", _continuation)
    seen: dict[str, Any] = {}

    async def _spawner(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"success": True, "agent_id": "child"}

    result = await _create(_spawner, validates="q-0007", continues_from="old1", class_key=given)

    assert result["success"] is True
    assert seen["class_key"] == booked


@pytest.mark.usefixtures("queue")
@pytest.mark.parametrize("candidate", ["q-0008", "q-0099"])
async def test_only_a_queued_candidate_can_be_validated(candidate: str) -> None:
    async def _spawner(**_: Any) -> dict[str, Any]:
        raise AssertionError("must not spawn")

    result = await _create(_spawner, validates=candidate)

    assert result["success"] is False
    assert "not a queued exploitation candidate" in result["error"]


@pytest.mark.usefixtures("queue")
async def test_a_child_without_a_candidate_carries_no_tag() -> None:
    seen: dict[str, Any] = {}

    async def _spawner(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"success": True, "agent_id": "child"}

    await _create(_spawner)

    assert agents_graph.VALIDATES_TAG not in seen


async def test_the_tag_is_in_the_childs_metadata_before_its_first_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    at_start: dict[str, Any] = {}

    async def _first_turn(**kwargs: Any) -> None:
        agent_id = kwargs["context"]["agent_id"]
        at_start.update(coordinator.metadata.get(agent_id, {}))

    monkeypatch.setattr(execution, "run_agent_loop", _first_turn)
    result = await execution.spawn_child_agent(
        coordinator=coordinator,
        factory=lambda **_: None,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=cast("Any", None),
        max_turns=1,
        interactive=False,
        parent_ctx={"agent_id": "root"},
        name="SQLi Validator",
        task="confirm q-0007",
        skills=[],
        parent_history=[],
        class_key="sqli",
        validates="q-0007",
    )
    task = coordinator.runtimes[result["agent_id"]].task
    assert task is not None
    await asyncio.wait_for(task, 5)

    assert at_start.get(agents_graph.VALIDATES_TAG) == "q-0007"


def test_the_sub_agent_share_is_published() -> None:
    assert hooks.SUBAGENT_BUDGET_FRACTION == hooks._SUBAGENT_BUDGET_RESERVE
