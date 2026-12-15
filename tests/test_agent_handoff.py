"""A replacement agent starts from a fixed handoff of its predecessor's recorded work, built the
same way whatever ended the predecessor."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core import handoff
from strix.core.agents import AgentCoordinator
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import create_agent
from strix.tools.coverage import tools as coverage_tools
from strix.tools.todo import tools as todo_tools


if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    """Two agents' todos, coverage and reports; only ``a`` and ``b`` share a parent."""
    todos: dict[str, dict[str, dict[str, Any]]] = {}
    for agent_id in ("a", "b"):
        todos[agent_id] = {
            f"{agent_id}1": {
                "title": "Map routes",
                "status": "done",
                "priority": "high",
                "created_at": "1",
            },
            f"{agent_id}2": {
                "title": "Fingerprint stack",
                "status": "pending",
                "priority": "normal",
                "created_at": "2",
            },
        }
    todos["other"] = {"o1": {"title": "not mine", "status": "pending", "priority": "low"}}
    monkeypatch.setattr(todo_tools, "_todos_storage", todos)
    coverage = {
        f"c-{agent_id}": {
            "surface": "/login",
            "risk_area": "auth",
            "outcome": "tested",
            "agent_id": agent_id,
            "created_at": "1",
        }
        for agent_id in ("a", "b", "other")
    }
    monkeypatch.setattr(coverage_tools, "_coverage_storage", coverage)
    state = ReportState(run_name="handoff-test")
    state._report_snapshot = [
        {"id": f"vuln-{agent_id}", "agent_id": agent_id, "severity": "high", "title": "SQLi"}
        for agent_id in ("a", "b", "other")
    ]
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


@pytest.mark.usefixtures("recorded")
def test_the_handoff_lists_only_and_all_of_the_agents_recorded_work() -> None:
    got = handoff.agent_handoff("a")

    assert [t["todo_id"] for t in got["todos"]] == ["a1", "a2"]
    assert [c["entry_id"] for c in got["coverage"]] == ["c-a"]
    assert [r["report_id"] for r in got["reports"]] == ["vuln-a"]
    text = handoff.render_handoff(got)
    assert "not mine" not in text
    assert "vuln-other" not in text


async def _graph() -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    for agent_id in ("a", "b", "running"):
        await coordinator.register_specialist(
            agent_id, "Mapper", "root", task="t", skills=["xss", "idor"], class_key="xss"
        )
    await coordinator.register("other", "Elsewhere", parent_id=None)
    # Same records, different endings: a refusal for one, a plain stop for the other.
    await coordinator.set_status("a", "stopped", error="provider_refusal: refused")
    await coordinator.set_status("b", "stopped")
    await coordinator.set_status("running", "running")
    return coordinator


async def _create(coordinator: AgentCoordinator, **args: Any) -> tuple[dict[str, Any], dict]:
    seen: dict[str, Any] = {}

    async def spawner(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"success": True, "agent_id": "new"}

    ctx = ToolContext(
        context={"agent_id": "root", "coordinator": coordinator, "spawn_child_agent": spawner},
        tool_name=create_agent.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    out = json.loads(
        await create_agent.on_invoke_tool(ctx, json.dumps({"name": "x", "task": "t", **args}))
    )
    return out, seen


@pytest.mark.usefixtures("recorded")
async def test_a_handoff_is_the_same_whether_or_not_a_refusal_ended_the_agent() -> None:
    coordinator = await _graph()

    refused, refused_seen = await _create(coordinator, continues_from="a")
    plain, plain_seen = await _create(coordinator, continues_from="b")

    assert refused["success"] and plain["success"]
    for agent_id, seen in (("a", refused_seen), ("b", plain_seen)):
        assert seen["task"] == f"t\n\n{handoff.render_handoff(handoff.agent_handoff(agent_id))}"
    renamed = {"a": "b", "a1": "b1", "a2": "b2", "c-a": "c-b", "vuln-a": "vuln-b"}
    a_text = handoff.render_handoff(handoff.agent_handoff("a"))
    for old, new in sorted(renamed.items(), key=lambda kv: -len(kv[0])):
        a_text = a_text.replace(f"{old}]", f"{new}]").replace(f"- {old} ", f"- {new} ")
    assert a_text == handoff.render_handoff(handoff.agent_handoff("b"))
    assert refused_seen["skills"] == plain_seen["skills"] == ["xss", "idor"]


@pytest.mark.usefixtures("recorded")
async def test_explicit_skills_win_over_the_predecessors() -> None:
    out, seen = await _create(await _graph(), continues_from="a", skills=["xss"])

    assert out["success"] and seen["skills"] == ["xss"]


@pytest.mark.usefixtures("recorded")
async def test_a_replacement_keeps_the_predecessors_class_unless_told_otherwise() -> None:
    coordinator = await _graph()

    _, inherited = await _create(coordinator, continues_from="a")
    _, chosen = await _create(coordinator, continues_from="a", class_key="idor")

    assert inherited["class_key"] == "xss"
    assert chosen["class_key"] == "idor"


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("running", "stop it with stop_agent"),
        ("other", "not one of your descendants"),
        ("ghost", "not one of your descendants"),
    ],
)
@pytest.mark.usefixtures("recorded")
async def test_continues_from_refuses_a_live_or_foreign_agent(target: str, message: str) -> None:
    out, seen = await _create(await _graph(), continues_from=target)

    assert not out["success"]
    assert message in out["error"]
    assert seen == {}
