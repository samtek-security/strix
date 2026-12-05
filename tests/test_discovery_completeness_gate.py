"""A worker cannot claim the route space is exhausted without a complete discovery record."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core.agents import AgentCoordinator
from strix.report.coverage import build_coverage_document
from strix.report.state import set_global_report_state
from strix.tools.coverage.tools import (
    _record_discovery_impl,
    _update_impl,
    discovery_completeness_errors,
    get_coverage_entries,
    hydrate_coverage_from_disk,
)
from strix.tools.finish.tool import finish_scan


if TYPE_CHECKING:
    from pathlib import Path


_FINISH_ARGS = json.dumps(
    {
        "executive_summary": "Summary.",
        "methodology": "Method.",
        "technical_analysis": "Analysis.",
        "recommendations": "Fix.",
    }
)


def _complete() -> dict[str, Any]:
    return {
        "target": "https://app.example.test",
        "wordlist_entries": 50,
        "gateway_evidence": ["gw-query: wordlist-run-1"],
        "nested_paths": ["/api/users/1/profile"],
        "parameters_tested": ["GET /search?q"],
        "method_matrix": ["/api/users: GET, POST, OPTIONS"],
        "static_documents": ["/robots.txt", "/openapi.json"],
        "static_scripts": ["/assets/app.js"],
        "agent_id": "root",
        "agent_name": "Root Agent",
    }


@pytest.fixture(autouse=True)
def _empty_discovery(tmp_path: Path) -> None:
    set_global_report_state(None)
    hydrate_coverage_from_disk(tmp_path)
    yield
    set_global_report_state(None)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("wordlist_entries", 49, "at least 50"),
        ("gateway_evidence", [], "gateway evidence"),
        ("nested_paths", [], "nested paths"),
        ("parameters_tested", [], "parameters"),
        ("method_matrix", [], "method matrix"),
        ("static_documents", [], "documentation"),
        ("static_scripts", [], "scripts"),
    ],
)
def test_each_missing_discovery_dimension_is_refused(
    field: str, value: Any, message: str
) -> None:
    record = _complete()
    record[field] = value

    result = _record_discovery_impl(**record)

    assert result["success"] is False
    assert any(message in error for error in result["errors"])
    assert discovery_completeness_errors() == ["discovery record is missing"]


def test_complete_record_persists_hydrates_and_reaches_the_artifact(tmp_path: Path) -> None:
    hydrate_coverage_from_disk(tmp_path)
    result = _record_discovery_impl(**_complete())

    assert result["success"] is True
    assert discovery_completeness_errors() == []
    persisted = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert persisted[result["entry_id"]]["discovery"]["wordlist_entries"] == 50

    hydrate_coverage_from_disk(tmp_path)
    assert discovery_completeness_errors() == []
    document = build_coverage_document(
        run_record={},
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )
    assert document["entries"][0]["discovery"]["method_matrix"]


async def _finish(*, scan_targets: list[str] | None = None) -> dict[str, Any]:
    ctx = ToolContext(
        context={
            "agent_id": "root",
            "parent_id": None,
            "coverage_tools": True,
            "scan_targets": scan_targets or ["https://app.example.test"],
        },
        tool_name="finish_scan",
        tool_call_id="call-1",
        tool_arguments=_FINISH_ARGS,
    )
    return json.loads(await finish_scan.on_invoke_tool(ctx, _FINISH_ARGS))


@pytest.mark.asyncio
async def test_unfinished_discovery_becomes_gap_and_finish_succeeds() -> None:
    result = await _finish()

    assert result["success"] is True
    assert result["scan_completed"] is True
    entry = get_coverage_entries()[0]
    assert entry["surface"] == "route-space discovery: https://app.example.test"
    assert entry["outcome"] == "needs_follow_up"
    assert entry["evidence"] == "Discovery evidence was incomplete when the report was finalized."


@pytest.mark.asyncio
async def test_finish_accepts_complete_record() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish()

    assert result["success"] is True
    assert result["scan_completed"] is True


@pytest.mark.asyncio
async def test_source_only_scan_does_not_require_route_discovery() -> None:
    result = await _finish(scan_targets=["/workspace/source"])

    assert result["success"] is True
    assert result["scan_completed"] is True


@pytest.mark.asyncio
async def test_reopened_discovery_record_remains_a_gap_while_finish_succeeds() -> None:
    recorded = _record_discovery_impl(**_complete())
    assert recorded["success"] is True
    updated = _update_impl(
        entry_id=recorded["entry_id"],
        outcome="needs_follow_up",
        evidence="A newly observed route invalidated the method matrix.",
        agent_id="root",
        agent_name="Root Agent",
    )
    assert updated["success"] is True

    result = await _finish()

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert get_coverage_entries()[0]["outcome"] == "needs_follow_up"


@pytest.mark.asyncio
async def test_finish_accepts_documented_offline_gap_without_exhaustion_claim() -> None:
    result = await _finish_with_gaps(
        ["https://app.example.test: Target stayed offline through the reporting reserve."]
    )

    assert result["success"] is True
    entries = get_coverage_entries()
    assert entries[0]["outcome"] == "needs_follow_up"
    assert "stayed offline" in entries[0]["evidence"]
    assert "discovery" not in entries[0]


async def _finish_with_gaps(discovery_gaps: list[str]) -> dict[str, Any]:
    ctx = ToolContext(
        context={
            "agent_id": "root",
            "parent_id": None,
            "coverage_tools": True,
            "scan_targets": ["https://app.example.test"],
        },
        tool_name="finish_scan",
        tool_call_id="call-gap",
        tool_arguments=_FINISH_ARGS,
    )
    args = json.loads(_FINISH_ARGS)
    args["discovery_gaps"] = discovery_gaps
    return json.loads(await finish_scan.on_invoke_tool(ctx, json.dumps(args)))


@pytest.mark.asyncio
async def test_scope_limited_review_finishes_without_exhaustion_claim() -> None:
    ctx = ToolContext(
        context={
            "agent_id": "root",
            "parent_id": None,
            "coverage_tools": True,
            "scan_targets": ["https://app.example.test/authorized-endpoint"],
        },
        tool_name="finish_scan",
        tool_call_id="call-scope-limited",
        tool_arguments=_FINISH_ARGS,
    )
    args = json.loads(_FINISH_ARGS)
    args["discovery_out_of_scope"] = ["https://app.example.test/authorized-endpoint"]

    result = json.loads(await finish_scan.on_invoke_tool(ctx, json.dumps(args)))

    assert result["success"] is True
    entry = get_coverage_entries()[0]
    assert entry["outcome"] == "needs_follow_up"
    assert entry["evidence"] == "Route enumeration was outside the user-authorized scope."
    assert "discovery" not in entry


@pytest.mark.asyncio
async def test_each_http_target_requires_its_own_discovery_record() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish(
        scan_targets=["https://app.example.test", "https://admin.example.test"]
    )

    assert result["success"] is True
    gaps = [entry for entry in get_coverage_entries() if entry["outcome"] == "needs_follow_up"]
    assert [entry["surface"] for entry in gaps] == [
        "route-space discovery: https://admin.example.test"
    ]


@pytest.mark.asyncio
async def test_reserve_stopped_discovery_becomes_gap_and_finish_succeeds() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.claim_reserve_notification()
    ctx = ToolContext(
        context={
            "agent_id": "root",
            "parent_id": None,
            "coordinator": coordinator,
            "coverage_tools": True,
            "scan_targets": ["https://app.example.test"],
        },
        tool_name="finish_scan",
        tool_call_id="call-reserve",
        tool_arguments=_FINISH_ARGS,
    )

    result = json.loads(await finish_scan.on_invoke_tool(ctx, _FINISH_ARGS))

    assert result["success"] is True
    assert result["scan_completed"] is True
    entry = get_coverage_entries()[0]
    assert entry["outcome"] == "needs_follow_up"
    assert entry["evidence"] == "Discovery remained incomplete when the reporting reserve began."


def test_reopened_record_accepts_corrected_discovery_and_keeps_history() -> None:
    recorded = _record_discovery_impl(**_complete())
    assert recorded["success"] is True
    assert _update_impl(
        entry_id=recorded["entry_id"],
        outcome="needs_follow_up",
        evidence="A new route invalidated the matrix.",
        agent_id="root",
        agent_name="Root Agent",
    )["success"] is True
    corrected = _complete()
    corrected["method_matrix"] = ["/api/users: GET, POST, PATCH, OPTIONS"]

    result = _record_discovery_impl(**corrected)

    assert result["success"] is True
    entry = get_coverage_entries()[0]
    assert entry["outcome"] == "no_issue_found"
    assert entry["discovery"]["method_matrix"] == corrected["method_matrix"]
    assert entry["history"][-1]["outcome"] == "needs_follow_up"
    assert entry["history"][-1]["discovery"]["method_matrix"] != corrected["method_matrix"]


def test_discovery_bookkeeping_is_not_counted_as_reviewed_surface() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    document = build_coverage_document(
        run_record={},
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )

    assert document["summary"]["surfaces_reviewed"] == 0
    assert document["summary"]["outcomes"] == {}
