"""The root may not finish over planned classes it never started while budget remains."""

from __future__ import annotations

import importlib
import json
import time
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.pacing import ELAPSED_BUDGET_KEY, elapsed_budget_from
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import stop_agent
from strix.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk
from strix.tools.finish.tool import finish_scan


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_CAP = 40.0
_BUDGET_S = 14400.0
_ARGS = json.dumps(
    {
        "executive_summary": "Summary.",
        "methodology": "Method.",
        "technical_analysis": "Analysis.",
        "recommendations": "Fix.",
    }
)


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    hydrate_coverage_from_disk(tmp_path)
    state = ReportState("finish-unstarted-classes")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _spent(state: ReportState, monkeypatch: pytest.MonkeyPatch, dollars: float) -> None:
    monkeypatch.setattr(state, "get_total_llm_cost", lambda: dollars)


async def _coordinator(cap: float | None = _CAP) -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "SQLi Class Lead", parent_id="root")
    await coordinator.attach_runtime("root", resumable=False)
    await coordinator.attach_runtime("child", resumable=False)
    coordinator.set_budget_limit_reader(lambda: cap)
    return coordinator


def _context(coordinator: AgentCoordinator, elapsed_s: float | None) -> dict[str, Any]:
    context: dict[str, Any] = {"coordinator": coordinator, "agent_id": "root", "parent_id": None}
    if elapsed_s is not None:
        context[ELAPSED_BUDGET_KEY] = {"started_at": time.time() - elapsed_s, "seconds": _BUDGET_S}
    return context


async def _finish(context: dict[str, Any]) -> dict[str, Any]:
    ctx = ToolContext(
        context=context, tool_name="finish_scan", tool_call_id="call-1", tool_arguments=_ARGS
    )
    result: dict[str, Any] = json.loads(await finish_scan.on_invoke_tool(ctx, _ARGS))
    return result


async def _stop(context: dict[str, Any], reason: str) -> dict[str, Any]:
    args = json.dumps({"target_agent_id": "child", "reason": reason})
    ctx = ToolContext(
        context=context, tool_name="stop_agent", tool_call_id="call-2", tool_arguments=args
    )
    result: dict[str, Any] = json.loads(await stop_agent.on_invoke_tool(ctx, args))
    return result


def _skip(key: str, reason: str = "self_reported_agent_not_reached") -> None:
    _record_impl(
        surface="class-skip",
        risk_area=key,
        outcome="needs_follow_up",
        evidence=reason,
        agent_id="root",
        agent_name="Root Agent",
    )


async def _finished_child(coordinator: AgentCoordinator) -> None:
    await coordinator.set_status("child", "completed")


async def test_finish_is_refused_over_unstarted_classes_while_budget_remains(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _coordinator()
    await _finished_child(coordinator)
    _spent(report_state, monkeypatch, 4.0)
    for key in ("ssrf", "bola"):
        _skip(key)
    _skip("nosqli", "self_reported_budget_exhausted")

    result = await _finish(_context(coordinator, elapsed_s=2160))

    assert result["success"] is False
    assert result["scan_completed"] is False
    assert result["skipped_classes"] == ["bola", "nosqli", "ssrf"]
    assert "bola, nosqli, ssrf" in result["error"]
    assert result["scan_progress"] == {"spend": 0.1, "elapsed": 0.15}
    assert report_state.scan_ended_exit_reason is None


async def test_a_recorded_blocker_on_the_class_surface_lets_the_scan_finish(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _coordinator()
    await _finished_child(coordinator)
    _spent(report_state, monkeypatch, 4.0)
    _skip("file-upload")
    _record_impl(
        surface="GET /",
        risk_area="file-upload: no upload route exists",
        outcome="needs_follow_up",
        evidence="Every form and route the crawl reached was checked; none accepts a file.",
        agent_id="root",
        agent_name="Root Agent",
    )

    result = await _finish(_context(coordinator, elapsed_s=2160))

    assert result["scan_completed"] is True, result


async def test_an_offline_advisory_skip_is_a_stated_blocker(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _coordinator()
    await _finished_child(coordinator)
    _spent(report_state, monkeypatch, 4.0)
    _skip("dependency", "self_reported_offline_advisory_unavailable")

    assert (await _finish(_context(coordinator, elapsed_s=2160)))["scan_completed"] is True


@pytest.mark.parametrize(
    ("dollars", "elapsed_s"),
    [(30.0, 2160.0), (4.0, 10800.0)],
    ids=["spend-past-wind-down", "elapsed-past-wind-down"],
)
async def test_finish_is_allowed_once_either_limit_reaches_the_wind_down(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch, dollars: float, elapsed_s: float
) -> None:
    coordinator = await _coordinator()
    await _finished_child(coordinator)
    _spent(report_state, monkeypatch, dollars)
    _skip("ssrf")

    assert (await _finish(_context(coordinator, elapsed_s)))["scan_completed"] is True


@pytest.mark.parametrize(
    ("cap", "elapsed_s"),
    [(None, None), (None, 2160.0), (_CAP, None)],
    ids=["neither-limit", "no-spend-cap", "no-elapsed-budget"],
)
async def test_a_scan_missing_either_limit_is_not_held(
    report_state: ReportState,
    monkeypatch: pytest.MonkeyPatch,
    cap: float | None,
    elapsed_s: float | None,
) -> None:
    coordinator = await _coordinator(cap=cap)
    await _finished_child(coordinator)
    _spent(report_state, monkeypatch, 4.0)
    _skip("ssrf")

    assert (await _finish(_context(coordinator, elapsed_s)))["scan_completed"] is True


@pytest.mark.parametrize(
    "reason",
    [
        "Class timebox reached; preserve results",
        "Baseline time-box reached",
        "Deadline reached for this class",
        "Agent time limit reached",
        "Time budget exhausted for this phase",
        "Out of time for this class",
        "Time's up for enumeration",
        "Scan deadline hit; wrap up",
    ],
)
async def test_stop_agent_refuses_an_invented_timebox_early_in_the_scan(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    coordinator = await _coordinator()
    _spent(report_state, monkeypatch, 4.0)

    result = await _stop(_context(coordinator, 2160), reason)

    assert result["success"] is False
    assert "time limit" in result["error"]
    assert coordinator.statuses["child"] == "running"


async def test_stop_agent_accepts_a_time_reason_past_the_wind_down(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _coordinator()
    _spent(report_state, monkeypatch, 4.0)

    result = await _stop(_context(coordinator, 12000), "Out of time; reclaim the budget")

    assert result["success"] is True, result
    assert coordinator.statuses["child"] == "stopped"


async def test_stop_agent_accepts_redundant_work_early_in_the_scan(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _coordinator()
    _spent(report_state, monkeypatch, 4.0)

    result = await _stop(
        _context(coordinator, 2160),
        "Duplicates the SQLi lead's scope; its requests timed out (gRPC deadline exceeded)",
    )

    assert result["success"] is True, result


@pytest.mark.parametrize(
    "reason",
    [
        "Target keeps answering with gRPC deadline reached",
        "Every request fails: upstream deadline passed",
        "Proxy reports deadline exceeded on each probe",
        "The OAuth session time expired and cannot be renewed",
        'Target returns "execution time limit exceeded" on every request',
        "The target enforces a time limit on uploads",
    ],
)
async def test_stop_agent_accepts_a_target_deadline_error_early_in_the_scan(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    coordinator = await _coordinator()
    _spent(report_state, monkeypatch, 4.0)

    result = await _stop(_context(coordinator, 2160), reason)

    assert result["success"] is True, result
    assert coordinator.statuses["child"] == "stopped"


@pytest.mark.parametrize(
    "raw",
    [None, {}, {"started_at": 0, "seconds": 14400}, {"started_at": 1.0, "seconds": True}],
)
def test_an_unusable_elapsed_budget_is_left_out(raw: Any) -> None:
    assert elapsed_budget_from({"elapsed_budget": raw} if raw is not None else {}) is None


def test_elapsed_budget_is_read_from_the_scan_config() -> None:
    assert elapsed_budget_from({"elapsed_budget": {"started_at": 10, "seconds": 60}}) == {
        "started_at": 10.0,
        "seconds": 60.0,
    }


async def test_the_runner_hands_both_limits_to_the_agents(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    importlib.import_module("tests.test_runner_mcp")._wire_runner(monkeypatch, tmp_path)
    seen: dict[str, Any] = {}

    async def run_agent_loop(**kwargs: Any) -> None:
        seen.update(kwargs["context"])

    monkeypatch.setattr(runner, "run_agent_loop", run_agent_loop)
    coordinator = AgentCoordinator()
    budget = {"started_at": 1765700000.0, "seconds": _BUDGET_S}

    await runner.run_strix_scan(
        scan_config={"targets": [], "scan_mode": "standard", "elapsed_budget": budget},
        scan_id="scan-pacing-wiring",
        image="img",
        coordinator=coordinator,
        max_budget_usd=_CAP,
        mcp_connection_requests=[],
    )

    assert seen[ELAPSED_BUDGET_KEY] == budget
    assert coordinator.max_budget_usd == _CAP
