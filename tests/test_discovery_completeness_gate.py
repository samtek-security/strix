"""Discovery reporting: what the ledger, the finish response, and the artifacts may claim.

The gate makes a discovery gap visible per target. It never withholds the report,
never lets a finite checklist read as proof that no routes remain, and never lets
discovery bookkeeping count as a security assessment.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core.agents import AgentCoordinator
from strix.core.inputs import build_scan_targets, build_web_scan_targets
from strix.report.coverage import build_coverage_document, security_outcome_counts
from strix.report.sarif import write_sarif
from strix.report.state import ReportState, set_global_report_state
from strix.tools.coverage.tools import (
    _record_discovery_impl,
    _record_impl,
    _update_impl,
    discovery_state,
    get_coverage_entries,
    hydrate_coverage_from_disk,
    record_discovery,
)
from strix.tools.finish.tool import finish_scan


if TYPE_CHECKING:
    from pathlib import Path


_TARGET = "https://app.example.test"
_OTHER = "https://admin.example.test"

_FINISH_ARGS = json.dumps(
    {
        "executive_summary": "Summary.",
        "methodology": "Method.",
        "technical_analysis": "Analysis.",
        "recommendations": "Fix.",
    }
)


def _complete(target: str = _TARGET) -> dict[str, Any]:
    return {
        "target": target,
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


def _run_record(*targets: str) -> dict[str, Any]:
    return {
        "targets_info": [
            {"type": "web_application", "details": {"target_url": target}, "original": target}
            for target in targets
        ]
    }


def _document(*targets: str) -> dict[str, Any]:
    return build_coverage_document(
        run_record=_run_record(*targets),
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )


async def _finish(
    *,
    web_targets: list[str] | None = None,
    scan_targets: list[str] | None = None,
    coordinator: AgentCoordinator | None = None,
    sections: dict[str, str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    web = web_targets if web_targets is not None else [_TARGET]
    context: dict[str, Any] = {
        "agent_id": "root",
        "parent_id": None,
        "coverage_tools": True,
        "scan_targets": scan_targets if scan_targets is not None else list(web),
        "scan_web_targets": web,
    }
    if coordinator is None:
        # Every run has one; finish_scan refuses without it.
        coordinator = AgentCoordinator()
        await coordinator.register("root", "strix", parent_id=None)
    context["coordinator"] = coordinator
    args = json.loads(_FINISH_ARGS)
    args.update(sections or {})
    args.update(extra)
    payload = json.dumps(args)
    ctx = ToolContext(
        context=context,
        tool_name="finish_scan",
        tool_call_id="call-1",
        tool_arguments=payload,
    )
    return json.loads(await finish_scan.on_invoke_tool(ctx, payload))


def _rows() -> list[dict[str, Any]]:
    return [entry for entry in get_coverage_entries() if "discovery" in entry]


@pytest.fixture(autouse=True)
def _empty_ledger(tmp_path: Path) -> None:
    set_global_report_state(None)
    hydrate_coverage_from_disk(tmp_path)
    yield
    set_global_report_state(None)


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A finish call only reports coverage counts once the report can be persisted."""
    monkeypatch.chdir(tmp_path)
    set_global_report_state(ReportState(run_name="discovery-test-run"))
    yield
    set_global_report_state(None)


# --- the checklist itself -------------------------------------------------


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
def test_each_missing_checklist_item_is_refused(field: str, value: Any, message: str) -> None:
    record = _complete()
    record[field] = value

    result = _record_discovery_impl(**record)

    assert result["success"] is False
    assert any(message in error for error in result["errors"])
    assert discovery_state(_TARGET)["status"] == "missing"


def test_complete_checklist_persists_hydrates_and_reaches_the_artifact(tmp_path: Path) -> None:
    hydrate_coverage_from_disk(tmp_path)
    result = _record_discovery_impl(**_complete())

    assert result["success"] is True
    assert discovery_state(_TARGET)["status"] == "complete"
    persisted = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert persisted[result["entry_id"]]["discovery"]["wordlist_entries"] == 50

    hydrate_coverage_from_disk(tmp_path)
    assert discovery_state(_TARGET)["status"] == "complete"
    document = _document(_TARGET)
    assert document["entries"][0]["discovery"]["method_matrix"]
    assert document["discovery"] == [discovery_state(_TARGET)]
    assert document["gaps"] == []


def test_a_completed_checklist_never_reads_as_route_space_exhaustion() -> None:
    result = _record_discovery_impl(**_complete())

    assert "not evidence that no undiscovered routes remain" in result["message"]
    assert "do not write the report as though the route space were exhausted" in result["message"]
    evidence = _rows()[0]["evidence"]
    assert evidence.startswith("Discovery checklist completed:")
    assert "does not establish that no undiscovered routes remain" in evidence
    assert "exhaust" not in evidence.lower()


def test_an_artifact_with_nothing_to_review_is_declared_absent_with_a_reason() -> None:
    record = _complete()
    record["static_scripts"] = []
    record["absent_artifacts"] = ["static_scripts: the API serves JSON and references no bundle"]

    result = _record_discovery_impl(**record)

    assert result["success"] is True
    assert discovery_state(_TARGET)["status"] == "complete"
    row = _rows()[0]
    assert row["discovery"]["absent"]["static_scripts"].startswith("the API serves JSON")
    assert "Declared absent: static_scripts" in row["evidence"]


@pytest.mark.parametrize(
    ("declaration", "message"),
    [
        ("static_scripts", "needs a reason"),
        ("static_scripts: ", "needs a reason"),
        ("gateway_evidence: no gateway available", "does not name a field"),
        ("method_matrix: nothing to list", "does not name a field"),
    ],
)
def test_an_absence_without_a_reason_or_outside_the_allowed_fields_is_refused(
    declaration: str, message: str
) -> None:
    record = _complete()
    record["static_scripts"] = []
    record["absent_artifacts"] = [declaration]

    result = _record_discovery_impl(**record)

    assert result["success"] is False
    assert any(message in error for error in result["errors"])


# --- per-target, case-sensitive identity ---------------------------------


def test_targets_differing_only_in_case_keep_separate_records() -> None:
    upper = f"{_TARGET}/API"
    lower = f"{_TARGET}/api"
    assert _record_discovery_impl(**_complete(upper))["success"] is True

    assert _record_discovery_impl(**_complete(lower))["success"] is True

    assert discovery_state(upper)["status"] == "complete"
    assert discovery_state(lower)["status"] == "complete"
    assert len(_rows()) == 2


@pytest.mark.asyncio
async def test_a_case_variant_target_still_gets_its_own_gap() -> None:
    upper = f"{_TARGET}/API"
    lower = f"{_TARGET}/api"
    assert _record_discovery_impl(**_complete(upper))["success"] is True

    result = await _finish(web_targets=[upper, lower])

    assert result["success"] is True
    assert result["discovery"]["incomplete_targets"] == [lower]
    gap = next(row for row in _rows() if row["discovery"]["target"] == lower)
    assert gap["outcome"] == "needs_follow_up"
    assert discovery_state(upper)["status"] == "complete"


@pytest.mark.asyncio
async def test_each_http_target_needs_its_own_checklist() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish(web_targets=[_TARGET, _OTHER])

    assert result["success"] is True
    assert result["discovery"]["incomplete_targets"] == [_OTHER]
    gaps = [row for row in _rows() if row["outcome"] == "needs_follow_up"]
    assert [row["surface"] for row in gaps] == [f"route-space discovery: {_OTHER}"]


def test_a_free_text_coverage_row_cannot_impersonate_a_discovery_record() -> None:
    result = _record_impl(
        surface=f"route-space discovery: {_TARGET}",
        risk_area="discovery completeness",
        outcome="no_issue_found",
        evidence="Looked around.",
        agent_id="root",
        agent_name="Root Agent",
    )

    assert result["success"] is False
    assert "record_discovery" in result["error"]
    assert discovery_state(_TARGET)["status"] == "missing"


# --- finish is never blocked --------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ({}, "Discovery evidence was incomplete when the report was finalized."),
        (
            {"discovery_gaps": [f"{_TARGET}: Target stayed offline through the reserve."]},
            "Target stayed offline through the reserve.",
        ),
        (
            {"discovery_out_of_scope": [_TARGET]},
            "Route enumeration was outside the user-authorized scope.",
        ),
    ],
)
async def test_finish_succeeds_and_publishes_the_stated_reason(
    extra: dict[str, Any], reason: str
) -> None:
    result = await _finish(**extra)

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert result["discovery"]["incomplete_targets"] == [_TARGET]
    assert "route space" in result["discovery_warning"]
    row = _rows()[0]
    assert row["outcome"] == "needs_follow_up"
    assert row["evidence"] == reason
    assert "wordlist_entries" not in row["discovery"]


@pytest.mark.asyncio
async def test_finish_succeeds_when_the_reporting_reserve_stopped_the_run() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.claim_reserve_notification()

    result = await _finish(coordinator=coordinator)

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert (
        _rows()[0]["evidence"] == "Discovery remained incomplete when the reporting reserve began."
    )


@pytest.mark.asyncio
async def test_finish_accepts_a_complete_checklist_without_recording_a_gap() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish()

    assert result["success"] is True
    assert "incomplete_targets" not in result["discovery"]
    assert "discovery_warning" not in result
    assert _rows()[0]["outcome"] == "no_issue_found"


def test_a_repository_without_a_workspace_subdir_is_not_a_web_target() -> None:
    """Its canonical name is the remote URL, which is not a route space."""
    config = {
        "targets": [
            {
                "type": "repository",
                "details": {"target_repo": "https://github.example.test/org/repo"},
                "original": "https://github.example.test/org/repo",
            }
        ]
    }

    assert build_scan_targets(config) == ["https://github.example.test/org/repo"]
    assert build_web_scan_targets(config) == []


def test_an_api_spec_contributes_its_base_url_as_a_web_target() -> None:
    config = {
        "targets": [
            {
                "type": "api_spec",
                "details": {
                    "target_spec": "https://api.example.test/openapi.json",
                    "base_urls": ["https://api.example.test"],
                },
                "original": "https://api.example.test/openapi.json",
            }
        ]
    }

    assert build_web_scan_targets(config) == ["https://api.example.test"]


@pytest.mark.asyncio
async def test_a_repository_named_by_its_remote_url_owes_no_discovery_evidence() -> None:
    remote = "https://github.example.test/org/repo"
    run_record = {
        "targets_info": [
            {"type": "repository", "details": {"target_repo": remote}, "original": remote}
        ]
    }

    result = await _finish(web_targets=[], scan_targets=[remote])
    document = build_coverage_document(
        run_record=run_record,
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )

    assert result["success"] is True
    assert "discovery" not in result
    assert document["discovery"] == []
    assert not [gap for gap in document["gaps"] if "discovery" in gap["kind"]]


@pytest.mark.asyncio
async def test_a_repositorys_remote_url_cannot_receive_discovery_evidence() -> None:
    remote = "https://github.example.test/org/repo"
    ctx = ToolContext(
        context={"agent_id": "root", "scan_targets": [remote], "scan_web_targets": []},
        tool_name="record_discovery",
        tool_call_id="call-1",
        tool_arguments="{}",
    )

    result = json.loads(await record_discovery.on_invoke_tool(ctx, json.dumps(_complete(remote))))

    assert result["success"] is False
    assert result["error"] == "target must exactly match an authorized web application target"
    assert result["authorized_web_targets"] == []


@pytest.mark.asyncio
async def test_a_source_only_scan_owes_no_route_discovery() -> None:
    result = await _finish(web_targets=[], scan_targets=["/workspace/source"])

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert "discovery" not in result
    assert _rows() == []


@pytest.mark.asyncio
async def test_a_gap_entry_naming_no_authorized_target_is_reported_not_applied() -> None:
    result = await _finish(discovery_gaps=["https://typo.example.test: offline"])

    assert result["success"] is True
    assert result["discovery"]["ignored_entries"] == ["https://typo.example.test: offline"]
    assert "exactly as it was authorized" in result["discovery"]["ignored_warning"]
    assert (
        _rows()[0]["evidence"] == "Discovery evidence was incomplete when the report was finalized."
    )


# --- scope exclusions take precedence ------------------------------------


@pytest.mark.asyncio
async def test_a_scope_exclusion_outranks_a_recorded_checklist_and_flags_the_conflict() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish(discovery_out_of_scope=[_TARGET])

    assert result["success"] is True
    assert result["discovery"]["scope_conflicts"] == [_TARGET]
    row = _rows()[0]
    assert row["outcome"] == "needs_follow_up"
    assert row["evidence"] == "Route enumeration was outside the user-authorized scope."
    assert "wordlist_entries" not in row["discovery"]
    assert "kept in history" in row["discovery"]["conflict"]
    assert row["history"][-1]["discovery"]["wordlist_entries"] == 50

    document = _document(_TARGET)
    kinds = [gap["kind"] for gap in document["gaps"]]
    assert kinds == ["discovery_scope_conflict", "discovery_incomplete"]
    assert document["discovery"][0]["status"] == "out_of_scope"


@pytest.mark.asyncio
async def test_an_excluded_target_cannot_accept_a_checklist_afterwards() -> None:
    assert (await _finish(discovery_out_of_scope=[_TARGET]))["success"] is True

    result = _record_discovery_impl(**_complete())

    assert result["success"] is False
    assert "outside the user-authorized scope" in result["error"]
    assert discovery_state(_TARGET)["status"] == "out_of_scope"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "second_pass",
    [
        {},
        {"discovery_gaps": [f"{_TARGET}: the host stopped answering"]},
    ],
)
async def test_a_scope_exclusion_survives_a_later_reconciliation(
    second_pass: dict[str, Any],
) -> None:
    assert _record_discovery_impl(**_complete())["success"] is True
    assert (await _finish(discovery_out_of_scope=[_TARGET]))["success"] is True

    result = await _finish(**second_pass)

    assert result["success"] is True
    state = discovery_state(_TARGET)
    assert state["status"] == "out_of_scope"
    assert state["detail"] == "Route enumeration was outside the user-authorized scope."
    assert "kept in history" in state["conflict"]
    assert result["discovery"]["scope_conflicts"] == [_TARGET]
    refused = _record_discovery_impl(**_complete())
    assert refused["success"] is False
    assert "outside the user-authorized scope" in refused["error"]


@pytest.mark.asyncio
async def test_a_reserve_stop_does_not_relax_a_documented_unavailability() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None)
    await coordinator.claim_reserve_notification()
    assert (await _finish(discovery_gaps=[f"{_TARGET}: the host refused every connection"]))[
        "success"
    ] is True

    result = await _finish(coordinator=coordinator)

    assert result["success"] is True
    state = discovery_state(_TARGET)
    assert state["status"] == "unavailable"
    assert state["detail"] == "the host refused every connection"


@pytest.mark.asyncio
async def test_an_excluded_target_does_not_reopen_into_an_open_item() -> None:
    assert (await _finish(discovery_out_of_scope=[_TARGET]))["success"] is True
    entry_id = _rows()[0]["entry_id"]

    result = _update_impl(
        entry_id=entry_id,
        outcome="needs_follow_up",
        evidence="Trying again on this target.",
        agent_id="root",
        agent_name="Root Agent",
    )

    assert result["success"] is False
    assert "not an open item" in result["error"]
    assert discovery_state(_TARGET)["status"] == "out_of_scope"


@pytest.mark.asyncio
async def test_a_scope_exclusion_leaves_another_target_evidence_untouched() -> None:
    assert _record_discovery_impl(**_complete(_OTHER))["success"] is True

    result = await _finish(web_targets=[_TARGET, _OTHER], discovery_out_of_scope=[_TARGET])

    assert result["success"] is True
    assert result["discovery"]["incomplete_targets"] == [_TARGET]
    assert "scope_conflicts" not in result["discovery"]
    assert discovery_state(_OTHER)["status"] == "complete"


# --- a rejected report cannot change the ledger --------------------------


@pytest.mark.asyncio
async def test_a_rejected_report_writes_no_discovery_evidence() -> None:
    rejected = await _finish(
        sections={"executive_summary": "  "},
        discovery_gaps=[f"{_TARGET}: first reason, written in error"],
    )

    assert rejected["success"] is False
    assert rejected["errors"] == ["Executive summary cannot be empty"]
    assert _rows() == []

    corrected = await _finish(discovery_gaps=[f"{_TARGET}: the corrected reason"])

    assert corrected["success"] is True
    assert _rows()[0]["evidence"] == "the corrected reason"


# --- reopening and correcting --------------------------------------------


def test_reopening_moves_the_invalidated_checklist_into_history() -> None:
    recorded = _record_discovery_impl(**_complete())

    reopened = _update_impl(
        entry_id=recorded["entry_id"],
        outcome="needs_follow_up",
        evidence="A newly observed route invalidated the method matrix.",
        agent_id="root",
        agent_name="Root Agent",
    )

    assert reopened["success"] is True
    row = _rows()[0]
    assert row["outcome"] == "needs_follow_up"
    assert row["discovery"] == {"target": _TARGET, "status": "unfinished"}
    assert row["history"][-1]["discovery"]["wordlist_entries"] == 50
    assert discovery_state(_TARGET)["status"] == "unfinished"


def test_update_coverage_cannot_close_a_discovery_row() -> None:
    recorded = _record_discovery_impl(**_complete())
    assert (
        _update_impl(
            entry_id=recorded["entry_id"],
            outcome="needs_follow_up",
            evidence="A new route invalidated the matrix.",
            agent_id="root",
            agent_name="Root Agent",
        )["success"]
        is True
    )

    result = _update_impl(
        entry_id=recorded["entry_id"],
        outcome="no_issue_found",
        evidence="Looks fine now.",
        agent_id="root",
        agent_name="Root Agent",
    )

    assert result["success"] is False
    assert "record_discovery" in result["error"]
    assert discovery_state(_TARGET)["status"] == "unfinished"


def test_reopening_without_a_stated_cause_is_refused() -> None:
    recorded = _record_discovery_impl(**_complete())

    result = _update_impl(
        entry_id=recorded["entry_id"],
        outcome="needs_follow_up",
        evidence="   ",
        agent_id="root",
        agent_name="Root Agent",
    )

    assert result["success"] is False
    assert any("invalidated" in error for error in result["errors"])
    assert discovery_state(_TARGET)["status"] == "complete"


def test_a_reopened_row_accepts_a_corrected_checklist_and_keeps_both_versions() -> None:
    recorded = _record_discovery_impl(**_complete())
    assert (
        _update_impl(
            entry_id=recorded["entry_id"],
            outcome="needs_follow_up",
            evidence="A new route invalidated the matrix.",
            agent_id="root",
            agent_name="Root Agent",
        )["success"]
        is True
    )
    corrected = _complete()
    corrected["method_matrix"] = ["/api/users: GET, POST, PATCH, OPTIONS"]

    result = _record_discovery_impl(**corrected)

    assert result["success"] is True
    row = _rows()[0]
    assert row["outcome"] == "no_issue_found"
    assert row["discovery"]["method_matrix"] == corrected["method_matrix"]
    assert row["history"][0]["discovery"]["method_matrix"] == _complete()["method_matrix"]
    assert row["history"][-1]["outcome"] == "needs_follow_up"


def test_a_second_checklist_for_a_closed_target_is_refused_with_the_way_forward() -> None:
    recorded = _record_discovery_impl(**_complete())

    result = _record_discovery_impl(**_complete())

    assert result["success"] is False
    assert result["existing_entry_id"] == recorded["entry_id"]
    assert "needs_follow_up" in result["error"]


@pytest.mark.asyncio
async def test_a_reopened_row_becomes_a_gap_and_finish_still_succeeds() -> None:
    recorded = _record_discovery_impl(**_complete())
    assert (
        _update_impl(
            entry_id=recorded["entry_id"],
            outcome="needs_follow_up",
            evidence="A newly observed route invalidated the method matrix.",
            agent_id="root",
            agent_name="Root Agent",
        )["success"]
        is True
    )

    result = await _finish()

    assert result["success"] is True
    assert result["discovery"]["incomplete_targets"] == [_TARGET]
    row = _rows()[0]
    assert row["outcome"] == "needs_follow_up"
    assert row["evidence"] == "A newly observed route invalidated the method matrix."


# --- bookkeeping is never a security count -------------------------------


def test_discovery_is_excluded_from_every_coverage_count() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    document = _document(_TARGET)

    assert document["summary"]["surfaces_reviewed"] == 0
    assert document["summary"]["outcomes"] == {}
    assert security_outcome_counts(get_coverage_entries()) == {}


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_the_finish_response_counts_no_discovery_row_as_coverage() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish()

    assert result["coverage_recorded"] == 0
    assert "coverage_outcomes" not in result
    assert "No coverage was recorded" in result["coverage_warning"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_a_discovery_gap_is_not_listed_as_an_unresolved_security_surface() -> None:
    assert (
        _record_impl(
            surface="GET /api/orders",
            risk_area="SQL injection",
            outcome="no_issue_found",
            evidence="Parameterized through the ORM.",
            agent_id="root",
            agent_name="Root Agent",
        )["success"]
        is True
    )

    result = await _finish()

    assert result["coverage_recorded"] == 1
    assert result["coverage_outcomes"] == {"no_issue_found": 1}
    assert "unresolved_surfaces" not in result
    assert result["discovery"]["incomplete_targets"] == [_TARGET]
    document = _document(_TARGET)
    assert [gap["kind"] for gap in document["gaps"]] == ["discovery_incomplete"]


def test_sarif_never_reports_a_discovery_row_as_a_security_pass(tmp_path: Path) -> None:
    assert _record_discovery_impl(**_complete())["success"] is True
    assert _record_discovery_impl(**_complete(_OTHER))["success"] is True
    assert (
        _update_impl(
            entry_id=_rows()[1]["entry_id"],
            outcome="needs_follow_up",
            evidence="A new route invalidated the matrix.",
            agent_id="root",
            agent_name="Root Agent",
        )["success"]
        is True
    )

    write_sarif(tmp_path, [], coverage=_document(_TARGET, _OTHER))

    document = json.loads((tmp_path / "findings.sarif").read_text(encoding="utf-8"))
    results = document["runs"][0]["results"]
    kinds = {
        result["properties"]["strix"]["surface"]: result["kind"]
        for result in results
        if result["ruleId"].startswith("strix-coverage")
    }
    assert kinds == {
        f"route-space discovery: {_TARGET}": "informational",
        f"route-space discovery: {_OTHER}": "open",
    }
    assert "pass" not in set(kinds.values())


# --- a stored record that contradicts itself -----------------------------


def _hydrate(tmp_path: Path, entry: dict[str, Any]) -> None:
    (tmp_path / "coverage.json").write_text(json.dumps({"cov-1": entry}), encoding="utf-8")
    hydrate_coverage_from_disk(tmp_path)


def _stored_checklist(**overrides: Any) -> dict[str, Any]:
    discovery = {
        "target": _TARGET,
        "status": "complete",
        "wordlist_entries": 50,
        "gateway_evidence": ["gw-query: wordlist-run-1"],
        "nested_paths": ["/api/users/1/profile"],
        "parameters_tested": ["GET /search?q"],
        "method_matrix": ["/api/users: GET, POST, OPTIONS"],
        "static_documents": ["/robots.txt"],
        "static_scripts": ["/assets/app.js"],
    }
    discovery.update(overrides)
    return {
        "surface": f"route-space discovery: {_TARGET}",
        "risk_area": "discovery completeness",
        "outcome": "no_issue_found",
        "evidence": "Discovery checklist completed.",
        "discovery": discovery,
    }


@pytest.mark.parametrize(
    ("overrides", "outcome", "expected_detail"),
    [
        ({"wordlist_entries": 3}, "no_issue_found", "wordlist_entries must be at least 50"),
        ({"method_matrix": []}, "no_issue_found", "the discovered-route method matrix is missing"),
        ({}, "needs_follow_up", "its outcome is not no_issue_found"),
    ],
)
def test_a_stored_record_claiming_completion_without_support_is_not_complete(
    tmp_path: Path,
    overrides: dict[str, Any],
    outcome: str,
    expected_detail: str,
) -> None:
    entry = _stored_checklist(**overrides)
    entry["outcome"] = outcome
    _hydrate(tmp_path, entry)

    state = discovery_state(_TARGET)

    assert state["status"] == "invalid"
    assert expected_detail in state["detail"]
    assert "claims completion but does not support it" in state["detail"]


@pytest.mark.asyncio
async def test_an_invalid_stored_record_becomes_a_reported_gap(tmp_path: Path) -> None:
    _hydrate(tmp_path, _stored_checklist(wordlist_entries=3))

    result = await _finish()
    document = _document(_TARGET)

    assert result["success"] is True
    assert result["discovery"]["incomplete_targets"] == [_TARGET]
    # The generic reason must not displace the one that says what is wrong.
    assert discovery_state(_TARGET)["status"] == "invalid"
    assert [state["status"] for state in document["discovery"]] == ["invalid"]
    assert [gap["kind"] for gap in document["gaps"]] == ["discovery_incomplete"]


@pytest.mark.asyncio
async def test_an_exclusion_flags_a_conflict_against_a_reopened_checklist() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True
    reopened = _update_impl(
        entry_id=_rows()[0]["entry_id"],
        outcome="needs_follow_up",
        evidence="A newly observed route invalidated the method matrix.",
        agent_id="worker",
        agent_name="Worker",
    )
    assert reopened["success"] is True
    assert discovery_state(_TARGET)["status"] == "unfinished"

    result = await _finish(discovery_out_of_scope=[_TARGET])

    # The checklist now sits in history, and the history is what proves the
    # enumeration happened before the restriction was declared.
    assert result["discovery"]["scope_conflicts"] == [_TARGET]
    assert "kept in history" in discovery_state(_TARGET)["conflict"]


# --- the gap reaches the customer-facing report --------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_the_persisted_report_names_every_target_without_discovery_evidence(
    tmp_path: Path,
) -> None:
    result = await _finish(
        web_targets=[_TARGET, _OTHER],
        discovery_gaps=[f"{_OTHER}: the host refused every connection"],
    )

    assert result["success"] is True
    report = next(tmp_path.rglob("penetration_test_report.md")).read_text(encoding="utf-8")
    assert "## Route discovery limitations" in report
    assert f"- `{_TARGET}` - Discovery evidence was incomplete" in report
    assert f"- `{_OTHER}` - the host refused every connection" in report
    # It states that coverage is unknown. Calling an excluded or unreachable
    # target "partly enumerated" would claim work the evidence does not show.
    assert "does not establish how much of any of their route spaces was examined" in report
    assert "partly enumerated" not in report
    assert report.index("Method.") < report.index("## Route discovery limitations")


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_the_persisted_report_carries_the_scope_conflict(tmp_path: Path) -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish(discovery_out_of_scope=[_TARGET])

    assert result["success"] is True
    report = next(tmp_path.rglob("penetration_test_report.md")).read_text(encoding="utf-8")
    assert "outside the user-authorized scope" in report
    assert "kept in history" in report


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_a_complete_checklist_adds_no_limitations_block(tmp_path: Path) -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    result = await _finish()

    assert result["success"] is True
    report = next(tmp_path.rglob("penetration_test_report.md")).read_text(encoding="utf-8")
    assert "Route discovery limitations" not in report


# --- bookkeeping never reads as a security conclusion --------------------


def _coverage_results(tmp_path: Path, document: dict[str, Any]) -> list[dict[str, Any]]:
    write_sarif(tmp_path, [], coverage=document)
    sarif = json.loads((tmp_path / "findings.sarif").read_text(encoding="utf-8"))
    return [
        result
        for result in sarif["runs"][0]["results"]
        if result["ruleId"].startswith("strix-coverage")
    ]


def test_a_recorded_checklist_is_labelled_as_discovery_not_a_clean_surface(
    tmp_path: Path,
) -> None:
    assert _record_discovery_impl(**_complete())["success"] is True
    document = _document(_TARGET)

    entry = next(entry for entry in document["entries"] if "discovery" in entry)
    result = next(
        result
        for result in _coverage_results(tmp_path, document)
        if result["properties"]["strix"]["surface"].endswith(_TARGET)
    )
    properties = result["properties"]["strix"]

    assert entry["outcome_label"] == "Discovery checklist recorded"
    assert "No issue identified" not in json.dumps(document)
    assert "No issue identified" not in result["message"]["text"]
    assert properties["coverage_kind"] == "route_discovery"
    assert properties["coverage_outcome"] == "discovery_checklist_recorded"
    assert properties["ledger_outcome"] == "no_issue_found"


def test_a_security_surface_keeps_its_own_outcome_label(tmp_path: Path) -> None:
    assert (
        _record_impl(
            surface="POST /login",
            risk_area="authentication",
            outcome="no_issue_found",
            evidence="Credential stuffing was rate limited after 5 attempts.",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )
    document = _document()

    entry = next(entry for entry in document["entries"] if entry["surface"] == "POST /login")
    result = next(
        result
        for result in _coverage_results(tmp_path, document)
        if result["properties"]["strix"]["surface"] == "POST /login"
    )

    assert entry["outcome_label"] == "No issue identified"
    assert result["properties"]["strix"]["coverage_outcome"] == "no_issue_found"
    assert "coverage_kind" not in result["properties"]["strix"]


def test_an_unresolved_class_skip_still_counts_in_the_outcome_histogram() -> None:
    assert (
        _record_impl(
            surface="class-skip",
            risk_area="server-side request forgery",
            outcome="needs_follow_up",
            evidence="No outbound fetch reached an attacker-controlled host.",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )
    assert _record_discovery_impl(**_complete())["success"] is True

    summary = _document(_TARGET)["summary"]

    # The histogram counts assessed surfaces, class skips included; only
    # discovery bookkeeping leaves it, and finish_scan agrees.
    assert summary["outcomes"] == {"needs_follow_up": 1}
    assert security_outcome_counts(get_coverage_entries()) == {"needs_follow_up": 1}
    assert summary["surfaces_reviewed"] == 0


# --- a run that stops before finish_scan ---------------------------------


def test_a_stopped_run_still_names_the_targets_without_evidence() -> None:
    assert _record_discovery_impl(**_complete())["success"] is True

    document = build_coverage_document(
        run_record={**_run_record(_TARGET, _OTHER), "status": "stopped"},
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
        exit_reason="budget_exceeded",
    )

    derived = [gap for gap in document["gaps"] if gap["kind"] == "discovery_incomplete"]
    assert [gap["target"] for gap in derived] == [_OTHER]
    assert derived[0]["status"] == "missing"
    assert f"No discovery evidence was recorded for {_OTHER}." in derived[0]["detail"]
    assert [state["status"] for state in document["discovery"]] == ["complete", "missing"]


def test_a_stopped_run_exports_the_unrecorded_target_to_sarif(tmp_path: Path) -> None:
    assert _record_discovery_impl(**_complete())["success"] is True
    document = build_coverage_document(
        run_record={**_run_record(_TARGET, _OTHER), "status": "stopped"},
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
        exit_reason="budget_exceeded",
    )

    kinds = {
        result["properties"]["strix"]["surface"]: result["kind"]
        for result in _coverage_results(tmp_path, document)
    }

    # The ledger holds no row for the second target, so iterating entries alone
    # published a file that said nothing at all about it.
    assert kinds == {
        f"route-space discovery: {_TARGET}": "informational",
        f"route-space discovery: {_OTHER}": "open",
    }
    derived = next(
        result
        for result in _coverage_results(tmp_path, document)
        if result["properties"]["strix"]["surface"].endswith(_OTHER)
    )
    assert derived["properties"]["strix"]["source"] == "runtime"
    assert derived["properties"]["strix"]["coverage_outcome"] == "discovery_incomplete"
    assert f"No discovery evidence was recorded for {_OTHER}." in derived["message"]["text"]


# --- an invalid record reads the same in every artifact -------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_the_report_gives_the_validation_error_not_the_stale_claim(
    tmp_path: Path,
) -> None:
    _hydrate(tmp_path, _stored_checklist(wordlist_entries=3))

    result = await _finish()

    assert result["success"] is True
    report = next(tmp_path.rglob("penetration_test_report.md")).read_text(encoding="utf-8")
    assert "claims completion but does not support it" in report
    assert "wordlist_entries must be at least 50" in report
    # Its stored evidence said the checklist was completed, which is the one
    # line that must not appear under the limitations.
    limitations = report.split("## Route discovery limitations", 1)[1]
    assert "Discovery checklist completed" not in limitations


def test_an_invalid_record_is_exported_to_sarif_as_an_open_result(tmp_path: Path) -> None:
    _hydrate(tmp_path, _stored_checklist(method_matrix=[]))
    document = _document(_TARGET)

    results = _coverage_results(tmp_path, document)
    result = next(
        item for item in results if item["properties"]["strix"]["surface"].endswith(_TARGET)
    )
    properties = result["properties"]["strix"]

    # One result, not an informational row beside a derived open one.
    assert len(results) == 1
    assert result["kind"] == "open"
    assert properties["coverage_outcome"] == "discovery_incomplete"
    assert properties["ledger_outcome"] == "no_issue_found"
    assert "claims completion but does not support it" in result["message"]["text"]


def test_a_class_skip_a_later_review_covered_leaves_the_histogram() -> None:
    assert (
        _record_impl(
            surface="class-skip",
            risk_area="sqli",
            outcome="needs_follow_up",
            evidence="self_reported_budget_exhausted",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )
    assert (
        _record_impl(
            surface="GET /search?q",
            risk_area="sqli",
            outcome="no_issue_found",
            evidence="Parameterized queries on every reachable path.",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )

    document = _document()

    # The follow-up is gone from the open items, so counting it here would make
    # the summary disagree with the report.
    assert document["gaps"] == []
    assert document["summary"]["outcomes"] == {"no_issue_found": 1}


def test_an_unresolved_class_skip_stays_in_the_histogram() -> None:
    assert (
        _record_impl(
            surface="class-skip",
            risk_area="sqli",
            outcome="needs_follow_up",
            evidence="self_reported_budget_exhausted",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )

    document = _document()

    assert [gap["kind"] for gap in document["gaps"]] == ["needs_follow_up"]
    assert document["summary"]["outcomes"] == {"needs_follow_up": 1}


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_finish_and_the_artifact_count_a_superseded_skip_the_same_way() -> None:
    assert (
        _record_impl(
            surface="class-skip",
            risk_area="sqli",
            outcome="needs_follow_up",
            evidence="self_reported_budget_exhausted",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )
    assert (
        _record_impl(
            surface="GET /search?q",
            risk_area="sqli",
            outcome="no_issue_found",
            evidence="Parameterized queries on every reachable path.",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )

    result = await _finish(web_targets=[])
    summary = _document()["summary"]

    # The scan's last word to the agent and the file the customer gets are one
    # histogram now, so a superseded skip cannot be dropped by one and kept by
    # the other.
    assert result["coverage_outcomes"] == {"no_issue_found": 1}
    assert summary["outcomes"] == {"no_issue_found": 1}
    assert "coverage_warning" not in result


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_finish_and_the_artifact_agree_on_an_unresolved_skip() -> None:
    assert (
        _record_impl(
            surface="class-skip",
            risk_area="sqli",
            outcome="needs_follow_up",
            evidence="self_reported_budget_exhausted",
            agent_id="worker",
            agent_name="Worker",
        )["success"]
        is True
    )

    result = await _finish(web_targets=[])
    summary = _document()["summary"]

    assert result["coverage_outcomes"] == {"needs_follow_up": 1}
    assert summary["outcomes"] == {"needs_follow_up": 1}


def test_an_invalid_checklist_is_validated_without_target_metadata(tmp_path: Path) -> None:
    _hydrate(tmp_path, _stored_checklist(wordlist_entries=3))

    # No targets_info, so the document carries no discovery states at all.
    document = build_coverage_document(
        run_record={},
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )

    assert document["discovery"] == []
    result = next(
        item
        for item in _coverage_results(tmp_path, document)
        if item["properties"]["strix"]["surface"].endswith(_TARGET)
    )

    assert result["kind"] == "open"
    assert result["properties"]["strix"]["coverage_outcome"] == "discovery_incomplete"
    assert result["properties"]["strix"]["ledger_outcome"] == "no_issue_found"
    assert "wordlist_entries must be at least 50" in result["message"]["text"]


@pytest.mark.parametrize("target", ["", "   ", None])
def test_a_discovery_row_naming_no_target_is_incomplete(tmp_path: Path, target: str | None) -> None:
    entry = _stored_checklist()
    if target is None:
        del entry["discovery"]["target"]
    else:
        entry["discovery"]["target"] = target
    _hydrate(tmp_path, entry)
    document = build_coverage_document(
        run_record=_run_record(_TARGET),
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )

    row = next(
        item
        for item in _coverage_results(tmp_path, document)
        if item["properties"]["strix"]["risk_area"] == "discovery completeness"
        and item["properties"]["strix"]["source"] != "runtime"
    )
    properties = row["properties"]["strix"]

    # Its checklist is otherwise complete, so only the missing target makes it
    # incomplete. The row's own claim survives as the ledger outcome.
    assert row["kind"] == "open"
    assert properties["coverage_outcome"] == "discovery_incomplete"
    assert properties["ledger_outcome"] == "no_issue_found"
    assert "names no target" in row["message"]["text"]
    assert "Discovery checklist recorded" not in row["message"]["text"]


def test_a_valid_checklist_without_target_metadata_stays_informational(tmp_path: Path) -> None:
    _hydrate(tmp_path, _stored_checklist())

    document = build_coverage_document(
        run_record={},
        entries=get_coverage_entries(),
        agent_graph={},
        vulnerability_reports=[],
    )
    result = next(
        item
        for item in _coverage_results(tmp_path, document)
        if item["properties"]["strix"]["surface"].endswith(_TARGET)
    )

    assert result["kind"] == "informational"
    assert result["properties"]["strix"]["coverage_outcome"] == "discovery_checklist_recorded"


# --- declarations are matched exactly ------------------------------------


@pytest.mark.asyncio
async def test_a_ported_target_keeps_its_own_documented_gap() -> None:
    ported = f"{_TARGET}:8443"

    result = await _finish(
        web_targets=[_TARGET, ported],
        discovery_gaps=[f"{ported}: the listener refused every connection"],
    )

    # Splitting on a bare colon read :8443 as the reason and published it
    # against the unported target, which was never the claim.
    states = {state["target"]: state for state in result["discovery"]["targets"]}
    assert states[ported]["status"] == "unavailable"
    assert states[ported]["detail"] == "the listener refused every connection"
    assert states[_TARGET]["status"] == "unfinished"
    assert "ignored_entries" not in result["discovery"]


@pytest.mark.asyncio
async def test_a_mistyped_declaration_is_reported_even_beside_a_valid_one() -> None:
    result = await _finish(
        web_targets=[_TARGET],
        discovery_gaps=[
            f"{_TARGET}: the host refused every connection",
            f"{_TARGET}/admin: typed a path that was never authorized",
        ],
    )

    discovery = result["discovery"]
    assert discovery["targets"][0]["detail"] == "the host refused every connection"
    assert discovery["ignored_entries"] == [
        f"{_TARGET}/admin: typed a path that was never authorized"
    ]
    assert "named no authorized target" in discovery["ignored_warning"]


@pytest.mark.asyncio
async def test_a_gap_entry_without_the_delimiter_is_not_applied() -> None:
    result = await _finish(discovery_gaps=[f"{_TARGET} offline", f"{_TARGET}:no-space"])

    assert result["discovery"]["targets"][0]["status"] == "unfinished"
    assert result["discovery"]["ignored_entries"] == [
        f"{_TARGET} offline",
        f"{_TARGET}:no-space",
    ]


@pytest.mark.asyncio
async def test_a_mistyped_exclusion_is_reported_beside_a_valid_one() -> None:
    result = await _finish(
        web_targets=[_TARGET, _OTHER],
        discovery_out_of_scope=[_TARGET, f"{_OTHER}/admin"],
    )

    discovery = result["discovery"]
    # No checklist existed to displace, so there is nothing to flag.
    assert "scope_conflicts" not in discovery
    states = {state["target"]: state["status"] for state in discovery["targets"]}
    assert states[_TARGET] == "out_of_scope"
    assert states[_OTHER] == "unfinished"
    assert discovery["ignored_entries"] == [f"{_OTHER}/admin"]
