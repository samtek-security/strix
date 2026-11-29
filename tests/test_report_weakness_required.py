# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A new report names its CWE, or says why no CWE describes it."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report import state as report_state_module
from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import render_vulnerability_md
from strix.tools.exploitation import tool as exploitation
from strix.tools.reporting.tool import (
    _do_create,
    _do_create_dependency,
    create_dependency_report,
    create_vulnerability_report,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(report_state_module, "_global_report_state", None)
    monkeypatch.setattr(exploitation, "_queue", {})
    monkeypatch.setattr(exploitation, "_queue_path", None)
    monkeypatch.setattr(exploitation, "_require_redact", lambda: None)
    state = ReportState(run_name="weakness")
    set_global_report_state(state)
    return state


async def _file(**weakness: Any) -> dict[str, Any]:
    return await _do_create(
        title="Reflected input",
        description="D",
        impact="I",
        target="https://app.example.test",
        technical_analysis="T",
        poc_description="P",
        poc_script_code="curl https://app.example.test/?q=1",
        remediation_steps="R",
        evidence="E",
        assumptions="A",
        counterevidence="C",
        confidence="high",
        severity_change_conditions="S",
        fix_effort="low",
        cvss_breakdown={
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "L",
            "integrity": "L",
            "availability": "N",
        },
        endpoint="/",
        method="GET",
        cve=None,
        code_locations=None,
        **{"cwe": None, **weakness},
    )


@pytest.mark.parametrize("reason", [None, "", "   "])
async def test_a_filing_with_no_cwe_and_no_reason_is_refused(
    report_state: ReportState, reason: str | None
) -> None:
    result = await _file(no_cwe_reason=reason)

    assert result["success"] is False
    assert any("no_cwe_reason" in error for error in result["errors"])
    assert report_state.vulnerability_reports == []


@pytest.mark.parametrize("cwe", ["CWE-0", "CWE-000", "XSS", "CWE-12345678901"])
async def test_a_value_that_names_no_weakness_is_refused(
    report_state: ReportState, cwe: str
) -> None:
    result = await _file(cwe=cwe, no_cwe_reason="no CWE fits")

    assert result["success"] is False
    assert report_state.vulnerability_reports == []


async def test_a_reason_is_stored_when_no_cwe_is_named(report_state: ReportState) -> None:
    assert (await _file(no_cwe_reason=" no CWE fits "))["success"] is True

    report = report_state.vulnerability_reports[0]
    assert report["no_cwe_reason"] == "no CWE fits"
    assert "cwe" not in report
    assert "**No CWE:** no CWE fits" in render_vulnerability_md(report)


async def test_a_revision_that_names_a_cwe_drops_the_reason(report_state: ReportState) -> None:
    report_id = (await _file(no_cwe_reason="no CWE fits"))["report_id"]

    report_state.update_vulnerability_report(report_id, {"cwe": "CWE-79"}, update_reason="found it")

    report = report_state.vulnerability_reports[0]
    assert report["cwe"] == "CWE-79"
    assert "no_cwe_reason" not in report
    assert "No CWE" not in render_vulnerability_md(report)


async def test_a_named_cwe_drops_the_reason(report_state: ReportState) -> None:
    assert (await _file(cwe="CWE-79", no_cwe_reason="unsure"))["success"] is True

    report = report_state.vulnerability_reports[0]
    assert report["cwe"] == "CWE-79"
    assert "no_cwe_reason" not in report


async def test_a_dependency_filing_is_held_to_the_same_rule(report_state: ReportState) -> None:
    result = await _do_create_dependency(
        title="CVE-2021-23337 in lodash",
        description="D",
        target="repo",
        cve="CVE-2021-23337",
        package_name="lodash",
        installed_version="4.17.20",
        impact="I",
        remediation_steps="R",
        assumptions="A",
        package_ecosystem="npm",
        fixed_version=None,
        cwe=None,
        advisory_cvss=7.2,
        technical_analysis=None,
        fix_effort="low",
    )

    assert result["success"] is False
    assert any("no_cwe_reason" in error for error in result["errors"])
    assert report_state.vulnerability_reports == []


async def _promote_lead(**weakness: Any) -> dict[str, Any]:
    exploitation._queue["q-1"] = {
        "id": "q-1",
        "title": "Candidate",
        "status": "queued",
        "guard_evidence": "G",
        "minimal_witness": "W",
        "confidence": "medium",
        "endpoint": "/",
    }
    args = {"item_id": "q-1", "status": "lead", "reason": "blocked", **weakness}
    ctx = ToolContext(
        context={}, tool_name="promote_finding", tool_call_id="c", tool_arguments="{}"
    )
    return json.loads(await exploitation.promote_finding.on_invoke_tool(ctx, json.dumps(args)))


async def test_a_lead_verdict_with_no_weakness_stays_queued(report_state: ReportState) -> None:
    out = await _promote_lead()

    assert out["success"] is False
    assert out["retriable"] is True
    assert exploitation._queue["q-1"]["status"] == "queued"
    assert report_state.vulnerability_reports == []


async def test_a_lead_verdict_files_its_cwe(report_state: ReportState) -> None:
    assert (await _promote_lead(cwe="CWE-89: SQL injection"))["success"] is True

    assert report_state.vulnerability_reports[0]["cwe"] == "CWE-89"


async def test_the_boundary_drain_says_why_it_names_no_cwe(report_state: ReportState) -> None:
    exploitation._queue["q-1"] = {"id": "q-1", "title": "Candidate", "status": "queued"}

    assert exploitation.drain_pending_to_leads("out of rounds") == 1

    assert report_state.vulnerability_reports[0]["no_cwe_reason"]


def test_the_filing_instructions_never_offer_to_leave_an_unsure_cwe_out() -> None:
    description = " ".join(create_vulnerability_report.description.split())
    rules = description.split("**CVE / CWE rules**")[1].split("Common CWE references")[0]

    assert "omit the field entirely" not in rules
    assert "closest CWE" in rules
    assert "no_cwe_reason" in rules
    assert "Never invent" in rules


def test_the_dependency_instructions_ask_for_a_cwe_the_advisory_does_not_name() -> None:
    params = create_dependency_report.params_json_schema["properties"]
    cwe = " ".join(params["cwe"]["description"].split())
    reason = " ".join(params["no_cwe_reason"]["description"].split())

    assert "closest CWE" in cwe
    assert "Never invent" in cwe
    assert "describes the weakness" in reason
