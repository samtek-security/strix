# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""An XSS claim is exploited only through its candidate's browser proof (recon#4425).

A direct report cannot carry that proof, so with a proof host in the run it files as a lead, and a
queued XSS candidate cannot promote to exploited before preparing one. Without a host nothing
changes.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import browser_proof as bp
from strix.tools.exploitation import tool as ex
from strix.tools.reporting.tool import create_vulnerability_report
from tests.test_capture_integrity import _CVSS, _ID, _Gateway


if TYPE_CHECKING:
    from pathlib import Path


_DIRECT = {
    "title": "Reflected XSS in name",
    "description": "D",
    "impact": "I",
    "target": "https://t.example",
    "technical_analysis": "TA",
    "poc_description": "P",
    "poc_script_code": "curl x",
    "remediation_steps": "encode",
    "evidence": "E",
    "assumptions": "A",
    "counterevidence": "C",
    "confidence": "high",
    "severity_change_conditions": "S",
    "fix_effort": "low",
    "cvss_breakdown": _CVSS,
    "endpoint": "/x",
    "method": "GET",
    "cwe": "CWE-79",
    "http_exchange_ids": [_ID],
}


def _context(host: bool) -> dict[str, Any]:
    context: dict[str, Any] = {"caido_client": _Gateway(verified=True)}
    if host:
        context[bp.BROWSER_XSS_PROOF_KEY] = object()
    return context


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)  # ReportState writes recon_runs/ under the current directory
    ex.hydrate_queue_from_disk(tmp_path)
    rs = ReportState("run")
    set_global_report_state(rs)
    yield rs
    set_global_report_state(None)
    ex._queue.clear()


async def _direct(host: bool, **override: Any) -> dict[str, Any]:
    ctx = ToolContext(context=_context(host), tool_name="create_vulnerability_report", tool_call_id="c",
                      tool_arguments="{}")
    return json.loads(await create_vulnerability_report.on_invoke_tool(ctx, json.dumps({**_DIRECT, **override})))


@pytest.mark.asyncio
async def test_a_verified_direct_xss_report_files_as_a_lead_under_a_proof_host(state: ReportState) -> None:
    out = await _direct(host=True)
    assert out["success"] is True, out
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("proof_check_failed:")
    assert "browser execution proof" in out["warning"]


@pytest.mark.asyncio
@pytest.mark.parametrize("override", [{"cwe": "CWE-89", "title": "SQLi in id"}, {}])
async def test_other_reports_and_runs_without_a_host_keep_their_proof(state: ReportState,
                                                                      override: dict) -> None:
    host = bool(override)  # the SQLi report has a host; the XSS report has none
    out = await _direct(host=host, **override)
    assert out["success"] is True, out
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


@pytest.mark.parametrize(("class_key", "named", "needed"), [
    ("xss", (), True),
    (None, ("CWE-79",), True),
    (None, ("UNMAPPED:CWE_87",), True),
    (None, ("Stored cross-site scripting",), True),
    (None, ("CSP bypass via JSONP",), True),
    (None, ("Missing X-XSS-Protection header", "CWE-693"), True),
    (None, ("Missing X-XSS-Protection header", "CWE-16"), False),
    (None, ("SQL injection", "CWE-89"), False),
])
def test_the_classes_that_need_a_browser_proof(class_key: str | None, named: tuple, needed: bool) -> None:
    assert bp.needs_browser_proof(class_key, *named) is needed


async def _promote_xss(host: bool) -> dict[str, Any]:
    ex._queue["q-0001"] = {
        "id": "q-0001", "title": "Reflected XSS in name", "guard_evidence": "echoed unescaped",
        "minimal_witness": "?name=<img src=x onerror=1>", "confidence": "high", "endpoint": "/x",
        "status": "queued", "class_key": "xss",
    }
    args = {"item_id": "q-0001", "status": "exploited", "caido_request_id": _ID, "impact": "I",
            "technical_analysis": "TA", "poc_script_code": "curl x", "remediation_steps": "encode",
            "assumptions": "A", "counterevidence": "C", "severity_change_conditions": "S",
            "cwe": "CWE-79", "fix_effort": "low", "cvss_breakdown": _CVSS}
    ctx = ToolContext(context=_context(host), tool_name="promote_finding", tool_call_id="c", tool_arguments="{}")
    return json.loads(await ex.promote_finding.on_invoke_tool(ctx, json.dumps(args)))


@pytest.mark.asyncio
async def test_an_xss_candidate_without_a_prepared_proof_is_refused_and_stays_queued(state: ReportState) -> None:
    out = await _promote_xss(host=True)
    assert out["success"] is False and out["retriable"] is True, out
    assert "prepare_browser_xss_proof" in out["errors"][0]
    assert ex._queue["q-0001"]["status"] == "queued"
    assert state.vulnerability_reports == []


@pytest.mark.asyncio
async def test_without_a_proof_host_an_xss_candidate_promotes_as_before(state: ReportState) -> None:
    out = await _promote_xss(host=False)
    assert out.get("verdict") == "exploited", out


@pytest.mark.asyncio
async def test_a_proved_candidate_with_the_same_identity_upgrades_the_direct_lead(state: ReportState,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """The case recon#4425 lost: a direct XSS report first, then its candidate. The candidate is no
    longer closed as a duplicate of an exploited report; with a matching identity its proved
    promotion merges into the lead."""
    lead = await _direct(host=True)
    report_id = lead["report_id"]

    async def same_finding(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"is_duplicate": True, "duplicate_id": report_id, "confidence": 0.9, "reason": "same"}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", same_finding)
    ex._queue["q-0001"] = {
        "id": "q-0001", "title": "Reflected XSS in name", "guard_evidence": "echoed unescaped",
        "minimal_witness": "?name=<img src=x onerror=1>", "confidence": "high", "endpoint": "/x",
        "status": "queued", "class_key": "xss",
        "browser_proof": {"outcome": "proved", "render_capture_id": _ID, "proof_id": "xattempt1",
                          "beacon_capture_id": "gw-beacon-1", "input": {"source_kind": "reflected", "name": "name"},
                          "render_route": "/x?name=1"},
    }
    args = {"item_id": "q-0001", "status": "exploited", "impact": "I", "technical_analysis": "TA",
            "poc_script_code": "curl x", "remediation_steps": "encode", "assumptions": "A",
            "counterevidence": "C", "severity_change_conditions": "S", "cwe": "CWE-79", "fix_effort": "low",
            "cvss_breakdown": _CVSS, "endpoint": "/x", "method": "GET"}
    ctx = ToolContext(context=_context(True), tool_name="promote_finding", tool_call_id="c", tool_arguments="{}")
    out = json.loads(await ex.promote_finding.on_invoke_tool(ctx, json.dumps(args)))
    assert out.get("success") is True, out
    upgraded = [r for r in state.vulnerability_reports if r.get("proof_status") == "exploited"]
    assert len(upgraded) == 1 and _ID in (upgraded[0].get("http_exchange_ids") or []), state.vulnerability_reports
    assert ex._queue["q-0001"]["status"] == "exploited"
    # What the host's grade reads (recon findings._proof_cited): the item names the report, and the
    # report cites the rendered document's capture first.
    assert ex._queue["q-0001"]["report_id"] == upgraded[0]["id"]
    assert upgraded[0]["http_exchange_ids"][0] == _ID


@pytest.mark.asyncio
async def test_no_lead_warning_when_nothing_was_filed(state: ReportState, monkeypatch: pytest.MonkeyPatch) -> None:
    first = await _direct(host=True)
    assert first["success"] is True

    async def duplicate(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"is_duplicate": True, "duplicate_id": first["report_id"], "confidence": 0.9, "reason": "same"}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", duplicate)
    again = await _direct(host=True)
    assert again["success"] is False and "Filed as a lead" not in json.dumps(again), again


@pytest.mark.asyncio
async def test_no_lead_warning_when_the_report_could_not_be_persisted(state: ReportState) -> None:
    set_global_report_state(None)  # report state unavailable: nothing is saved
    out = await _direct(host=True)
    assert "Filed as a lead" not in json.dumps(out), out


@pytest.mark.asyncio
async def test_a_proved_candidate_whose_identity_differs_files_the_exploited_finding(
        state: ReportState, monkeypatch: pytest.MonkeyPatch) -> None:
    """The usual shape: the candidate's relative endpoint is not the direct report's identity, so
    the promotion files its own report beside the lead. That report is exploited, cites the rendered
    document first and is the one its item names, which is what the host's grade reads."""
    lead = await _direct(host=True, target="https://t.example/x")

    async def same_finding(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"is_duplicate": True, "duplicate_id": lead["report_id"], "confidence": 0.9, "reason": "same"}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", same_finding)
    ex._queue["q-0001"] = {
        "id": "q-0001", "title": "Reflected XSS in name", "guard_evidence": "echoed unescaped",
        "minimal_witness": "?name=<img src=x onerror=1>", "confidence": "high", "endpoint": "/x",
        "status": "queued", "class_key": "xss",
        "browser_proof": {"outcome": "proved", "render_capture_id": _ID, "proof_id": "xattempt1",
                          "beacon_capture_id": "gw-beacon-1", "input": {"source_kind": "reflected", "name": "name"},
                          "render_route": "/x?name=1"},
    }
    args = {"item_id": "q-0001", "status": "exploited", "impact": "I", "technical_analysis": "TA",
            "poc_script_code": "curl x", "remediation_steps": "encode", "assumptions": "A",
            "counterevidence": "C", "severity_change_conditions": "S", "cwe": "CWE-79", "fix_effort": "low",
            "cvss_breakdown": _CVSS}
    ctx = ToolContext(context=_context(True), tool_name="promote_finding", tool_call_id="c", tool_arguments="{}")
    out = json.loads(await ex.promote_finding.on_invoke_tool(ctx, json.dumps(args)))
    assert out.get("success") is True, out
    exploited = [r for r in state.vulnerability_reports if r.get("proof_status") == "exploited"]
    assert len(exploited) == 1, state.vulnerability_reports
    assert exploited[0]["http_exchange_ids"][0] == _ID
    assert ex._queue["q-0001"]["status"] == "exploited"
    assert ex._queue["q-0001"]["report_id"] == exploited[0]["id"]



@pytest.mark.asyncio
async def test_an_xss_candidate_with_a_client_trust_attempt_files_a_lead(
        state: ReportState, monkeypatch: pytest.MonkeyPatch) -> None:
    """prepare_browser_xss_proof refuses an item holding a client-trust attempt, so a refusal would
    leave it queued for good, and its client-trust capture does not show script ran."""
    from strix.tools.exploitation import client_trust_proof

    # A proved client-trust record: the accepted submission's capture, which shows no script ran.
    monkeypatch.setattr(client_trust_proof, "has_record", lambda item: True)
    monkeypatch.setattr(client_trust_proof, "client_trust_proof_gate", lambda item, cited: ("proved", _ID))
    monkeypatch.setattr(client_trust_proof, "client_trust_proof_summary", lambda item: "accepted")
    out = await _promote_xss(host=True)
    assert "prepare_browser_xss_proof" not in json.dumps(out), out
    # Nor does the client-trust capture stand in for script running: it files a lead.
    assert out.get("verdict") == "lead", out
    assert all(r.get("proof_status") != "exploited" for r in state.vulnerability_reports)



@pytest.mark.asyncio
async def test_an_xss_specialists_report_is_held_to_the_proof_whatever_it_names(state: ReportState) -> None:
    """The report is attributed to the caller's class, and the host grades it by that class."""
    state.agent_class_keys["agent-x"] = "xss"
    ctx = ToolContext(context={**_context(True), "agent_id": "agent-x"}, tool_name="create_vulnerability_report",
                      tool_call_id="c", tool_arguments="{}")
    out = json.loads(await create_vulnerability_report.on_invoke_tool(
        ctx, json.dumps({**_DIRECT, "title": "HTML injection in name", "cwe": "CWE-116"})))
    assert out["success"] is True, out
    assert state.vulnerability_reports[0]["proof_status"] == "lead"
