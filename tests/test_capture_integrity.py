# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Gateway capture integrity is checked at promotion and recorded on the report (recon#512)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import render_vulnerability_md
from strix.tools.exploitation import tool as ex
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from pathlib import Path

_ID = "gw-0123456789ab-" + "a" * 32
_SHA = "b" * 64
_STAMP = "2026-11-26T10:00:00Z"
_CVSS = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "H",
    "integrity": "H",
    "availability": "H",
}


class _Gateway:
    _is_gateway_capture = True

    def __init__(self, *, verified: bool | None, sha: str | None = _SHA) -> None:
        self.verified = verified
        self.sha = sha

    async def capture_exists(self, request_id: str) -> bool:
        return request_id == _ID

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        del request_id, part
        extra: dict[str, Any] = {}
        if self.verified is not None:
            extra["integrity_verified"] = self.verified
        return SimpleNamespace(
            request=SimpleNamespace(raw="GET /x HTTP/1.1\r\n\r\n"),
            response=SimpleNamespace(raw="HTTP/1.1 200 OK\r\n\r\nusers"),
            integrity_sha256=self.sha,
            captured_at=_STAMP,
            **extra,
        )


async def _promote(
    client: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, control_id: str | None = None,
    anonymous_id: str | None = None, error_id: str | None = None,
) -> tuple[dict, ReportState]:
    monkeypatch.chdir(tmp_path)  # ReportState writes recon_runs/ under the current directory
    ex.hydrate_queue_from_disk(tmp_path)
    ex._queue["q-0001"] = {
        "id": "q-0001",
        "title": "SQLi",
        "guard_evidence": "raw concat",
        "minimal_witness": "id=1",
        "confidence": "high",
        "endpoint": "/x",
        "status": "queued",
    }
    rs = ReportState("run")
    set_global_report_state(rs)
    args = {
        "item_id": "q-0001",
        "status": "exploited",
        "caido_request_id": _ID,
        "control_request_id": control_id,
        "anonymous_request_id": anonymous_id,
        "error_request_id": error_id,
        "impact": "I",
        "technical_analysis": "TA",
        "poc_script_code": "curl x",
        "remediation_steps": "fix",
        "assumptions": "A",
        "counterevidence": "C",
        "severity_change_conditions": "S",
        "cwe": "CWE-89",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS,
    }
    ctx = ToolContext(
        context={"caido_client": client},
        tool_name="promote_finding",
        tool_call_id="c",
        tool_arguments="{}",
    )
    try:
        out = await ex.promote_finding.on_invoke_tool(ctx, json.dumps(args))
    finally:
        set_global_report_state(None)
    return json.loads(out), rs


@pytest.mark.asyncio
async def test_promotion_records_explicit_reach_capture_roles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    anonymous = "gw-0123456789ab-" + "c" * 32
    error = "gw-0123456789ab-" + "d" * 32

    class ThreeCaptures(_Gateway):
        async def capture_exists(self, request_id: str) -> bool:
            return request_id in {_ID, anonymous, error}

    out, state = await _promote(
        ThreeCaptures(verified=True), tmp_path, monkeypatch,
        anonymous_id=anonymous, error_id=error,
    )
    assert out["verdict"] == "exploited", out
    report = state.vulnerability_reports[0]
    assert report["http_exchange_ids"] == [_ID, anonymous, error]
    assert report["reach_capture_roles"] == {
        "operation": _ID,
        "anonymous_baseline": anonymous,
        "error_baseline": error,
    }


@pytest.mark.asyncio
async def test_promotion_refuses_partial_or_duplicate_reach_roles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    anonymous = "gw-0123456789ab-" + "c" * 32
    out, state = await _promote(
        _Gateway(verified=True), tmp_path, monkeypatch, anonymous_id=anonymous,
    )
    assert not out["success"] and not state.vulnerability_reports

    out, state = await _promote(
        _Gateway(verified=True), tmp_path, monkeypatch,
        anonymous_id=anonymous, error_id=anonymous,
    )
    assert not out["success"] and not state.vulnerability_reports


@pytest.mark.asyncio
async def test_a_verified_capture_records_its_hash_and_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(_Gateway(verified=True), tmp_path, monkeypatch)
    assert out["verdict"] == "exploited", out
    report = rs.vulnerability_reports[0]
    assert report["capture_integrity_sha256"] == _SHA
    assert report["captured_at"] == _STAMP
    md = render_vulnerability_md(report)
    assert _SHA in md and _STAMP in md


@pytest.mark.asyncio
@pytest.mark.parametrize("verified", [False, None])
async def test_a_capture_that_does_not_verify_files_a_lead(
    verified: bool | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(_Gateway(verified=verified), tmp_path, monkeypatch)
    assert out["verdict"] == "lead", out
    assert "integrity could not be verified" in out["reason"]
    report = rs.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert "capture_integrity_sha256" not in report and "proof_source" not in report
    assert "http_exchange_ids" not in report


@pytest.mark.asyncio
async def test_a_capture_with_no_recorded_hash_files_a_lead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(_Gateway(verified=True, sha=None), tmp_path, monkeypatch)
    assert out["verdict"] == "lead", out
    assert "capture_integrity_sha256" not in rs.vulnerability_reports[0]


async def _file_lead_then_cite_capture(
    gateway: _Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[dict[str, Any], dict[str, Any], ReportState]:
    """File a lead, then a duplicate of it that cites a gateway capture."""
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    set_global_report_state(rs)
    duplicate: dict[str, Any] = {"is_duplicate": False}

    async def judge(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return duplicate

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", judge)
    args = {
        "title": "SQLi",
        "description": "D",
        "impact": "I",
        "target": "https://t.example",
        "technical_analysis": "TA",
        "poc_description": "P",
        "poc_script_code": "curl x",
        "remediation_steps": "fix",
        "evidence": "E",
        "assumptions": "A",
        "counterevidence": "C",
        "confidence": "high",
        "severity_change_conditions": "S",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS,
        "endpoint": "/x",
        "method": "GET",
        "cwe": "CWE-89",
    }
    ctx = ToolContext(
        context={"caido_client": gateway},
        tool_name="create_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    try:
        first = json.loads(await create_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
        duplicate.update(is_duplicate=True, duplicate_id=first["report_id"])
        merged = json.loads(
            await create_vulnerability_report.on_invoke_tool(
                ctx, json.dumps({**args, "http_exchange_ids": [_ID]})
            )
        )
    finally:
        set_global_report_state(None)
    return first, merged, rs


@pytest.mark.asyncio
async def test_a_verified_direct_report_promotes_the_matched_lead_with_its_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, merged, rs = await _file_lead_then_cite_capture(
        _Gateway(verified=True), tmp_path, monkeypatch
    )
    assert merged["merged_into"] == first["report_id"], merged
    assert merged["proof_status"] == "exploited", merged
    report = rs.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["capture_integrity_sha256"] == _SHA
    assert report["captured_at"] == _STAMP


@pytest.mark.asyncio
async def test_a_hash_mismatch_leaves_the_matched_lead_a_lead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second, rs = await _file_lead_then_cite_capture(
        _Gateway(verified=False), tmp_path, monkeypatch
    )
    assert second["duplicate_of"] == first["report_id"], second
    [report] = rs.vulnerability_reports
    assert report["proof_status"] == "lead"
    assert "capture_integrity_sha256" not in report
    assert "captured_at" not in report


async def test_failed_trigger_keeps_its_identity_when_control_survives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control = "gw-0123456789ab-" + "c" * 32

    class Mixed(_Gateway):
        async def capture_exists(self, request_id: str) -> bool:
            return request_id in {_ID, control}

        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            result = await super().view_request(request_id, part=part)
            result.integrity_verified = request_id == control
            return result

    out, state = await _promote(Mixed(verified=True), tmp_path, monkeypatch, control)
    assert out["verdict"] == "lead"
    report = state.vulnerability_reports[0]
    assert not report.get("http_exchange_ids")
    assert report["promotion_exchange_ids"] == [_ID, control]
    assert report["evidence"].startswith("Request:\nGET /x")


async def test_malformed_promotion_id_is_not_persisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    invalid_id = "not a valid exchange id"
    out, state = await _promote(_Gateway(verified=True), tmp_path, monkeypatch, invalid_id)
    assert out["verdict"] == "lead"
    report = state.vulnerability_reports[0]
    assert invalid_id not in json.dumps(report)
    assert invalid_id not in (state.get_run_dir() / "vulnerabilities.json").read_text()
