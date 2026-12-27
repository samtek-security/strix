# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A capture-backed promotion claims its endpoint as keyed digests stated before redaction.

Only a verified promotion whose request evidence is the cited capture's own bytes is marked
``evidence_source=gateway_capture`` and carries ``request_digests``. The host states the digests
from the raw endpoint, so different secret values in a path or query never collapse into one
marker, and only the digests are kept. Agent-pasted text never carries a claim.
"""

from __future__ import annotations

import json
import logging
import threading
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import tool as ex
from strix.tools.reporting.tool import _same_claimed_request, create_vulnerability_report


if TYPE_CHECKING:
    from pathlib import Path

_ID = "gw-0123456789ab-" + "a" * 32
_SHA = "b" * 64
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
_FIELDS = {
    "impact": "I",
    "technical_analysis": "TA",
    "poc_script_code": "curl x",
    "remediation_steps": "fix",
    "assumptions": "A",
    "counterevidence": "C",
    "severity_change_conditions": "S",
    "fix_effort": "low",
    "cvss_breakdown": _CVSS,
    "cwe": "CWE-89",
}
_SECRET_ENDPOINT = "https://app.example/users/jane.doe@example.org/login?token=s3cr3t-value"  # noqa: S105
_CAPTURE_REQUEST = 'POST /users/[REDACTED]/login HTTP/1.1\r\n\r\n{"password":"[REDACTED]"}'
_PASTED_BODY = "PASTED-BODY-hunter2"


class _Gateway:
    """The gateway capture view: its request is the gateway's redacted record of what it sent."""

    _is_gateway_capture = True

    def __init__(
        self,
        *,
        verified: bool = True,
        fetchable: bool = True,
        request: str = _CAPTURE_REQUEST,
        response: str = "HTTP/1.1 200 OK\r\n\r\nusers",
    ) -> None:
        self.verified = verified
        self.fetchable = fetchable
        self.request = request
        self.response = response

    async def capture_exists(self, request_id: str) -> bool:
        return request_id == _ID

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        del request_id, part
        if not self.fetchable:
            raise RuntimeError("capture unavailable")
        return SimpleNamespace(
            request=SimpleNamespace(raw=self.request),
            response=SimpleNamespace(raw=self.response),
            integrity_sha256=_SHA,
            captured_at="2026-11-30T10:00:00Z",
            integrity_verified=self.verified,
        )


def _masking(text: Any) -> Any:
    if not isinstance(text, str):
        return text
    for secret in ("jane.doe@example.org", "s3cr3t-value", "hunter2"):
        text = text.replace(secret, "[REDACTED]")
    return text


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Recon's redactor and endpoint hook. The hook records what it was given."""
    seen: list[str] = []

    def state(endpoint: str) -> dict[str, str]:
        seen.append(endpoint)
        return {"path": "1" * 64, "query": "2" * 64}

    monkeypatch.setattr(ex, "_resolve_redact", lambda: _masking)
    monkeypatch.setattr(ex, "_resolve_endpoint_stater", lambda: state)
    return seen


async def _promote(
    gateway: _Gateway, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **extra: Any
) -> tuple[dict, ReportState]:
    monkeypatch.chdir(tmp_path)
    ex.hydrate_queue_from_disk(tmp_path)
    ex._queue["q-0001"] = {
        "id": "q-0001",
        "title": "SQLi",
        "guard_evidence": "g",
        "minimal_witness": "w",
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
        "endpoint": _SECRET_ENDPOINT,
        "method": "POST",
        **_FIELDS,
        **extra,
    }
    ctx = ToolContext(
        context={"caido_client": gateway},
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
async def test_a_capture_backed_promotion_claims_its_raw_endpoint_as_digests(
    host: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        out, rs = await _promote(_Gateway(), tmp_path, monkeypatch)
    assert out["verdict"] == "exploited", out
    report = rs.vulnerability_reports[0]
    assert host == [_SECRET_ENDPOINT], "the host states the endpoint before redaction"
    assert report["request_digests"] == {"path": "1" * 64, "query": "2" * 64, "capture_id": _ID}
    assert report["evidence_source"] == "gateway_capture"
    stored = json.dumps(rs.vulnerability_reports) + caplog.text
    for secret in ("jane.doe@example.org", "s3cr3t-value"):
        assert secret not in stored, secret


@pytest.mark.asyncio
@pytest.mark.usefixtures("host")
async def test_a_pasted_body_is_replaced_by_the_cited_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(
        _Gateway(),
        tmp_path,
        monkeypatch,
        request=f"POST /x HTTP/1.1\r\n\r\n{_PASTED_BODY}",
        response="200 OK",
    )
    assert out["verdict"] == "exploited", out
    report = rs.vulnerability_reports[0]
    assert "PASTED-BODY" not in report["evidence"], "the cited capture's bytes replace pasted text"
    assert "[REDACTED]" in report["evidence"]
    assert report["evidence_source"] == "gateway_capture"
    assert "body" not in report["request_digests"]


@pytest.mark.asyncio
async def test_pasted_text_without_the_capture_never_carries_a_claim(
    host: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(
        _Gateway(fetchable=False),
        tmp_path,
        monkeypatch,
        request=f"POST /x HTTP/1.1\r\n\r\n{_PASTED_BODY}",
        response="200 OK",
    )
    report = rs.vulnerability_reports[0]
    assert report["proof_status"] == "lead", out
    assert "evidence_source" not in report and "request_digests" not in report
    assert host == []


@pytest.mark.asyncio
async def test_an_unverified_capture_carries_no_claim(
    host: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(_Gateway(verified=False), tmp_path, monkeypatch)
    assert out["verdict"] == "lead", out
    report = rs.vulnerability_reports[0]
    assert "evidence_source" not in report and "request_digests" not in report
    assert host == []


class _Reads(_Gateway):
    """A gateway whose reads verify, or carry a hash, as scripted per read; later reads verify."""

    def __init__(self, script: list[tuple[bool, str]]) -> None:
        super().__init__()
        self.script = script
        self.reads = 0

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        got = await super().view_request(request_id, part=part)
        if self.reads < len(self.script):
            got.integrity_verified, got.integrity_sha256 = self.script[self.reads]
        self.reads += 1
        return got


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "script",
    [
        [(False, _SHA), (False, _SHA)],  # the evidence reads never verify
        [(True, "f" * 64)],  # the evidence read verified a different hash
    ],
)
async def test_evidence_not_bound_to_the_checked_hash_files_a_lead(
    script: list[tuple[bool, str]],
    host: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gateway = _Reads(script)
    out, rs = await _promote(gateway, tmp_path, monkeypatch)
    assert out["verdict"] == "lead", out
    assert "integrity could not be verified" in out["reason"]
    report = rs.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert "evidence_source" not in report and "request_digests" not in report
    assert "capture_integrity_sha256" not in report and "http_exchange_ids" not in report
    assert host == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("host")
async def test_a_transient_evidence_read_failure_is_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, rs = await _promote(_Reads([(False, _SHA)]), tmp_path, monkeypatch)
    assert out["verdict"] == "exploited", out
    report = rs.vulnerability_reports[0]
    assert report["evidence_source"] == "gateway_capture" and "request_digests" in report


@pytest.mark.asyncio
async def test_standalone_strix_marks_the_evidence_but_states_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ex, "_resolve_redact", lambda: _masking)
    monkeypatch.setattr(ex, "_resolve_endpoint_stater", lambda: None)
    out, rs = await _promote(_Gateway(), tmp_path, monkeypatch)
    assert out["verdict"] == "exploited", out
    report = rs.vulnerability_reports[0]
    assert report["evidence_source"] == "gateway_capture" and "request_digests" not in report


@pytest.mark.parametrize(
    "answer",
    [
        None,
        {"path": "x"},
        {"path": "1" * 64},
        {"path": "1" * 64, "query": "Z" * 64},
        {"path": "1" * 64, "query": "2" * 64, "raw": "s3cr3t"},
    ],
)
def test_only_well_formed_digests_are_kept(answer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ex, "_resolve_endpoint_stater", lambda: lambda _endpoint: answer)
    assert ex._state_endpoint(_SECRET_ENDPOINT) is None


def test_a_failing_host_states_nothing_and_logs_no_endpoint(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(endpoint: str) -> dict[str, str]:
        raise RuntimeError(endpoint)

    monkeypatch.setattr(ex, "_resolve_endpoint_stater", lambda: broken)
    with caplog.at_level(logging.DEBUG):
        assert ex._state_endpoint(_SECRET_ENDPOINT) is None
    assert "s3cr3t-value" not in caplog.text


def test_a_revised_endpoint_drops_the_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    report_id = rs.add_vulnerability_report(
        title="SQLi",
        severity="high",
        endpoint="/x",
        method="POST",
        evidence="E",
        proof_status="exploited",
        request_digests={"path": "1" * 64, "query": "2" * 64, "capture_id": "trigger"},
        evidence_source="gateway_capture",
    )
    revised = rs.update_vulnerability_report(report_id, {"endpoint": "/y"})
    assert revised is not None
    assert "request_digests" not in revised and "evidence_source" not in revised


@pytest.mark.asyncio
async def test_a_direct_report_with_agent_evidence_never_carries_a_claim(
    host: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    set_global_report_state(rs)

    async def judge(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"is_duplicate": False}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", judge)
    args = {
        "title": "SQLi",
        "description": "D",
        "target": "https://t.example",
        "poc_description": "P",
        "evidence": f"Request:\nPOST /x\n\n{_PASTED_BODY}",
        "confidence": "high",
        "endpoint": _SECRET_ENDPOINT,
        "method": "POST",
        "http_exchange_ids": [_ID],
        **_FIELDS,
    }
    ctx = ToolContext(
        context={"caido_client": _Gateway()},
        tool_name="create_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    try:
        await create_vulnerability_report.on_invoke_tool(ctx, json.dumps(args))
    finally:
        set_global_report_state(None)
    report = rs.vulnerability_reports[0]
    assert "evidence_source" not in report and "request_digests" not in report
    assert host == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("verified", "captured", "source", "trigger"),
    [
        (True, True, "proxy_history", _ID),
        (True, False, "gateway_capture", _ID),
        (False, True, "gateway_capture", _ID),
        (True, True, "gateway_capture", ""),
    ],
)
async def test_only_a_verified_gateway_capture_claims(
    verified: bool, captured: bool, source: str, trigger: str, host: list[str]
) -> None:
    claim = await ex._capture_claim(
        verified=verified,
        captured=captured,
        source=source,
        endpoint=_SECRET_ENDPOINT,
        trigger=trigger,
    )
    assert claim == {"request_digests": None, "evidence_source": None}
    assert host == []


@pytest.mark.asyncio
async def test_without_an_endpoint_argument_nothing_redacted_is_stated(host: list[str]) -> None:
    claim = await ex._capture_claim(
        verified=True, captured=True, source="gateway_capture", endpoint=None, trigger=_ID
    )
    assert claim == {"request_digests": None, "evidence_source": "gateway_capture"}
    assert host == [], "a queued item's stored endpoint is already redacted"


@pytest.mark.asyncio
async def test_the_host_runs_off_the_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    loop_thread = threading.get_ident()
    threads: list[int] = []

    def state(_endpoint: str) -> dict[str, str]:
        threads.append(threading.get_ident())
        return {"path": "1" * 64, "query": "2" * 64}

    monkeypatch.setattr(ex, "_resolve_endpoint_stater", lambda: state)
    claim = await ex._capture_claim(
        verified=True, captured=True, source="gateway_capture", endpoint="/x", trigger=_ID
    )
    assert claim["request_digests"]["capture_id"] == _ID
    assert threads and threads[0] != loop_thread


_SENT = "GET /parts/list?bin=7%27+OR+1%3D1--&sort=name HTTP/1.1\r\nHost: depot.example\r\n\r\n"
_QUERY = "bin=7%27+OR+1%3D1--&sort=name"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("endpoint", "method"),
    [
        ("/parts/list", "GET"),
        ("/parts/list", "get"),
        ("GET /parts/list", None),
        ("GET /parts/list", "GET"),
        ("https://depot.example/parts/list", "GET"),
        ("https://Depot.example:443/parts/list", "GET"),
        ("GET https://depot.example/parts/list", "GET"),
    ],
)
async def test_a_query_the_agent_left_out_comes_from_the_cited_capture(
    endpoint: str,
    method: str | None,
    host: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out, rs = await _promote(
        _Gateway(request=_SENT), tmp_path, monkeypatch, endpoint=endpoint, method=method
    )
    assert out["verdict"] == "exploited", out
    assert host == [f"{endpoint}?{_QUERY}"]
    assert rs.vulnerability_reports[0]["endpoint"] == f"{endpoint}?{_QUERY}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("endpoint", "method"),
    [
        ("/parts/other", "GET"),
        ("/parts/list/", "GET"),
        ("/PARTS/list", "GET"),
        ("https://depot.example/parts", "GET"),
        ("https://other.example/parts/list", "GET"),
        ("https://depot.example:8443/parts/list", "GET"),
        ("/parts/list", "POST"),
        ("POST /parts/list", "GET"),
        ("/parts/list", None),
        ("/parts/list?bin=8", "GET"),
        ("/parts/list?", "GET"),
        ("/parts/list#top", "GET"),
        ("list the parts", "GET"),
    ],
)
async def test_what_the_agent_stated_is_never_repaired(
    endpoint: str,
    method: str | None,
    host: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, rs = await _promote(
        _Gateway(request=_SENT), tmp_path, monkeypatch, endpoint=endpoint, method=method
    )
    assert host == [endpoint]
    assert rs.vulnerability_reports[0]["endpoint"] == endpoint


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "line",
    [
        "GET /parts/list HTTP/1.1",
        "GET /parts/list?token=[REDACTED] HTTP/1.1",
        "GET /parts/list?token=%5BREDACTED%5D HTTP/1.1",
        "GET /parts/list?next=https%3A%2F%2FREDACTED%40depot.example%2F HTTP/1.1",
        "GET /parts/list?bin=7&note=[CRED] HTTP/1.1",
        "GET /parts/list?bin=7&note=%5bCRED%5d HTTP/1.1",
        "GET /parts/list?bin=7&key=[REDACTED-AWS-KEY] HTTP/1.1",
    ],
)
async def test_a_capture_with_no_query_or_a_masked_one_fills_nothing(
    line: str, host: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _promote(
        _Gateway(request=line + "\r\n\r\n"),
        tmp_path,
        monkeypatch,
        endpoint="/parts/list",
        method="GET",
    )
    assert host == ["/parts/list"]


@pytest.mark.asyncio
@pytest.mark.parametrize("eol", ["\r\n", "\n"])
async def test_a_capture_without_a_host_line_still_gives_its_query(
    eol: str, host: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HTTP/2 names the site elsewhere. A Host line inside the body is not the request's."""
    sent = f"GET /parts/list?{_QUERY} HTTP/1.1{eol}Accept: */*{eol}{eol}Host: other.example"
    await _promote(
        _Gateway(request=sent),
        tmp_path,
        monkeypatch,
        endpoint="https://depot.example/parts/list",
        method="GET",
    )
    assert host == [f"https://depot.example/parts/list?{_QUERY}"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("endpoint", "stated"),
    [
        ("https://depot.example", f"https://depot.example?{_QUERY}"),
        ("https://depot.example/", f"https://depot.example/?{_QUERY}"),
        ("https://depot.example?bin=8", "https://depot.example?bin=8"),
        ("https://depot.example#top", "https://depot.example#top"),
    ],
)
async def test_the_front_page_follows_the_same_rule(
    endpoint: str,
    stated: str,
    host: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = f"GET /?{_QUERY} HTTP/1.1\r\nAccept: */*\r\n\r\n"
    await _promote(_Gateway(request=sent), tmp_path, monkeypatch, endpoint=endpoint, method="GET")
    assert host == [stated]


@pytest.mark.asyncio
async def test_a_filled_query_is_stated_raw_and_stored_redacted(
    host: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the report's own redactor masks, it masks in storage only."""
    sent = "GET /parts/list?note=hunter2 HTTP/1.1\r\n\r\n"
    _, rs = await _promote(
        _Gateway(request=sent), tmp_path, monkeypatch, endpoint="/parts/list", method="GET"
    )
    assert host == ["/parts/list?note=hunter2"]
    assert rs.vulnerability_reports[0]["endpoint"] == "/parts/list?note=[REDACTED]"


@pytest.mark.asyncio
async def test_without_a_host_to_check_it_the_endpoint_stays_as_stated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ex, "_resolve_redact", lambda: _masking)
    monkeypatch.setattr(ex, "_resolve_endpoint_stater", lambda: None)
    out, rs = await _promote(
        _Gateway(request=_SENT), tmp_path, monkeypatch, endpoint="/parts/list", method="GET"
    )
    assert out["verdict"] == "exploited", out
    assert rs.vulnerability_reports[0]["endpoint"] == "/parts/list"


@pytest.mark.asyncio
@pytest.mark.parametrize("gateway", [{"verified": False}, {"fetchable": False}])
async def test_an_unverified_capture_or_pasted_text_fills_nothing(
    gateway: dict[str, bool], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: list[str]
) -> None:
    _, rs = await _promote(
        _Gateway(request=_SENT, **gateway),
        tmp_path,
        monkeypatch,
        endpoint="/parts/list",
        method="GET",
        request=_SENT,
        response="200 OK",
    )
    report = rs.vulnerability_reports[0]
    assert report["endpoint"] == "/parts/list" and report["proof_status"] == "lead"
    assert host == []


@pytest.mark.asyncio
async def test_pasted_text_fills_nothing_where_the_capture_has_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: list[str]
) -> None:
    pasted = _SENT.replace("sort=name", "sort=other")
    _, rs = await _promote(
        _Gateway(request=_SENT, response=""),
        tmp_path,
        monkeypatch,
        endpoint="/parts/list",
        method="GET",
        request=pasted,
        response="200 OK",
    )
    assert rs.vulnerability_reports[0]["endpoint"] == "/parts/list"
    assert all("?" not in stated for stated in host)


def _claimed_report(rs: ReportState) -> str:
    return rs.add_vulnerability_report(
        title="SQLi",
        severity="high",
        endpoint="/x",
        method="POST",
        evidence="E",
        proof_status="exploited",
        http_exchange_ids=["trigger"],
        request_digests={"path": "1" * 64, "query": "2" * 64, "capture_id": "trigger"},
        evidence_source="gateway_capture",
    )


def test_the_claim_lasts_while_its_proving_exchange_is_cited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    report_id = _claimed_report(rs)
    for ids in (["trigger", "baseline"], ["trigger"]):
        revised = rs.update_vulnerability_report(report_id, {"http_exchange_ids": ids})
        assert revised is not None, ids
        assert revised["evidence_source"] == "gateway_capture" and "request_digests" in revised
    swapped = rs.update_vulnerability_report(report_id, {"http_exchange_ids": ["other"]})
    assert swapped is not None
    assert "evidence_source" not in swapped and "request_digests" not in swapped


def test_a_standalone_claim_lasts_while_its_trigger_is_cited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    report_id = rs.add_vulnerability_report(
        title="SQLi",
        severity="high",
        endpoint="/x",
        method="POST",
        evidence="E",
        proof_status="exploited",
        http_exchange_ids=["trigger"],
        evidence_source="gateway_capture",
    )
    revised = rs.update_vulnerability_report(
        report_id, {"http_exchange_ids": ["trigger", "baseline"]}
    )
    assert revised is not None
    assert revised["evidence_source"] == "gateway_capture"
    swapped = rs.update_vulnerability_report(report_id, {"http_exchange_ids": ["other"]})
    assert swapped is not None
    assert "evidence_source" not in swapped


def test_rewording_the_poc_keeps_the_claim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    report_id = _claimed_report(rs)
    revised = rs.update_vulnerability_report(report_id, {"poc_description": "Reworded."})
    assert revised is not None
    assert revised["evidence_source"] == "gateway_capture" and "request_digests" in revised
    moved = rs.update_vulnerability_report(report_id, {"endpoint": "/y"})
    assert moved is not None and "request_digests" not in moved


@pytest.mark.parametrize(
    ("theirs", "joins"),
    [
        (None, False),
        ({"path": "1" * 64, "query": "9" * 64, "capture_id": "old"}, False),
        ({"path": "1" * 64, "query": "2" * 64, "capture_id": "old"}, True),
    ],
)
def test_a_claim_joins_only_a_report_claiming_the_same_request(
    theirs: dict[str, str] | None, joins: bool
) -> None:
    claim = {"path": "1" * 64, "query": "2" * 64, "capture_id": "new"}
    matched = {"request_digests": theirs} if theirs else {}
    assert _same_claimed_request({"request_digests": claim}, matched) is joins
    assert _same_claimed_request({"request_digests": None}, matched) is True


def test_a_changed_capture_hash_drops_the_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run")
    report_id = _claimed_report(rs)
    rs.vulnerability_reports[0]["capture_integrity_sha256"] = "a" * 64
    same = rs.update_vulnerability_report(report_id, {"capture_integrity_sha256": "a" * 64})
    assert same is None or "request_digests" in same
    revised = rs.update_vulnerability_report(report_id, {"capture_integrity_sha256": "b" * 64})
    assert revised is not None
    assert "request_digests" not in revised and "evidence_source" not in revised
