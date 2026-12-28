# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A report filed directly is held to the proof bar ``promote_finding`` applies."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import types
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import tool as exploitation
from strix.tools.exploitation.tool import NO_EXCHANGE_SOURCE_REASON, PROOF_FAILED_PREFIX
from strix.tools.reporting.proof_signal import no_baseline_warning
from strix.tools.reporting.tool import (
    _HTTP_EXCHANGE_UNCITED_WARNING,
    _HTTP_EXCHANGE_UNVERIFIED_WARNING,
    _do_delete,
    _do_update,
    create_vulnerability_report,
    update_vulnerability_report,
)


if TYPE_CHECKING:
    from pathlib import Path


_GOOD = "gw-0123456789ab-" + "a" * 32
_OTHER = "gw-0123456789ab-" + "b" * 32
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


class _Capture:
    _is_gateway_capture = True

    def __init__(self, known: set[str], *, down: bool = False) -> None:
        self.known = known
        self.down = down

    async def capture_exists(self, request_id: str) -> bool:
        if self.down:
            raise TimeoutError("capture backend timed out")
        return request_id in self.known

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        if request_id not in self.known:
            return None
        return types.SimpleNamespace(
            request=types.SimpleNamespace(raw=b"GET /a?id=1%27 HTTP/1.1\r\n\r\n"),
            response=types.SimpleNamespace(raw=b"HTTP/1.1 500\r\n\r\nSQL syntax error"),
            part=part,
            integrity_sha256="f" * 64,
            integrity_verified=True,
            captured_at="2026-11-26T10:00:00Z",
        )


def _ctx(client: Any, name: str = "create_vulnerability_report") -> Any:
    context = {"caido_client": client} if client is not None else {}
    return ToolContext(context=context, tool_name=name, tool_call_id="c1", tool_arguments="{}")


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="proof-gate")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _report_args(**over: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "title": "SQL injection in id",
        "description": "id is concatenated into a query.",
        "impact": "Database read.",
        "target": "https://app.example.com",
        "technical_analysis": "Unparameterized query.",
        "poc_description": "Send id=1'.",
        "poc_script_code": "curl 'https://app.example.com/a?id=1%27'",
        "remediation_steps": "Parameterize the query.",
        "evidence": "Response carries a SQL syntax error.",
        "assumptions": "The error is not a decoy.",
        "counterevidence": "No WAF response seen.",
        "confidence": "high",
        "severity_change_conditions": "A read-only role lowers impact.",
        "cwe": "CWE-89",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS,
        "endpoint": "/a",
        "method": "GET",
    }
    args.update(over)
    return args


async def _file(client: Any, **over: Any) -> dict[str, Any]:
    out = await create_vulnerability_report.on_invoke_tool(
        _ctx(client), json.dumps(_report_args(**over))
    )
    result = json.loads(out)
    assert result["success"] is True, result
    return result


def _filed(report_state: ReportState) -> dict[str, Any]:
    assert len(report_state.vulnerability_reports) == 1
    return report_state.vulnerability_reports[0]


@pytest.mark.asyncio
async def test_a_verified_exchange_files_as_exploited(report_state: ReportState) -> None:
    await _file(_Capture({_GOOD}), http_exchange_ids=[_GOOD])
    report = _filed(report_state)
    assert report["proof_status"] == "exploited"
    assert report["proof_source"] == "gateway_capture"
    assert report["http_exchange_ids"] == [_GOOD]
    assert "proof_status_reason" not in report


@pytest.mark.asyncio
async def test_one_verified_id_is_enough(report_state: ReportState) -> None:
    await _file(_Capture({_GOOD}), http_exchange_ids=[_OTHER, _GOOD])
    report = _filed(report_state)
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD]


@pytest.mark.asyncio
async def test_poc_text_without_an_exchange_id_is_a_lead(report_state: ReportState) -> None:
    result = await _file(_Capture({_GOOD}))
    report = _filed(report_state)
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith(PROOF_FAILED_PREFIX)
    assert "no exchange id was cited" in report["proof_status_reason"]
    assert result["warning"] == _HTTP_EXCHANGE_UNCITED_WARNING


@pytest.mark.asyncio
async def test_a_cited_exchange_that_shows_its_effect_validates_with_no_warning(
    report_state: ReportState,
) -> None:
    result = await _file(
        _Capture({_GOOD, _OTHER}),
        http_exchange_ids=[_GOOD, _OTHER],
        proof_signal={"body_marker": "SQL syntax error"},
    )
    report = _filed(report_state)
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD, _OTHER]
    assert not result.get("warning")


@pytest.mark.asyncio
@pytest.mark.parametrize("cited", [[_GOOD], [_GOOD, _GOOD]])
async def test_a_report_without_a_comparison_says_that_it_stays_a_lead(
    report_state: ReportState, cited: list[str]
) -> None:
    result = await _file(
        _Capture({_GOOD}),
        http_exchange_ids=cited,
        proof_signal={"body_marker": "SQL syntax error"},
    )
    assert _filed(report_state)["proof_status"] == "exploited"
    warning = result["warning"]
    assert warning == no_baseline_warning([_GOOD])
    for said in ("stays a lead", "same request without the attack", _GOOD, "http_exchange_ids"):
        assert said in warning, said


@pytest.mark.asyncio
async def test_the_hint_keeps_the_repetitions_a_promotion_cited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    said: list[Any] = []
    dumps = json.dumps
    monkeypatch.setattr(
        exploitation.json, "dumps", lambda value, **kw: (said.append(value), dumps(value, **kw))[1]
    )
    await _promote(_Capture({_GOOD, _OTHER}), tmp_path, monkeypatch, _GOOD, repeats=[_OTHER])
    warnings = [v["warning"] for v in said if isinstance(v, dict) and v.get("warning")]
    assert any(f"[{_GOOD!r}, {_OTHER!r}, <baseline id>]" in warning for warning in warnings)


@pytest.mark.asyncio
async def test_a_lead_is_not_asked_for_a_comparison(report_state: ReportState) -> None:
    result = await _file(_Capture(set()), http_exchange_ids=[_GOOD])
    assert _filed(report_state)["proof_status"] == "lead"
    assert "baseline" not in (result.get("warning") or "")


@pytest.mark.asyncio
async def test_an_uncited_report_with_no_report_state_keeps_the_persistence_warning() -> None:
    """The citation nudge must never hide _do_create's own "could not be persisted" warning
    behind a claim a lead was filed: a caller reading only the final warning has to see that
    nothing was saved, not a contradictory claim about a lead that was never recorded."""
    set_global_report_state(None)
    out = await create_vulnerability_report.on_invoke_tool(
        _ctx(_Capture({_GOOD})), json.dumps(_report_args())
    )
    result = json.loads(out)
    assert result["success"] is True
    assert "could not be persisted" in result["warning"]
    assert _HTTP_EXCHANGE_UNCITED_WARNING not in result["warning"]


@pytest.mark.asyncio
async def test_an_unknown_exchange_id_files_a_lead_and_drops_the_id(
    report_state: ReportState,
) -> None:
    await _file(_Capture({_GOOD}), http_exchange_ids=[_OTHER])
    report = _filed(report_state)
    assert report["proof_status"] == "lead"
    assert "not found in the exchange source" in report["proof_status_reason"]
    assert "http_exchange_ids" not in report or not report["http_exchange_ids"]


@pytest.mark.asyncio
async def test_a_proxy_outage_keeps_the_id_but_never_validates(report_state: ReportState) -> None:
    result = await _file(_Capture({_GOOD}, down=True), http_exchange_ids=[_GOOD])
    report = _filed(report_state)
    assert report["proof_status"] == "lead"
    assert "could not be queried" in report["proof_status_reason"]
    assert report["http_exchange_ids"] == [_GOOD]
    assert result["warning"] == _HTTP_EXCHANGE_UNVERIFIED_WARNING


@pytest.mark.asyncio
async def test_no_exchange_source_files_a_lead_with_its_own_reason(
    report_state: ReportState,
) -> None:
    await _file(None, http_exchange_ids=[_GOOD])
    report = _filed(report_state)
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"] == NO_EXCHANGE_SOURCE_REASON
    assert "proof_source" not in report
    assert report["http_exchange_ids"] == [_GOOD]


@pytest.mark.asyncio
async def test_a_malformed_exchange_id_is_still_rejected(report_state: ReportState) -> None:
    out = await create_vulnerability_report.on_invoke_tool(
        _ctx(_Capture({_GOOD})), json.dumps(_report_args(http_exchange_ids=["not an id"]))
    )
    assert json.loads(out)["success"] is False
    assert report_state.vulnerability_reports == []


_PROMOTE_FIELDS = {
    "impact": "Database read.",
    "technical_analysis": "Unparameterized query.",
    "poc_script_code": "curl 'https://app.example.com/a?id=1%27'",
    "remediation_steps": "Parameterize the query.",
    "assumptions": "The error is not a decoy.",
    "counterevidence": "No WAF response seen.",
    "severity_change_conditions": "A read-only role lowers impact.",
    "cwe": "CWE-89",
    "fix_effort": "low",
    "cvss_breakdown": _CVSS,
    "target": "https://app.example.com",
    "endpoint": "/a",
    "method": "GET",
}


async def _promote(
    client: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exchange_id: str | None,
    *,
    control_id: str | None = None,
    reports: int = 1,
    repeats: list[str] | None = None,
) -> dict[str, Any]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="parity-promote")
    set_global_report_state(state)
    exploitation.hydrate_queue_from_disk(tmp_path)
    exploitation._queue["q-0001"] = {
        "id": "q-0001",
        "title": "SQL injection in id",
        "guard_evidence": "id is concatenated into a query.",
        "minimal_witness": "id=1'",
        "confidence": "high",
        "endpoint": "/a",
        "status": "queued",
        "verdict_reason": None,
    }
    args = {
        "item_id": "q-0001",
        "status": "exploited",
        "request": "GET /a?id=1%27",
        "response": "HTTP 500 SQL syntax error",
        "caido_request_id": exchange_id,
        "control_request_id": control_id,
        "repeat_request_ids": repeats,
        **_PROMOTE_FIELDS,
    }
    ctx = _ctx(client, "promote_finding")
    try:
        await exploitation.promote_finding.on_invoke_tool(ctx, json.dumps(args))
        assert len(state.vulnerability_reports) == reports
        return state.vulnerability_reports[-1]
    finally:
        set_global_report_state(None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("client_factory", "exchange_id"),
    [
        (lambda: _Capture({_GOOD}), _GOOD),
        (lambda: _Capture({_GOOD}), _OTHER),
        (lambda: _Capture({_GOOD}), None),
        (lambda: _Capture({_GOOD}, down=True), _GOOD),
        (lambda: None, _GOOD),
    ],
    ids=["verified", "unknown-id", "no-id", "proxy-outage", "no-source"],
)
async def test_both_tools_reach_the_same_proof_status(
    client_factory: Any,
    exchange_id: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    promoted = await _promote(client_factory(), tmp_path, monkeypatch, exchange_id)

    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="parity-direct")
    set_global_report_state(state)
    try:
        ids = [exchange_id] if exchange_id else None
        out = await create_vulnerability_report.on_invoke_tool(
            _ctx(client_factory()), json.dumps(_report_args(http_exchange_ids=ids))
        )
        assert json.loads(out)["success"] is True, out
        direct = state.vulnerability_reports[0]
    finally:
        set_global_report_state(None)

    def decision(report: dict[str, Any]) -> tuple[Any, Any, Any]:
        return (
            report["proof_status"],
            report.get("proof_status_reason"),
            report.get("proof_source"),
        )

    assert decision(direct) == decision(promoted)


@pytest.mark.asyncio
async def test_a_promotion_cites_its_repetitions_after_attack_and_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control, again, last = (f"gw-{n * 12}-{n * 32}" for n in "cde")
    known = {_GOOD, control, again, last}
    repeats = [again, f" {last} ", "", _GOOD, control]
    promoted = await _promote(
        _Capture(known), tmp_path, monkeypatch, _GOOD, control_id=control, repeats=repeats
    )
    assert promoted["http_exchange_ids"] == [_GOOD, control, again, last]
    assert promoted["proof_status"] == "exploited"
    lost = await _promote(
        _Capture(known - {last}), tmp_path, monkeypatch, _GOOD, control_id=control, repeats=repeats
    )
    assert last not in (lost.get("http_exchange_ids") or [])


def test_the_tool_says_all_that_the_check_of_a_delay_and_behind_a_404_demands() -> None:
    fields = exploitation.promote_finding.params_json_schema["properties"]
    names = ("control_request_id", "repeat_request_ids")
    told = " ".join(" ".join(fields[name]["description"] for name in names).split())
    for demand in (
        "without the delay part",
        "answered with 404",
        "with the same outcome",
        "5 seconds first and 2 seconds after it",
        "a second or more after the last attack",
        "a second or more after that answer",
        "the same headers and cookies",
        "the same signed role",
        "has to be answered with 2xx",
        "the same request with the same answer",
        "with the same headers",
        "no blocked or limited answer",
        "only `timing`",
        "at most 2 seconds longer",
        "at most a third of the longer delay",
        "never an error text",
        "stays a lead",
    ):
        assert demand in told, demand


@pytest.mark.asyncio
async def test_a_no_source_report_without_ids_stores_none(report_state: ReportState) -> None:
    await _file(None)
    report = _filed(report_state)
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"] == NO_EXCHANGE_SOURCE_REASON
    assert not report.get("http_exchange_ids")


@pytest.mark.asyncio
async def test_the_create_result_carries_the_proof_status(report_state: ReportState) -> None:
    exploited = await _file(_Capture({_GOOD}), http_exchange_ids=[_GOOD])
    assert exploited["proof_status"] == "exploited"
    report_state.vulnerability_reports.clear()
    lead = await _file(_Capture(set()), http_exchange_ids=[])
    assert lead["proof_status"] == "lead"


@pytest.mark.asyncio
@pytest.mark.usefixtures("report_state")
async def test_update_and_delete_results_carry_a_leads_proof_status() -> None:
    lead = await _file(_Capture(set()), http_exchange_ids=[])
    report_id = lead["report_id"]
    updated = _do_update(
        report_id=report_id, update_reason="Narrower impact.", fields={"impact": "Read only."}
    )
    assert updated["proof_status"] == "lead"
    deleted = _do_delete(report_id=report_id, delete_reason="The error is a decoy page.")
    assert deleted["proof_status"] == "lead"


_MARKER = "captured-only-marker-7f3a"


class _Marked(_Capture):
    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        result = await super().view_request(request_id, part=part)
        if result is not None:
            result.response.raw = f"HTTP/1.1 200\r\n\r\n{_MARKER}".encode()
        return result


@pytest.mark.asyncio
async def test_a_verified_filing_keeps_the_captured_pair_out_of_the_run_files(
    report_state: ReportState, tmp_path: Path
) -> None:
    await _file(_Marked({_GOOD}), http_exchange_ids=[_OTHER, _GOOD])
    report = _filed(report_state)
    pairs = report_state.proof_captures[report["id"]]
    assert list(pairs) == [_GOOD]
    assert _MARKER in pairs[_GOOD]["response"]
    assert pairs[_GOOD]["request"].startswith("GET /a")
    report_state.save_run_data()
    written = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert any(p.name == "vulnerabilities.json" for p in written)
    assert not [p for p in written if _MARKER.encode() in p.read_bytes()]


@pytest.mark.asyncio
async def test_a_lead_keeps_no_capture(report_state: ReportState) -> None:
    await _file(_Marked({_GOOD}, down=True), http_exchange_ids=[_GOOD])
    assert _filed(report_state)["proof_status"] == "lead"
    assert report_state.proof_captures == {}


@pytest.mark.asyncio
async def test_a_promotion_keeps_only_its_control_exchange(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    states: list[ReportState] = []
    make = ReportState

    def tracked(*args: Any, **kwargs: Any) -> ReportState:
        states.append(make(*args, **kwargs))
        return states[-1]

    monkeypatch.setattr(f"{__name__}.ReportState", tracked)
    report = await _promote(
        _Marked({_GOOD, _OTHER}), tmp_path, monkeypatch, _GOOD, control_id=_OTHER
    )
    assert report["proof_status"] == "exploited"
    assert list(states[0].proof_captures[report["id"]]) == [_OTHER]


def _states_nothing(_endpoint: str) -> None:
    """A host that adds the query from the capture but has no key to state digests with."""


def _digests(endpoint: str) -> dict[str, str]:
    path, _, query = endpoint.partition("?")
    return {
        "path": hashlib.sha256(path.encode()).hexdigest(),
        "query": hashlib.sha256(query.encode()).hexdigest(),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("control_id", "queued_as", "kept"),
    [
        (_OTHER, None, [_GOOD, _OTHER]),
        (None, None, [_GOOD]),
        (_OTHER, "q-0000", [_OTHER]),
    ],
    ids=["direct-lead", "direct-lead-no-control", "promoted-lead"],
)
async def test_a_promotion_merged_into_a_lead_keeps_what_the_lead_cannot_export(
    report_state: ReportState,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    control_id: str | None,
    queued_as: str | None,
    kept: list[str],
) -> None:
    await _file(_Marked(set()), http_exchange_ids=[])
    lead = _filed(report_state)
    if queued_as:
        lead["queue_item_id"] = queued_as

    async def duplicate(*_args: Any) -> dict[str, Any]:
        return {"is_duplicate": True, "duplicate_id": lead["id"]}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", duplicate)
    monkeypatch.setattr(f"{__name__}.ReportState", lambda **_: report_state)
    # Whether Recon's engine lies around this checkout must not decide the outcome.
    monkeypatch.setattr(exploitation, "_resolve_endpoint_stater", lambda: _states_nothing)
    report = await _promote(
        _Marked({_GOOD, _OTHER}), tmp_path, monkeypatch, _GOOD, control_id=control_id
    )

    assert report["id"] == lead["id"]
    assert report["proof_status"] == "exploited"
    pairs = report_state.proof_captures[lead["id"]]
    assert list(pairs) == kept
    assert all(_MARKER in pair["response"] for pair in pairs.values())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("host", "lead_at", "merged"),
    [
        (None, "/a", True),
        (_states_nothing, "/a", True),
        (_states_nothing, "/a?id=1%27", True),
        (_states_nothing, "/a?name=1%27", False),
        # A lead has no digests, so where a proof has them nothing says it is the same request.
        (_digests, "/a", False),
        (_digests, "/a?id=1%27", False),
    ],
)
async def test_a_proof_finds_its_lead_under_the_address_the_agent_wrote_or_the_one_sent(
    report_state: ReportState,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    host: Any,
    lead_at: str,
    merged: bool,
) -> None:
    await _file(_Marked(set()), http_exchange_ids=[], endpoint=lead_at)
    lead = _filed(report_state)

    async def duplicate(*_args: Any) -> dict[str, Any]:
        return {"is_duplicate": True, "duplicate_id": lead["id"]}

    monkeypatch.setattr("strix.report.dedupe.check_duplicate", duplicate)
    monkeypatch.setattr(f"{__name__}.ReportState", lambda **_: report_state)
    monkeypatch.setattr(exploitation, "_resolve_endpoint_stater", lambda: host)
    report = await _promote(
        _Marked({_GOOD}), tmp_path, monkeypatch, _GOOD, reports=1 if merged else 2
    )

    assert report["proof_status"] == "exploited"
    assert (report["id"] == lead["id"]) is merged
    assert report.get("suspected_duplicate_of") == (None if merged else lead["id"])
    if not merged:
        assert report_state.vulnerability_reports[0]["proof_status"] == "lead"


@pytest.mark.asyncio
async def test_captures_follow_updates_and_deletion(report_state: ReportState) -> None:
    client = _Marked({_GOOD, _OTHER})
    await _file(client, http_exchange_ids=[_GOOD])
    report_id = _filed(report_state)["id"]

    async def cite(ids: list[str]) -> None:
        out = await update_vulnerability_report.on_invoke_tool(
            _ctx(client, "update_vulnerability_report"),
            json.dumps(
                {"report_id": report_id, "update_reason": "baseline", "http_exchange_ids": ids}
            ),
        )
        assert json.loads(out)["success"] is True, out

    await cite([_GOOD, _OTHER])
    assert set(report_state.proof_captures[report_id]) == {_GOOD, _OTHER}
    await cite([_OTHER])
    assert set(report_state.proof_captures[report_id]) == {_OTHER}
    report_state.delete_vulnerability_report(report_id, delete_reason="withdrawn")
    assert report_state.proof_captures == {}


class _AlteredOnRefetch(_Marked):
    """Passes its integrity check for the proof decision, then fails it."""

    fetches = 0

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        result = await super().view_request(request_id, part=part)
        self.fetches += 1
        result.integrity_verified = self.fetches == 1
        return result


@pytest.mark.asyncio
async def test_a_capture_that_fails_its_check_when_kept_is_left_out(
    report_state: ReportState,
) -> None:
    await _file(_AlteredOnRefetch({_GOOD}), http_exchange_ids=[_GOOD])
    assert _filed(report_state)["proof_status"] == "exploited"
    entry = report_state.proof_captures[_filed(report_state)["id"]][_GOOD]
    assert list(entry) == ["unavailable"]


@pytest.mark.asyncio
async def test_an_id_dropped_while_fetching_is_not_kept(report_state: ReportState) -> None:
    class _Dropped(_Marked):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            for report in report_state.vulnerability_reports:
                report["http_exchange_ids"] = [_OTHER]
            return await super().view_request(request_id, part=part)

    await _file(_Dropped({_GOOD}), http_exchange_ids=[_GOOD])
    assert report_state.proof_captures == {}


@pytest.mark.asyncio
async def test_a_capture_waits_for_a_revision_in_progress(report_state: ReportState) -> None:
    await _file(_Marked({_GOOD}), http_exchange_ids=[_GOOD])
    report = _filed(report_state)
    report_state.proof_captures.clear()
    keeper = threading.Thread(
        target=report_state.keep_proof_capture, args=(report["id"], _GOOD, {"request": "r"})
    )
    with report_state._revision_lock:
        keeper.start()
        keeper.join(0.2)
        assert keeper.is_alive()
        report["http_exchange_ids"] = [_OTHER]
    keeper.join(5)
    assert report_state.proof_captures == {}


def test_report_reads_use_published_snapshot(report_state: ReportState) -> None:
    report_state.vulnerability_reports.append({"title": "before"})
    report_state._publish_reports()
    with report_state._report_data_lock:
        report_state.vulnerability_reports[0]["title"] = "after"
        assert report_state.get_existing_vulnerabilities() == [{"title": "before"}]
        report_state._publish_reports()
    results = report_state.get_existing_vulnerabilities()
    assert results == [{"title": "after"}]
    results[0]["title"] = "changed"
    assert report_state.vulnerability_reports[0]["title"] == "after"


def test_new_report_does_not_publish_a_partial_host_update(report_state: ReportState) -> None:
    report = {
        "id": "vuln-0001",
        "title": "existing",
        "severity": "low",
        "timestamp": "2026-01-01 00:00:00 UTC",
        "recon_evidence_captures": {},
    }
    report_state.vulnerability_reports.append(report)
    report_state.publish_report_changes()
    writer = threading.Thread(target=report_state.add_vulnerability_report, args=("new", "low"))
    with report_state._revision_lock:
        report["recon_evidence_captures"]["exchange"] = "capture"
        writer.start()
        writer.join(0.2)
        assert writer.is_alive()
        assert report_state.get_existing_vulnerabilities()[0]["recon_evidence_captures"] == {}
        report_state.publish_report_changes()
    writer.join(5)
    assert not writer.is_alive()
    reports = report_state.get_existing_vulnerabilities()
    assert len(reports) == 2
    assert reports[0]["recon_evidence_captures"] == {"exchange": "capture"}


def test_report_telemetry_does_not_block_revisions(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered = threading.Event()
    release = threading.Event()

    def slow_telemetry(*_args: Any, **_kwargs: Any) -> None:
        entered.set()
        assert release.wait(5)

    monkeypatch.setattr("strix.report.state.posthog.finding", slow_telemetry)
    monkeypatch.setattr("strix.report.state.scarf.finding", lambda *_args, **_kwargs: None)
    writer = threading.Thread(target=report_state.add_vulnerability_report, args=("new", "low"))
    writer.start()
    try:
        assert entered.wait(2)
        assert report_state._revision_lock.acquire(timeout=1)
        report_state._revision_lock.release()
    finally:
        release.set()
        writer.join(5)
    assert not writer.is_alive()


@pytest.mark.asyncio
async def test_a_hung_capture_fetch_hits_the_deadline_and_the_report_still_files(
    report_state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _HangsOnSecond(_Marked):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            # The proof check reads _OTHER once; the fetch that keeps its bytes never returns.
            if request_id == _OTHER:
                self.other_reads += 1
                if self.other_reads > 1:
                    await asyncio.Event().wait()
            return await super().view_request(request_id, part=part)

    client = _HangsOnSecond({_GOOD, _OTHER})
    client.other_reads = 0
    monkeypatch.setattr(exploitation, "CAPTURE_DEADLINE_SECONDS", 0.2)
    async with asyncio.timeout(5):
        await _file(client, http_exchange_ids=[_GOOD, _OTHER])
    report = _filed(report_state)
    assert report["proof_status"] == "exploited"
    pairs = report_state.proof_captures[report["id"]]
    assert _MARKER in pairs[_GOOD]["response"]
    assert list(pairs[_OTHER]) == ["unavailable"]


@pytest.mark.asyncio
async def test_promotion_finalizes_as_lead_if_report_demoted_during_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report.state import get_global_report_state  # noqa: PLC0415

    async def demote(*_args: Any, **_kwargs: Any) -> None:
        state = get_global_report_state()
        assert state is not None
        state.update_vulnerability_report(
            state.vulnerability_reports[0]["id"],
            {"proof_status": "lead", "proof_status_reason": "proof_invalidated: changed"},
        )

    monkeypatch.setattr(exploitation, "keep_proof_captures", demote)
    report = await _promote(
        _Marked({_GOOD, _OTHER}), tmp_path, monkeypatch, _GOOD, control_id=_OTHER
    )
    assert report["proof_status"] == "lead"
    assert exploitation._queue["q-0001"]["status"] == "lead"


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["exploited", "lead", "duplicate"])
async def test_the_finding_of_a_resolved_candidate_is_where_both_readers_look(
    report_state: ReportState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    # The finish step leaves such a candidate out, so its finding must be in the list that step
    # reads, and in the file the host's report reads.
    if state == "duplicate":
        await _file(_Capture(set()), http_exchange_ids=[])
        lead_id = _filed(report_state)["id"]

        async def duplicate(*_args: Any) -> dict[str, Any]:
            return {"is_duplicate": True, "duplicate_id": lead_id}

        monkeypatch.setattr("strix.report.dedupe.check_duplicate", duplicate)
    monkeypatch.setattr(f"{__name__}.ReportState", lambda **_: report_state)
    exchange = _GOOD if state == "exploited" else None
    await _promote(_Capture({_GOOD}), tmp_path, monkeypatch, exchange)

    item = exploitation._queue["q-0001"]
    assert item["status"] == ("exploited" if state == "exploited" else "lead")
    read_by_finish = report_state.get_existing_vulnerabilities()
    written = json.loads((report_state.get_run_dir() / "vulnerabilities.json").read_text())
    assert item["report_id"] in [r["id"] for r in read_by_finish]
    assert item["report_id"] in [r["id"] for r in written]
    assert exploitation.queued_candidates(read_by_finish) == []
