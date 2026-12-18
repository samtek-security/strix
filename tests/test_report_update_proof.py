# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""An update to a proven report passes the same exchange check, or the report drops to a lead."""

from __future__ import annotations

import asyncio
import json
import threading
import types
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.core.paths import runtime_state_dir
from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import tool as exploitation
from strix.tools.reporting import tool as reporting_tool
from strix.tools.reporting.tool import update_vulnerability_report


_GOOD = "gw-0123456789ab-" + "a" * 32
_OTHER = "gw-0123456789ab-" + "b" * 32

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.asyncio


class _Capture:
    _is_gateway_capture = True

    def __init__(self, known: set[str]) -> None:
        self.known = known

    async def capture_exists(self, request_id: str) -> bool:
        return request_id in self.known

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        if request_id not in self.known:
            return None
        return types.SimpleNamespace(
            part=part,
            integrity_sha256=(request_id[-1] * 64),
            integrity_verified=True,
            captured_at=f"2026-11-26T00:00:0{ord(request_id[-1]) % 10}Z",
        )


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    st = ReportState(run_name="test-run")
    set_global_report_state(st)

    async def existing(ctx: Any, ids: list[str]) -> set[str]:
        client = ctx.context["caido_client"]
        return {i for i in ids if await client.capture_exists(i)}

    monkeypatch.setattr(reporting_tool, "existing_request_ids", existing)
    st.vulnerability_reports.append(
        {
            "id": "vuln-0001",
            "title": "SQL injection in search",
            "severity": "high",
            "timestamp": "2026-01-01 00:00:00 UTC",
            "description": "The search parameter reaches a query.",
            "target": "https://app.example.com",
            "endpoint": "/search",
            "method": "GET",
            "evidence": "Response carried a database error.",
            "confidence": "high",
            "cvss": 8.1,
            "finding_class": "dynamic",
            "agent_id": "aaaa1111",
            "http_exchange_ids": [_GOOD],
            "proof_status": "exploited",
            "proof_source": "gateway_capture",
        }
    )
    st._saved_vuln_ids.add("vuln-0001")
    st._publish_reports()
    return st


async def _invoke(known: set[str], **fields: Any) -> str:
    ctx = ToolContext(
        context={"agent_id": "root", "caido_client": _Capture(known)},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {"report_id": "vuln-0001", "update_reason": "Retested the finding.", **fields}
    return await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args))


async def _update(known: set[str], **fields: Any) -> dict[str, Any]:
    return json.loads(await _invoke(known, **fields))


async def test_clearing_the_ids_drops_an_exploited_report_to_a_lead(state: ReportState) -> None:
    result = await _update({_GOOD}, http_exchange_ids=[])

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("proof_invalidated:")
    assert "proof_source" not in report
    assert report["http_exchange_ids"] == []
    assert report["update_history"][-1]["previous_proof_status"] == "exploited"


async def test_swapping_in_an_unknown_id_is_refused_and_keeps_the_proof(
    state: ReportState,
) -> None:
    result = await _update({_GOOD}, http_exchange_ids=[_OTHER])

    assert result["success"] is False
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD]


async def test_swapping_in_a_verified_id_stays_exploited(state: ReportState) -> None:
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_OTHER])

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["proof_source"] == "gateway_capture"
    assert "proof_status_reason" not in report


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("evidence", "A different response body."),
        ("target", "https://other.example.com"),
        ("endpoint", "/login"),
        ("method", "POST"),
    ],
)
async def test_changing_proof_text_reruns_the_check(
    state: ReportState, name: str, value: str
) -> None:
    # The cited exchange no longer resolves, so the same check now fails.
    result = await _update(set(), **{name: value})

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report[name] == value
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("proof_invalidated:")


async def test_changing_proof_text_keeps_a_report_whose_exchange_still_verifies(
    state: ReportState,
) -> None:
    result = await _update({_GOOD}, endpoint="/search/v2")

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


async def test_an_untouched_update_leaves_the_status_alone(state: ReportState) -> None:
    # No capture source at all: a rerun would demote, so a kept status proves no rerun.
    result = await _update(set(), impact="Reads every customer row.", severity="critical")

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["proof_source"] == "gateway_capture"
    assert "proof_status_reason" not in report


async def test_evidence_text_cannot_smuggle_in_ids(state: ReportState) -> None:
    state.vulnerability_reports[0]["http_exchange_ids"] = []
    result = await _update({_OTHER}, evidence=f"Proven by exchange {_OTHER} in the proxy.")

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert report["http_exchange_ids"] == []


async def test_a_lead_stays_a_lead_on_update(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    report["proof_status_reason"] = "proof_check_failed: no id"
    await _update({_GOOD}, endpoint="/search/v2")

    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"] == "proof_check_failed: no id"


def _promote(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["queue_item_id"] = "q-1"
    report["http_exchange_ids"] = [_GOOD, _OTHER]
    state._publish_reports()


async def test_a_promoted_report_needs_every_stored_id_to_stay_proven(state: ReportState) -> None:
    _promote(state)

    # The control exchange no longer resolves: one valid id is not enough for a promotion.
    result = await _update({_GOOD}, poc_description="Replay the request with the payload.")

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


async def test_a_promoted_report_stays_proven_when_both_ids_still_resolve(
    state: ReportState,
) -> None:
    _promote(state)

    result = await _update({_GOOD, _OTHER}, poc_description="Replay the request with the payload.")

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


async def test_a_promoted_report_that_loses_its_trigger_becomes_a_lead(state: ReportState) -> None:
    _promote(state)

    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[])

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


async def test_rewriting_the_captured_evidence_of_a_promoted_report_demotes_it(
    state: ReportState,
) -> None:
    _promote(state)

    result = await _update({_GOOD, _OTHER}, evidence="Reworded by the agent.")

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert "captured evidence" in report["proof_status_reason"]


async def test_a_promoted_report_that_drops_its_control_id_becomes_a_lead(
    state: ReportState,
) -> None:
    _promote(state)

    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD])

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


async def test_a_promoted_report_that_swaps_in_other_valid_ids_becomes_a_lead(
    state: ReportState,
) -> None:
    _promote(state)
    third = "gw-0123456789ab-" + "c" * 32

    result = await _update({_GOOD, _OTHER, third}, http_exchange_ids=[third])

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


async def test_a_promoted_report_may_add_an_id(state: ReportState) -> None:
    _promote(state)
    third = "gw-0123456789ab-" + "c" * 32

    result = await _update({_GOOD, _OTHER, third}, http_exchange_ids=[_GOOD, _OTHER, third])

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


@pytest.mark.parametrize("placeholder", ["null", "None", "  ", "undefined"])
async def test_nullish_placeholders_on_proof_fields_leave_the_status_alone(
    state: ReportState, placeholder: str
) -> None:
    _promote(state)

    result = await _update(
        set(),
        impact="Reads every customer row.",
        evidence=placeholder,
        endpoint=placeholder,
        method=placeholder,
        target=placeholder,
    )

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


async def test_a_demotion_updates_the_queue_item_too(state: ReportState) -> None:
    _promote(state)
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited", "report_id": "vuln-0001"}
    try:
        result = await _update({_GOOD, _OTHER}, evidence="Reworded by the agent.")

        assert result["success"] is True
        item = exploitation._queue["q-1"]
        assert item["status"] == "lead"
        assert item["verdict_reason"].startswith("proof_invalidated:")
    finally:
        exploitation._queue.pop("q-1", None)


async def test_a_crash_between_report_and_queue_heals_on_the_next_queue_read(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited", "report_id": "vuln-0001"}
    try:
        # The process dies after the report persists and before the queue follows.
        def crash() -> int:
            raise RuntimeError("crash")

        with monkeypatch.context() as crashing:
            crashing.setattr(exploitation, "reconcile_queue_with_reports", crash)
            failed = await _invoke({_GOOD, _OTHER}, evidence="Reworded by the agent.")
        assert "crash" in failed
        assert state.vulnerability_reports[0]["proof_status"] == "lead"
        assert exploitation._queue["q-1"]["status"] == "exploited"

        raw = await exploitation.list_exploitation_queue.on_invoke_tool(
            ToolContext(context={}, tool_name="t", tool_call_id="c", tool_arguments="{}"), "{}"
        )
        listed = json.loads(raw)

        assert listed["items"][0]["status"] == "lead"
        assert exploitation.reconcile_queue_with_reports() == 0
    finally:
        exploitation._queue.pop("q-1", None)


async def test_an_unreachable_exchange_source_refuses_the_update_and_keeps_the_proof(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def down(_ctx: Any, _ids: list[str]) -> set[str]:
        raise RuntimeError("proxy timed out")

    monkeypatch.setattr(reporting_tool, "existing_request_ids", down)

    result = await _update({_GOOD}, poc_description="A harmless wording change.")

    assert result["success"] is False
    assert "retry" in result["error"]
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert "poc_description" not in report


async def test_a_run_with_no_exchange_source_refuses_the_update_and_keeps_the_proof(
    state: ReportState,
) -> None:
    ctx = ToolContext(
        context={"agent_id": "root"},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {
        "report_id": "vuln-0001",
        "update_reason": "Retested the finding.",
        "poc_description": "A harmless wording change.",
    }
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))

    assert result["success"] is False
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


async def test_removing_every_id_demotes_even_with_no_exchange_source(
    state: ReportState,
) -> None:
    ctx = ToolContext(
        context={"agent_id": "root"},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {"report_id": "vuln-0001", "update_reason": "Dropped.", "http_exchange_ids": []}
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))

    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


async def test_concurrent_updates_to_one_proven_report_are_checked_one_at_a_time(
    state: ReportState,
) -> None:
    results = await asyncio.gather(
        _update({_GOOD, _OTHER}, endpoint="/search/a"),
        _update({_GOOD, _OTHER}, http_exchange_ids=[_OTHER]),
    )

    assert all(r["success"] for r in results)
    report = state.vulnerability_reports[0]
    assert report["http_exchange_ids"] == [_OTHER]
    assert report["proof_status"] == "exploited"


async def test_a_report_filed_through_the_create_tool_demotes_when_an_update_drops_its_ids(
    state: ReportState,
) -> None:
    from tests.test_report_proof_gate import _file, _filed  # noqa: PLC0415

    state.vulnerability_reports.clear()
    await _file(_Capture({_GOOD}), http_exchange_ids=[_GOOD])
    report = _filed(state)
    assert report["proof_status"] == "exploited"

    args = {"report_id": report["id"], "update_reason": "Dropped.", "http_exchange_ids": []}
    ctx = ToolContext(
        context={"agent_id": "root", "caido_client": _Capture({_GOOD})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))

    assert result["success"] is True
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("proof_invalidated:")
    assert "proof_source" not in report


async def test_listing_the_queue_without_redaction_works_when_nothing_moves(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited", "report_id": "vuln-0001"}

    def refuse() -> None:
        raise RuntimeError("redaction unavailable")

    try:
        monkeypatch.setattr(exploitation, "_require_redact", refuse)
        assert exploitation.reconcile_queue_with_reports() == 0
        state.vulnerability_reports[0]["proof_status"] = "lead"
        with pytest.raises(RuntimeError):
            exploitation.reconcile_queue_with_reports()
        assert exploitation._queue["q-1"]["status"] == "exploited"
    finally:
        exploitation._queue.pop("q-1", None)


async def test_a_swapped_capture_carries_its_own_hash_not_the_old_one(
    state: ReportState,
) -> None:
    report = state.vulnerability_reports[0]
    report["capture_integrity_sha256"] = "a" * 64
    report["captured_at"] = "2026-11-25T00:00:00Z"

    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_OTHER])

    assert result["success"] is True
    assert report["proof_status"] == "exploited"
    assert report["capture_integrity_sha256"] == "b" * 64
    assert report["captured_at"] != "2026-11-25T00:00:00Z"


async def test_a_demotion_drops_the_capture_hash(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["capture_integrity_sha256"] = "a" * 64
    report["captured_at"] = "2026-11-25T00:00:00Z"

    await _update({_GOOD}, http_exchange_ids=[])

    assert report["proof_status"] == "lead"
    assert "capture_integrity_sha256" not in report
    assert "captured_at" not in report


async def test_a_capture_that_fails_its_hash_is_unlinked_from_a_report_that_stays_proven(
    state: ReportState,
) -> None:
    class _Tampered(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            out = await super().view_request(request_id, part=part)
            if out is not None and request_id == _OTHER:
                out.integrity_verified = False
            return out

    ctx = ToolContext(
        context={"agent_id": "root", "caido_client": _Tampered({_GOOD, _OTHER})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {
        "report_id": "vuln-0001",
        "update_reason": "Added a second capture.",
        "http_exchange_ids": [_GOOD, _OTHER],
    }
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD]


async def test_merge_during_proof_check_refuses_revision(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    original = reporting_tool._revalidate_proof

    async def merge_during_check(
        ctx: Any, report_id: str, fields: dict[str, Any]
    ) -> dict[str, Any]:
        proof = await original(ctx, report_id, fields)
        state.merge_proof_into_report(
            report_id,
            {"proof_status": "exploited", "http_exchange_ids": [_GOOD]},
            merged_from_queue_item="q-1",
        )
        return proof

    monkeypatch.setattr(reporting_tool, "_revalidate_proof", merge_during_check)
    result = await _update({_GOOD}, http_exchange_ids=[])
    assert result["success"] is False
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD]


async def test_merged_promotion_requires_all_exchanges(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    state.merge_proof_into_report(
        report["id"],
        {"proof_status": "exploited", "http_exchange_ids": [_GOOD, _OTHER]},
        merged_from_queue_item="q-1",
    )
    result = await _update({_GOOD}, endpoint="/new-path")
    assert result["success"] is True
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("proof_invalidated:")


async def test_reordering_promoted_exchanges_is_refused_and_keeps_the_proof(
    state: ReportState,
) -> None:
    _promote(state)
    before = dict(state.vulnerability_reports[0])

    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_OTHER, _GOOD])

    assert result["success"] is False
    assert _GOOD in result["error"]
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD, _OTHER]
    assert len(report.get("update_history") or []) == len(before.get("update_history") or [])


async def test_a_new_id_placed_before_the_trigger_is_refused(state: ReportState) -> None:
    _promote(state)
    third = "gw-0123456789ab-" + "c" * 32

    result = await _update({_GOOD, _OTHER, third}, http_exchange_ids=[third, _GOOD, _OTHER])

    assert result["success"] is False
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD, _OTHER]


async def test_a_promotion_with_no_stored_trigger_still_demotes(state: ReportState) -> None:
    _promote(state)
    state.vulnerability_reports[0]["promotion_exchange_ids"] = []
    state._publish_reports()
    third = "gw-0123456789ab-" + "c" * 32

    result = await _update({_GOOD, _OTHER, third}, http_exchange_ids=[_GOOD, _OTHER, third])

    assert result["success"] is True
    report = state.vulnerability_reports[0]
    assert report["proof_status"] == "lead"
    assert "original exchange ids" in report["proof_status_reason"]


async def test_capture_read_failure_refuses_update(state: ReportState) -> None:
    class Unavailable(_Capture):
        async def view_request(self, _request_id: str, *, part: str = "request") -> Any:
            assert part == "request"
            return None

    ctx = ToolContext(
        context={"caido_client": Unavailable({_GOOD})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {"report_id": "vuln-0001", "update_reason": "Correction", "endpoint": "/new"}
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
    assert result["success"] is False
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"
    assert state.vulnerability_reports[0]["endpoint"] == "/search"


async def test_revalidation_preserves_unchanged_capture_metadata(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["capture_integrity_sha256"] = "a" * 64
    report["captured_at"] = "2026-11-26T00:00:07Z"
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD, _OTHER])
    assert result["success"] is True
    assert report["capture_integrity_sha256"] == "a" * 64
    assert report["captured_at"] == "2026-11-26T00:00:07Z"


async def test_demotion_clears_replay_metadata_on_append(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    _promote(state)
    report.update(proof_signal={"body_marker": "proof"}, auth_role="user", authz_bypass=True)

    class Tampered(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            result = await super().view_request(request_id, part=part)
            if request_id == _OTHER:
                result.integrity_verified = False
            return result

    third = "gw-0123456789ab-" + "c" * 32
    ctx = ToolContext(
        context={"caido_client": Tampered({_GOOD, _OTHER, third})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {
        "report_id": "vuln-0001",
        "update_reason": "Add",
        "http_exchange_ids": [_GOOD, _OTHER, third],
    }
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
    assert result["success"] is True
    assert report["proof_status"] == "lead"
    assert report["http_exchange_ids"] == [_GOOD]
    assert all(key not in report for key in ("proof_signal", "auth_role", "authz_bypass"))


async def test_demotion_reconciles_merged_promotion_queue(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    state.merge_proof_into_report(
        report["id"],
        {"proof_status": "exploited", "http_exchange_ids": [_GOOD, _OTHER]},
        merged_from_queue_item="q-1",
    )
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited", "report_id": report["id"]}
    try:
        result = await _update({_GOOD, _OTHER}, http_exchange_ids=[])
        assert result["success"] is True
        assert exploitation._queue["q-1"]["status"] == "lead"
    finally:
        exploitation._queue.pop("q-1", None)


async def test_unavailable_secondary_capture_keeps_verified_direct_proof(
    state: ReportState,
) -> None:
    class PartlyUnavailable(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            if request_id == _OTHER:
                return None
            return await super().view_request(request_id, part=part)

    ctx = ToolContext(
        context={"caido_client": PartlyUnavailable({_GOOD, _OTHER})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {
        "report_id": "vuln-0001",
        "update_reason": "Added capture",
        "http_exchange_ids": [_GOOD, _OTHER],
        "endpoint": "/new",
    }
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
    report = state.vulnerability_reports[0]
    assert result["success"] is True
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD]


async def test_integrity_failure_unlinks_capture_on_demotion(state: ReportState) -> None:
    class Tampered(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            result = await super().view_request(request_id, part=part)
            result.integrity_verified = False
            return result

    ctx = ToolContext(
        context={"caido_client": Tampered({_GOOD})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {"report_id": "vuln-0001", "update_reason": "Correction", "endpoint": "/new"}
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
    report = state.vulnerability_reports[0]
    assert result["success"] is True
    assert report["proof_status"] == "lead"
    assert report["http_exchange_ids"] == []


async def test_history_records_capture_verification_with_unchanged_digest(
    state: ReportState,
) -> None:
    report = state.vulnerability_reports[0]
    report["capture_integrity_sha256"] = "a" * 64
    report["captured_at"] = "2026-11-26T00:00:07Z"
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD, _OTHER])
    assert result["success"] is True
    assert "capture_integrity_sha256" in report["update_history"][-1]["fields"]


async def test_promoted_mismatch_takes_precedence_over_an_unavailable_capture(
    state: ReportState,
) -> None:
    _promote(state)

    class Mixed(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            if request_id == _OTHER:
                return None
            result = await super().view_request(request_id, part=part)
            result.integrity_verified = False
            return result

    ctx = ToolContext(
        context={"caido_client": Mixed({_GOOD, _OTHER})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {"report_id": "vuln-0001", "update_reason": "Correction", "poc_description": "new"}
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
    assert result["success"] is True
    assert state.vulnerability_reports[0]["proof_status"] == "lead"


async def test_direct_missing_and_unavailable_exchanges_leave_report_unchanged(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = state.vulnerability_reports[0]
    report["http_exchange_ids"] = [_GOOD, _OTHER]
    state._publish_reports()

    async def mixed(_ctx: Any, ids: list[str]) -> set[str]:
        if ids == [_GOOD]:
            return set()
        raise TimeoutError("unavailable")

    monkeypatch.setattr(reporting_tool, "existing_request_ids", mixed)
    result = await _update({_GOOD, _OTHER}, poc_description="new")
    assert result["success"] is False
    assert report["proof_status"] == "exploited"
    assert "poc_description" not in report


async def test_existence_timeout_survives_another_captures_integrity_failure(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = state.vulnerability_reports[0]
    report["http_exchange_ids"] = [_GOOD, _OTHER]
    state._publish_reports()

    async def mixed(_ctx: Any, ids: list[str]) -> set[str]:
        if ids == [_OTHER]:
            raise TimeoutError("unavailable")
        return {_GOOD}

    class Tampered(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            result = await super().view_request(request_id, part=part)
            result.integrity_verified = False
            return result

    monkeypatch.setattr(reporting_tool, "existing_request_ids", mixed)
    ctx = ToolContext(
        context={"caido_client": Tampered({_GOOD, _OTHER})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    args = {"report_id": "vuln-0001", "update_reason": "Correction", "endpoint": "/new"}
    result = json.loads(await update_vulnerability_report.on_invoke_tool(ctx, json.dumps(args)))
    assert result["success"] is False
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD, _OTHER]


async def test_repeated_signal_cannot_follow_a_discarded_capture(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    signal = {"body_marker": "proof"}
    report["proof_signal"] = signal
    with pytest.raises(ValueError, match="proof_signal was not checked"):
        state.update_vulnerability_report(
            report["id"],
            {"http_exchange_ids": [_OTHER], "proof_signal": signal},
            signal_checked_against=(_GOOD, 0),
        )
    assert report["http_exchange_ids"] == [_GOOD]
    assert report["proof_signal"] == signal


@pytest.mark.parametrize("missing_first", [True, False])
async def test_missing_required_exchange_beats_another_lookup_outage(
    state: ReportState, monkeypatch: pytest.MonkeyPatch, missing_first: bool
) -> None:
    _promote(state)

    async def mixed(_ctx: Any, ids: list[str]) -> set[str]:
        missing, unavailable = (_GOOD, _OTHER) if missing_first else (_OTHER, _GOOD)
        if ids == [unavailable]:
            raise TimeoutError("unavailable")
        assert ids == [missing]
        return set()

    monkeypatch.setattr(reporting_tool, "existing_request_ids", mixed)
    result = await _update({_GOOD, _OTHER}, poc_description="Updated steps")
    report = state.vulnerability_reports[0]
    assert result["success"] is True
    assert report["proof_status"] == "lead"
    assert report["proof_status_reason"].startswith("proof_invalidated:")


@pytest.mark.parametrize("missing", [True, False])
async def test_required_lookup_deadline_keeps_completed_results(
    monkeypatch: pytest.MonkeyPatch, missing: bool
) -> None:
    async def lookup(_ctx: Any, ids: list[str]) -> set[str]:
        if ids == [_GOOD]:
            return set() if missing else {_GOOD}
        await asyncio.Event().wait()
        return set()

    monkeypatch.setattr(reporting_tool, "existing_request_ids", lookup)
    monkeypatch.setattr(exploitation, "_PROOF_LOOKUP_DEADLINE_SECONDS", 0.05)
    ctx = ToolContext(
        context={"caido_client": _Capture({_GOOD})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    ids, reason = await asyncio.wait_for(exploitation._verify_all(ctx, [_GOOD, _OTHER]), 1)
    if missing:
        assert ids is None
        assert "not found" in reason
    else:
        assert ids == [_GOOD, _OTHER]
        assert "could not be queried" in reason


async def test_proof_update_locks_are_scoped_to_report() -> None:
    first = reporting_tool._proof_update_lock("vuln-0001")
    assert first is reporting_tool._proof_update_lock("vuln-0001")
    assert first is not reporting_tool._proof_update_lock("vuln-0002")


async def test_only_original_promotion_ids_are_required(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    _promote(state)
    report["proof_origin"] = "promotion"
    report["promotion_exchange_ids"] = [_GOOD, _OTHER]
    third = "gw-0123456789ab-" + "c" * 32
    report["http_exchange_ids"].append(third)
    state.publish_report_changes()
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD, _OTHER])
    assert result["success"] is True
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD, _OTHER]


async def test_direct_merge_replaces_promotion_origin(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    _promote(state)
    report["proof_status"] = "lead"
    report["proof_origin"] = "promotion"
    report["promotion_exchange_ids"] = [_GOOD, _OTHER]
    state.merge_proof_into_report(
        report["id"],
        {
            "proof_status": "exploited",
            "http_exchange_ids": [_GOOD],
        },
    )
    assert report["proof_origin"] == "direct"
    assert "promotion_exchange_ids" not in report
    assert "queue_item_id" not in report
    assert report["update_history"][-1]["previous_queue_item_id"] == "q-1"
    assert exploitation._report_for_item("q-1") is report
    result = await _update({_GOOD}, endpoint="/new")
    assert result["success"] is True
    assert report["proof_status"] == "exploited"


async def test_failed_report_artifact_write_does_not_demote_queue(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited"}

    def fail(*_args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(state, "_write_artifacts", fail)
    try:
        result = await _update({_GOOD, _OTHER}, http_exchange_ids=[])
        assert result["success"] is False
        assert state.vulnerability_reports[0]["proof_status"] == "exploited"
        assert exploitation._queue["q-1"]["status"] == "exploited"
    finally:
        exploitation._queue.pop("q-1", None)


async def test_failed_queue_write_is_retried(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited"}
    try:
        with monkeypatch.context() as patch:
            patch.setattr(exploitation, "_persist", lambda: False)
            assert exploitation.reconcile_queue_with_reports() == 0
            assert exploitation._queue["q-1"]["status"] == "exploited"
        assert exploitation.reconcile_queue_with_reports() == 1
        assert exploitation._queue["q-1"]["status"] == "lead"
    finally:
        exploitation._queue.pop("q-1", None)


async def test_later_verification_records_ids_as_checked(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["update_history"] = [{"fields": ["http_exchange_ids"]}]
    state._publish_reports()
    result = await _update({_GOOD}, poc_description="Verified replay")
    assert result["success"] is True
    fields = report["update_history"][-1]["fields"]
    assert "http_exchange_ids" in fields
    assert "capture_integrity_sha256" in fields


async def test_resume_reconciles_without_listing_queue(state: ReportState) -> None:

    _promote(state)
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    state_dir = runtime_state_dir(state.get_run_dir())
    state_dir.mkdir(parents=True, exist_ok=True)
    queue_path = state_dir / "exploitation_queue.json"
    queue_path.write_text(json.dumps({"q-1": {"id": "q-1", "status": "exploited"}}))
    set_global_report_state(None)
    try:
        exploitation.hydrate_queue_from_disk(state_dir)
        set_global_report_state(state)
        assert json.loads(queue_path.read_text())["q-1"]["status"] == "lead"
    finally:
        exploitation._queue.clear()
        exploitation._queue_path = None
        set_global_report_state(None)


async def test_required_lookup_starts_after_stalled_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = asyncio.Lock()
    started = []

    async def lookup(_ctx: Any, ids: list[str]) -> set[str]:
        async with lock:
            started.append(ids[0])
            if ids == [_GOOD]:
                await asyncio.Event().wait()
            return set()

    monkeypatch.setattr(reporting_tool, "existing_request_ids", lookup)
    monkeypatch.setattr(exploitation, "_PROOF_LOOKUP_DEADLINE_SECONDS", 0.1)
    ctx = ToolContext(context={}, tool_name="test", tool_call_id="c", tool_arguments="{}")
    ids, reason = await exploitation._verify_all(ctx, [_GOOD, _OTHER])
    assert started == [_GOOD, _OTHER]
    assert ids is None
    assert "not found" in reason


async def test_capture_retention_does_not_hold_report_lock(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    async def retain(
        _ctx: Any, _report_id: str, _added: list[str], _revision: dict[str, int]
    ) -> None:
        entered.set()
        await release.wait()

    monkeypatch.setattr(reporting_tool, "_capture_added_proof", retain)
    first = asyncio.create_task(_update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD, _OTHER]))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        second = await asyncio.wait_for(_update({_GOOD, _OTHER}, impact="New impact"), 2)
        assert second["success"] is True
        assert state.vulnerability_reports[0]["impact"] == "New impact"
    finally:
        release.set()
        await first


async def test_direct_proof_does_not_use_required_lookup_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def lookup(_ctx: Any, ids: list[str]) -> set[str]:
        await asyncio.sleep(0.05)
        return set(ids)

    monkeypatch.setattr(reporting_tool, "existing_request_ids", lookup)
    monkeypatch.setattr(exploitation, "_PROOF_LOOKUP_DEADLINE_SECONDS", 0.01)
    ctx = ToolContext(
        context={"caido_client": _Capture({_GOOD})},
        tool_name="test",
        tool_call_id="c",
        tool_arguments="{}",
    )
    _, status, _, _, _, _ = await exploitation.assess_proof_with_integrity(
        ctx, [_GOOD], require_all=False
    )
    assert status == "exploited"


async def test_slow_proof_check_does_not_block_another_report(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = dict(state.vulnerability_reports[0])
    other["id"] = "vuln-0002"
    state.vulnerability_reports.append(other)
    entered = asyncio.Event()
    release = asyncio.Event()
    original = reporting_tool._revalidate_proof

    async def check(ctx: Any, report_id: str, fields: dict[str, Any]) -> dict[str, Any]:
        if report_id == "vuln-0001":
            entered.set()
            await release.wait()
        return await original(ctx, report_id, fields)

    monkeypatch.setattr(reporting_tool, "_revalidate_proof", check)
    first = asyncio.create_task(_update({_GOOD}, poc_description="First"))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        second = await asyncio.wait_for(
            _update({_GOOD}, report_id="vuln-0002", poc_description="Second"), 2
        )
        assert second["success"] is True
    finally:
        release.set()
        await first


async def test_tampered_supplemental_capture_is_removed_without_demoting(
    state: ReportState,
) -> None:
    _promote(state)
    report = state.vulnerability_reports[0]
    report["proof_origin"] = "promotion"
    report["promotion_exchange_ids"] = [_GOOD]
    state._publish_reports()

    class Tampered(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            result = await super().view_request(request_id, part=part)
            if request_id == _OTHER:
                result.integrity_verified = False
            return result

    ctx = ToolContext(
        context={"caido_client": Tampered({_GOOD, _OTHER})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    result = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "report_id": "vuln-0001",
                    "update_reason": "Retested",
                    "poc_description": "Replay",
                }
            ),
        )
    )
    assert result["success"] is True
    assert report["proof_status"] == "exploited"
    assert report["http_exchange_ids"] == [_GOOD]


async def test_failed_artifact_write_does_not_notify_consumer(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)
    seen = []
    state.vulnerability_updated_callback = seen.append

    def fail(*_args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(state, "_write_artifacts", fail)
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[])
    assert result["success"] is False
    assert seen == []
    assert state.vulnerability_reports[0]["proof_status"] == "exploited"


async def test_reconciliation_serializes_with_report_writes(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)
    state.vulnerability_reports[0]["proof_status"] = "lead"
    exploitation._queue["q-1"] = {"id": "q-1", "status": "exploited"}
    entered = threading.Event()
    release = threading.Event()
    original = state._write_artifacts

    def slow_write() -> None:
        entered.set()
        assert release.wait(3)
        original()

    monkeypatch.setattr(state, "_write_artifacts", slow_write)
    reconcile = asyncio.create_task(asyncio.to_thread(exploitation.reconcile_queue_with_reports))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        revision = asyncio.create_task(
            asyncio.to_thread(
                state.update_vulnerability_report, "vuln-0001", {"impact": "New impact"}
            )
        )
        await asyncio.sleep(0.05)
        assert not revision.done()
        release.set()
        assert await asyncio.wait_for(reconcile, 2) == 1
        assert await asyncio.wait_for(revision, 2)
    finally:
        release.set()
        await reconcile
        exploitation._queue.pop("q-1", None)


async def test_tampered_promotion_trigger_is_not_exported(state: ReportState) -> None:
    _promote(state)
    report = state.vulnerability_reports[0]
    report["proof_origin"] = "promotion"
    report["promotion_exchange_ids"] = [_GOOD, _OTHER]

    class Tampered(_Capture):
        async def view_request(self, request_id: str, *, part: str = "request") -> Any:
            result = await super().view_request(request_id, part=part)
            if request_id == _GOOD:
                result.integrity_verified = False
            return result

    ctx = ToolContext(
        context={"caido_client": Tampered({_GOOD, _OTHER})},
        tool_name="update_vulnerability_report",
        tool_call_id="c",
        tool_arguments="{}",
    )
    result = json.loads(
        await update_vulnerability_report.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "report_id": "vuln-0001",
                    "update_reason": "Retested",
                    "poc_description": "Replay",
                }
            ),
        )
    )
    assert result["success"] is True
    assert report["proof_status"] == "lead"
    assert report["http_exchange_ids"] == []
    assert report["promotion_exchange_ids"] == [_GOOD, _OTHER]


async def test_demotion_prunes_capture_metadata_before_notification(state: ReportState) -> None:
    _promote(state)
    report = state.vulnerability_reports[0]
    report["recon_evidence_captures"] = {_GOOD: "tag-a", _OTHER: "tag-b"}
    seen = []

    def notify(updated: dict[str, Any]) -> None:
        disk = json.loads((state.get_run_dir() / "vulnerabilities.json").read_text())
        seen.append((updated["recon_evidence_captures"], disk[0]["recon_evidence_captures"]))
        updated["recon_evidence_captures"] = dict(updated["recon_evidence_captures"])

    state.vulnerability_updated_callback = notify
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[])
    assert result["success"] is True
    assert seen == [({}, {})]
    assert report["recon_evidence_captures"] == {}


async def test_failed_revision_rollback_warns_that_disk_may_be_stale(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _promote(state)

    def fail(*_args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(state, "_write_artifacts", fail)
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[])
    assert result["success"] is False
    assert "disk indexes may be stale" in result["error"]


async def test_tentative_demotion_is_hidden_until_callback_succeeds(state: ReportState) -> None:
    _promote(state)
    report = state.vulnerability_reports[0]
    entered = threading.Event()
    release = threading.Event()

    def reject(_report: dict[str, Any]) -> None:
        entered.set()
        assert release.wait(3)
        raise RuntimeError("callback failed")

    state.vulnerability_updated_callback = reject
    revision = asyncio.create_task(
        asyncio.to_thread(state.update_vulnerability_report, report["id"], {"proof_status": "lead"})
    )
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        assert state.get_existing_vulnerabilities()[0]["proof_status"] == "exploited"
        assert report["proof_status"] == "exploited"
    finally:
        release.set()
        with pytest.raises(RuntimeError, match="callback failed"):
            await revision
    assert report["proof_status"] == "exploited"


async def test_stale_proof_merge_cannot_replace_an_exploited_report(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    original = dict(report)
    result = state.merge_proof_into_report(
        report["id"],
        {"proof_status": "exploited", "evidence": "replacement"},
        expected_revision=0,
    )
    assert result is None
    assert report == original


async def test_later_lookup_can_use_unused_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    async def lookup(_ctx: Any, ids: list[str]) -> set[str]:
        if ids == [_OTHER]:
            await asyncio.sleep(0.075)
            return set()
        return set(ids)

    monkeypatch.setattr(reporting_tool, "existing_request_ids", lookup)
    monkeypatch.setattr(exploitation, "_PROOF_LOOKUP_DEADLINE_SECONDS", 0.12)
    ctx = ToolContext(context={}, tool_name="test", tool_call_id="c", tool_arguments="{}")
    ids, reason = await exploitation._verify_all(ctx, [_GOOD, _OTHER])
    assert ids is None
    assert "not found" in reason


async def test_concurrent_save_waits_for_staged_demotion(state: ReportState) -> None:
    _promote(state)
    report = state.vulnerability_reports[0]
    entered = threading.Event()
    release = threading.Event()

    def callback(_report: dict[str, Any]) -> None:
        entered.set()
        assert release.wait(3)

    state.vulnerability_updated_callback = callback
    revision = asyncio.create_task(
        asyncio.to_thread(state.update_vulnerability_report, report["id"], {"proof_status": "lead"})
    )
    save = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        save = asyncio.create_task(asyncio.to_thread(state.save_run_data))
        await asyncio.sleep(0.05)
        assert not save.done()
    finally:
        release.set()
        await revision
        if save is not None:
            await save
    saved = json.loads((state.get_run_dir() / "vulnerabilities.json").read_text())
    assert saved[0]["proof_status"] == report["proof_status"] == "lead"


async def test_direct_lookup_timeout_allows_later_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    async def lookup(_ctx: Any, ids: list[str]) -> set[str]:
        if ids == [_GOOD]:
            await asyncio.Event().wait()
        return set(ids)

    monkeypatch.setattr(reporting_tool, "existing_request_ids", lookup)
    monkeypatch.setattr(exploitation, "_DIRECT_LOOKUP_DEADLINE_SECONDS", 0.05)
    ctx = ToolContext(
        context={"caido_client": _Capture({_OTHER})},
        tool_name="test",
        tool_call_id="c",
        tool_arguments="{}",
    )
    ids, status, _, _, _, _ = await exploitation.assess_proof_with_integrity(
        ctx, [_GOOD, _OTHER], require_all=False
    )
    assert status == "exploited"
    assert ids == [_OTHER]


async def test_gateway_required_lookup_has_full_shared_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def lookup(_ctx: Any, ids: list[str]) -> set[str]:
        if ids == [_GOOD]:
            await asyncio.sleep(0.09)
            return set()
        return set(ids)

    monkeypatch.setattr(reporting_tool, "existing_request_ids", lookup)
    monkeypatch.setattr(exploitation, "_PROOF_LOOKUP_DEADLINE_SECONDS", 0.12)
    ctx = ToolContext(
        context={"caido_client": _Capture({_GOOD, _OTHER})},
        tool_name="test",
        tool_call_id="c",
        tool_arguments="{}",
    )
    ids, reason = await exploitation._verify_all(ctx, [_GOOD, _OTHER])
    assert ids is None
    assert "not found" in reason


async def test_gateway_missing_lookup_runs_while_another_stalls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stalled(_Capture):
        async def capture_exists(self, request_id: str) -> bool:
            if request_id == _GOOD:
                await asyncio.Event().wait()
            return False

    monkeypatch.setattr(exploitation, "_PROOF_LOOKUP_DEADLINE_SECONDS", 0.1)
    ctx = ToolContext(
        context={"caido_client": Stalled(set())},
        tool_name="test",
        tool_call_id="c",
        tool_arguments="{}",
    )
    ids, reason = await exploitation._verify_all(ctx, [_GOOD, _OTHER])
    assert ids is None
    assert "not found" in reason


async def test_merge_rechecks_changed_report_and_keeps_new_proof(state: ReportState) -> None:
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    report["cwe"] = "CWE-89"
    state._publish_reports()
    snapshot = state.get_existing_vulnerabilities()
    state.update_vulnerability_report(report["id"], {"impact": "New impact"})
    result, _ = reporting_tool._merge_stronger_proof(
        state,
        snapshot,
        report["id"],
        {
            "target": report["target"],
            "endpoint": report["endpoint"],
            "method": report["method"],
            "cwe": "CWE-89",
        },
        proof={
            "proof_status": "exploited",
            "proof_source": "proxy_history",
            "http_exchange_ids": ["1"],
            "evidence": "New proof",
        },
        queue_item_id=None,
        agent_id=None,
        agent_name=None,
    )
    assert result and result["success"] is True
    assert report["impact"] == "New impact"
    assert report["evidence"] == "New proof"


@pytest.mark.parametrize("lost_races", [1, 3])
async def test_merge_retries_lost_revision_races(
    state: ReportState, monkeypatch: pytest.MonkeyPatch, lost_races: int
) -> None:
    report = state.vulnerability_reports[0]
    report["proof_status"] = "lead"
    report["cwe"] = "CWE-89"
    state._publish_reports()
    snapshot = state.get_existing_vulnerabilities()
    merge = state.merge_proof_into_report
    revisions: list[int] = []

    def race(*args: Any, **kwargs: Any) -> Any:
        revisions.append(kwargs["expected_revision"])
        if len(revisions) <= lost_races:
            state.update_vulnerability_report(report["id"], {"impact": f"Edit {len(revisions)}"})
        return merge(*args, **kwargs)

    monkeypatch.setattr(state, "merge_proof_into_report", race)
    result, _ = reporting_tool._merge_stronger_proof(
        state,
        snapshot,
        report["id"],
        {
            "target": report["target"],
            "endpoint": report["endpoint"],
            "method": report["method"],
            "cwe": "CWE-89",
        },
        proof={
            "proof_status": "exploited",
            "proof_source": "proxy_history",
            "http_exchange_ids": ["1"],
            "evidence": "New proof",
        },
        queue_item_id=None,
        agent_id=None,
        agent_name=None,
    )
    assert revisions == list(range(min(lost_races + 1, 3)))
    assert result is not None
    if lost_races == 1:
        assert result["success"] is True
        assert report["impact"] == "Edit 1"
        assert report["evidence"] == "New proof"
    else:
        assert result["success"] is False
        assert result["retriable"] is True
        assert report["proof_status"] == "lead"


async def test_capture_retention_reads_the_revision_it_wrote(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    third = "gw-0123456789ab-" + "c" * 32
    retained: list[tuple[list[str], dict[str, int]]] = []
    merged: list[threading.Thread] = []
    write = state.update_vulnerability_report

    def write_then_merge(*args: Any, **kwargs: Any) -> Any:
        updated = write(*args, **kwargs)
        merge = threading.Thread(
            target=state.merge_proof_into_report,
            args=("vuln-0001", {"http_exchange_ids": [_GOOD, third, _OTHER]}),
            kwargs={"merged_from_queue_item": "q-1"},
        )
        merge.start()
        merged.append(merge)
        # Room for the merge to land before retention reads, if nothing holds it back.
        merge.join(0.3)
        return updated

    async def retain(
        _ctx: Any, _report_id: str, added: list[str], versions: dict[str, int]
    ) -> None:
        retained.append((added, versions))

    monkeypatch.setattr(state, "update_vulnerability_report", write_then_merge)
    monkeypatch.setattr(reporting_tool, "_capture_added_proof", retain)
    result = await _update({_GOOD, third, _OTHER}, http_exchange_ids=[_GOOD, third])
    await asyncio.to_thread(merged[0].join, 2)

    assert result["success"] is True
    assert state.vulnerability_reports[0]["http_exchange_ids"] == [_GOOD, third, _OTHER]
    assert state.vulnerability_reports[0]["update_history"][-1]["kind"] == "proof_merge"
    assert retained == [([third], {third: 1})]


def _fetches(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    fetched: list[str] = []

    async def fetch(_ctx: Any, request_id: str, **_kwargs: Any) -> Any:
        fetched.append(request_id)
        return "new request", "new response"

    monkeypatch.setattr(exploitation, "_fetch_caido_raw", fetch)
    return fetched


async def test_an_update_records_a_newly_cited_exchange_unavailable_without_fetching(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    state.proof_captures["vuln-0001"] = {
        _GOOD: {"request": "old request", "response": "old response"},
    }
    fetched = _fetches(monkeypatch)
    result = await _update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD, _OTHER])
    assert result["success"] is True
    assert fetched == []
    assert state.proof_captures["vuln-0001"] == {
        _GOOD: {"request": "old request", "response": "old response"},
        _OTHER: {"unavailable": "the exchange could not be fetched"},
    }


async def test_a_resumed_reports_evidence_link_survives_an_update(
    state: ReportState, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A resumed run holds no capture bytes in memory, while the host still holds the stored
    # evidence link for _GOOD; any entry written for _GOOD would make the host drop that link.
    kept: list[tuple[str, dict[str, str]]] = []
    keep = state.keep_proof_capture

    def watch(report_id: str, exchange_id: str, entry: dict[str, str]) -> None:
        kept.append((exchange_id, entry))
        keep(report_id, exchange_id, entry)

    monkeypatch.setattr(state, "keep_proof_capture", watch)
    fetched = _fetches(monkeypatch)
    assert (await _update({_GOOD}, poc_description="Revalidated steps"))["success"] is True
    assert (await _update({_GOOD, _OTHER}, http_exchange_ids=[_GOOD, _OTHER]))["success"]
    assert fetched == []
    assert kept == [(_OTHER, {"unavailable": "the exchange could not be fetched"})]
    assert _GOOD not in state.proof_captures.get("vuln-0001", {})
