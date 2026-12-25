# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Browser proof tools: only a proved render promotes a candidate that prepared one (recon#2692)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import browser_proof as bp
from strix.tools.exploitation import tool as ex


if TYPE_CHECKING:
    from pathlib import Path

_CVSS = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "R",
    "scope": "C",
    "confidentiality": "L",
    "integrity": "L",
    "availability": "N",
}
_FIELDS = {
    "impact": "I",
    "technical_analysis": "TA",
    "poc_script_code": "open /#/search?q=<payload>",
    "remediation_steps": "encode",
    "assumptions": "A",
    "counterevidence": "C",
    "severity_change_conditions": "S",
    "fix_effort": "low",
    "cvss_breakdown": _CVSS,
    "cwe": "CWE-79",
}
_RENDER = "gw-render-" + "a" * 32


class _Host:
    def __init__(
        self, outcome: str = "proved", reason: str | None = None, render: str | None = _RENDER
    ) -> None:
        self.outcome, self.reason, self.render = outcome, reason, render
        self.observed: list[dict[str, Any]] = []
        self.in_flight_seen: list[bool] = []

    def prepare(self, _item_id: str) -> SimpleNamespace:
        self.prepared = getattr(self, "prepared", 0) + 1
        return SimpleNamespace(
            proof_id="xattempt1", html_payload="<svg onload=1>", script_payload="fetch(1)"
        )

    @staticmethod
    def check_script_route(route: object, param: object) -> None:
        if not isinstance(route, str) or not route.startswith("/") or route.startswith("//"):
            raise ValueError("browser_proof_script_route_invalid")
        if "?" in route or param != "callback":
            raise ValueError("browser_proof_script_route_invalid")

    def script_path(self, _proof_id: str, route: str, param: str) -> str:
        self.check_script_route(route, param)
        return f"{route}?{param}=fetch%281%29"

    async def observe(self, **kwargs: Any) -> SimpleNamespace:
        self.observed.append(kwargs)
        self.in_flight_seen.append(kwargs["item_id"] in ex._in_flight)
        proved = self.outcome == "proved"
        return SimpleNamespace(
            observation=SimpleNamespace(
                outcome=self.outcome,
                reason=None if proved else self.reason,
                beacon_capture_id="gw-beacon-1" if proved else None,
            ),
            # A host may hand back a capture id either way; only a proved one may be kept.
            render_capture_id=self.render,
            policy_blocks_inline=getattr(self, "blocks_inline", False),
        )


def _ctx(host: Any, name: str) -> ToolContext:
    context = {
        bp.BROWSER_XSS_PROOF_KEY: host,
        "sandbox_session": "SESSION",
        "caido_client": "CLIENT",
    }
    return ToolContext(context=context, tool_name=name, tool_call_id="c", tool_arguments="{}")


async def _call(tool: Any, host: Any, **args: Any) -> dict[str, Any]:
    return json.loads(await tool.on_invoke_tool(_ctx(host, tool.name), json.dumps(args)))


@pytest.fixture
def queued(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.chdir(tmp_path)  # ReportState writes recon_runs/ under the current directory
    ex.hydrate_queue_from_disk(tmp_path)
    ex._queue["q-0001"] = {
        "id": "q-0001",
        "title": "DOM XSS in search",
        "guard_evidence": "bypassSecurityTrustHtml on q",
        "minimal_witness": "/#/search?q=<payload>",
        "confidence": "high",
        "endpoint": "/#/search",
        "status": "queued",
    }
    rs = ReportState("run")
    set_global_report_state(rs)
    yield ex._queue["q-0001"]
    set_global_report_state(None)
    ex._queue.clear()


async def _prepared(host: Any) -> None:
    out = await _call(
        bp.prepare_browser_xss_proof, host, item_id="q-0001", input_name="q", source_kind="dom"
    )
    assert out["success"] is True, out


async def _promote(host: Any, **extra: Any) -> dict[str, Any]:
    return await _call(
        ex.promote_finding, host, item_id="q-0001", status="exploited", **_FIELDS, **extra
    )


async def test_without_a_host_both_tools_refuse_and_leave_the_item(queued: dict) -> None:
    prepared = await _call(
        bp.prepare_browser_xss_proof, None, item_id="q-0001", input_name="q", source_kind="dom"
    )
    observed = await _call(
        bp.observe_browser_xss_proof, None, item_id="q-0001", proof_id="x", render_route="/#/"
    )
    assert prepared["success"] is False
    assert observed["success"] is False
    assert "browser_proof" not in queued


async def test_prepare_rejects_an_unknown_source_kind(queued: dict) -> None:
    out = await _call(
        bp.prepare_browser_xss_proof, _Host(), item_id="q-0001", input_name="q", source_kind="dns"
    )
    assert out["success"] is False
    assert "browser_proof" not in queued


async def test_a_proved_render_is_recorded_with_its_document_capture(queued: dict) -> None:
    host = _Host()
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert out == {"success": True, "outcome": "proved", "render_capture_id": _RENDER}
    assert queued["browser_proof"]["render_capture_id"] == _RENDER
    assert host.observed[0]["session"] == "SESSION"
    assert host.observed[0]["bundles"] == "CLIENT"
    assert host.in_flight_seen == [True]
    assert "q-0001" not in ex._in_flight
    again = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert again["success"] is False
    assert len(host.observed) == 1


@pytest.mark.usefixtures("queued")
async def test_a_foreign_proof_id_is_refused() -> None:
    host = _Host()
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof, host, item_id="q-0001", proof_id="other", render_route="/"
    )
    assert out["success"] is False
    assert host.observed == []


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        ("inconclusive", "beacon_missing"),  # reflected without execution
        ("inconclusive", "render_route_failed"),
        ("inconclusive", "render_capture_missing"),
        ("failed", "beacon_nonce_mismatch"),
    ],
)
async def test_anything_short_of_proved_files_a_lead(
    queued: dict, outcome: str, reason: str
) -> None:
    host = _Host(outcome, reason)
    await _prepared(host)
    observed = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert observed == {"success": True, "outcome": outcome, "reason": reason}
    assert queued["browser_proof"]["render_capture_id"] is None
    out = await _promote(host, caido_request_id="gw-reflection-1")
    assert out["verdict"] == "lead", out
    assert out["downgraded_from"] == "exploited"
    assert reason in out["reason"]
    assert queued["status"] == "lead"


@pytest.mark.usefixtures("queued")
async def test_a_prepared_but_unobserved_proof_files_a_lead() -> None:
    host = _Host()
    await _prepared(host)
    out = await _promote(host, request="GET /?q=x", response="200 <svg onload=1>")
    assert out["verdict"] == "lead", out
    assert "prepared" in out["reason"]


async def test_a_proved_item_cites_only_its_render_capture(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host()
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    seen: dict[str, Any] = {}

    async def fake_promote(*_args: Any, **kwargs: Any) -> str:
        seen.update(kwargs)
        return json.dumps({"success": True, "verdict": "exploited"})

    monkeypatch.setattr(ex, "_promote_exploited", fake_promote)
    wrong = await _promote(host, caido_request_id="gw-other-1")
    assert wrong["success"] is False
    assert _RENDER in wrong["errors"][0]
    assert seen == {}
    assert queued["status"] == "queued"

    out = await _promote(host)
    assert out["verdict"] == "exploited"
    assert seen["caido_request_id"] == _RENDER
    assert "exact host-held nonce" in seen["poc_description"]
    assert _RENDER in seen["poc_description"]


def test_an_item_without_a_prepared_proof_keeps_todays_gate() -> None:
    assert bp.browser_proof_gate({"id": "q-1"}, "gw-1") == ("none", None)


def test_only_a_proved_record_with_its_capture_opens_the_gate() -> None:
    proved = {"outcome": "proved", "render_capture_id": _RENDER}
    assert bp.browser_proof_gate({"browser_proof": proved}, None) == ("proved", _RENDER)
    for record in (
        {"outcome": "failed", "render_capture_id": _RENDER, "reason": "beacon_nonce_mismatch"},
        {"outcome": "inconclusive", "render_capture_id": _RENDER, "reason": "beacon_missing"},
        {"outcome": "proved", "render_capture_id": ""},
        {"outcome": "prepared"},
    ):
        gate, reason = bp.browser_proof_gate({"browser_proof": record}, _RENDER)
        assert gate == "lead", record
        assert reason


async def test_an_unsaved_prepare_leaves_the_item_unchanged(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ex, "_persist", lambda: False)
    out = await _call(
        bp.prepare_browser_xss_proof, _Host(), item_id="q-0001", input_name="q", source_kind="dom"
    )
    assert out["success"] is False
    assert "browser_proof" not in queued


async def test_an_unsaved_observation_still_holds_and_warns(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host()
    await _prepared(host)
    monkeypatch.setattr(ex, "_persist", lambda: False)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert out["outcome"] == "proved"
    assert "warning" in out
    assert queued["browser_proof"]["render_capture_id"] == _RENDER


async def test_a_downgrade_with_no_report_state_leaves_the_item_queued(queued: dict) -> None:
    host = _Host("inconclusive", "beacon_missing")
    await _prepared(host)
    set_global_report_state(None)
    out = await _promote(host, caido_request_id="gw-reflection-1")
    assert out["success"] is False
    assert queued["status"] == "queued"


async def test_a_downgrade_retried_after_a_lost_queue_write_files_once(queued: dict) -> None:
    host = _Host("inconclusive", "beacon_missing")
    await _prepared(host)
    first = await _promote(host, caido_request_id="gw-reflection-1")
    assert first["verdict"] == "lead"
    queued["status"] = "queued"  # the report saved, the queue write did not
    again = await _promote(host, caido_request_id="gw-reflection-1")
    assert again["resumed"] is True
    assert again["report_id"] == first["report_id"]
    assert queued["status"] == "lead"


async def test_a_proved_render_with_no_document_to_cite_is_not_proved(queued: dict) -> None:
    host = _Host(render="")
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert out["outcome"] == "inconclusive"
    assert queued["browser_proof"]["reason"] == "render_capture_missing"
    assert (await _promote(host, caido_request_id=_RENDER))["verdict"] == "lead"


async def test_a_downgraded_lead_keeps_its_reason_across_a_resume(queued: dict) -> None:
    host = _Host("inconclusive", "beacon_missing")
    await _prepared(host)
    await _promote(host, caido_request_id="gw-reflection-1")
    queued["status"], queued["verdict_reason"] = "queued", None
    again = await _promote(host, caido_request_id="gw-reflection-1")
    assert again["resumed"] is True
    assert queued["verdict_reason"] == "browser execution was not proved (prepared)"


async def test_a_form_render_passes_its_fields_and_records_their_names(queued: dict) -> None:
    host = _Host()
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/vulnerabilities/csp/",
        form_fields=[["include", "<svg onload=1>"], ["Submit", "Include"]],
    )
    assert out == {"success": True, "outcome": "proved", "render_capture_id": _RENDER}
    assert host.observed[0]["form"] == [("include", "<svg onload=1>"), ("Submit", "Include")]
    record = queued["browser_proof"]
    assert record["render_method"] == "POST"
    assert record["render_form"] == ["include", "Submit"]
    assert "<svg" not in json.dumps(record["render_form"])
    assert "one form POST of fields ['include', 'Submit']" in bp.browser_proof_summary(queued)


async def test_a_route_render_sends_no_form_and_records_a_get(queued: dict) -> None:
    host = _Host()
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert "form" not in host.observed[0]
    assert queued["browser_proof"]["render_method"] == "GET"
    assert queued["browser_proof"]["render_form"] == []
    assert "Rendered at '/#/search?q=x'" in bp.browser_proof_summary(queued)


async def test_form_fields_that_are_not_a_list_spend_nothing(queued: dict) -> None:
    host = _Host()
    await _prepared(host)
    tool = bp.observe_browser_xss_proof
    args = {"item_id": "q-0001", "proof_id": "xattempt1", "render_route": "/csp"}
    out = await tool.on_invoke_tool(_ctx(host, tool.name), json.dumps({**args, "form_fields": "include=x"}))
    assert "error" in out.lower()
    assert host.observed == []
    assert queued["browser_proof"]["outcome"] == "prepared"


_JSONP = "/vulnerabilities/csp/source/jsonp.php"


async def test_a_callback_script_source_is_returned_recorded_and_signed_into_the_render(
    queued: dict,
) -> None:
    host = _Host()
    out = await _call(
        bp.prepare_browser_xss_proof,
        host,
        item_id="q-0001",
        input_name="include",
        source_kind="reflected",
        script_route=_JSONP,
        callback_param="callback",
    )
    assert out["script_src"] == _JSONP + "?callback=fetch%281%29"
    assert queued["browser_proof"]["script"] == {"route": _JSONP, "param": "callback"}
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/vulnerabilities/csp/",
        form_fields=[["include", out["script_src"]]],
    )
    assert host.observed[0]["script_route"] == _JSONP
    assert host.observed[0]["callback_param"] == "callback"
    summary = bp.browser_proof_summary(queued)
    assert "script source set to the same-origin callback endpoint" in summary


async def test_a_render_without_a_script_source_signs_none(queued: dict) -> None:
    host = _Host()
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert out["success"] is True
    assert "script_route" not in host.observed[0] and "callback_param" not in host.observed[0]
    assert "script" not in queued["browser_proof"]


@pytest.mark.parametrize(
    "args",
    [
        {"script_route": _JSONP},
        {"callback_param": "callback"},
        {"script_route": _JSONP + "?callback=x", "callback_param": "callback"},
        {"script_route": "//other.test/jsonp.php", "callback_param": "callback"},
        {"script_route": "jsonp.php", "callback_param": "callback"},
        {"script_route": _JSONP, "callback_param": ""},
        {"script_route": _JSONP, "callback_param": "delete"},
    ],
)
async def test_a_partial_or_refused_script_source_prepares_nothing(
    queued: dict, args: dict
) -> None:
    host = _Host()
    out = await _call(
        bp.prepare_browser_xss_proof,
        host,
        item_id="q-0001",
        input_name="include",
        source_kind="reflected",
        **args,
    )
    assert out["success"] is False
    assert "browser_proof" not in queued
    assert getattr(host, "prepared", 0) == 0, "a refused script source spends no attempt"



@pytest.mark.parametrize(("blocks", "outcome", "recorded"), [
    (True, "proved", True),
    (False, "proved", False),
    (True, "inconclusive", False),
])
async def test_the_record_keeps_whether_the_page_blocked_inline_script(
    queued: dict, blocks: bool, outcome: str, recorded: bool
) -> None:
    host = _Host(outcome=outcome, reason="beacon_missing")
    host.blocks_inline = blocks
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert queued["browser_proof"]["policy_blocks_inline"] is recorded


async def test_a_host_without_the_policy_field_or_a_proof_without_its_capture_records_false(
    queued: dict,
) -> None:
    host = _Host(render=None)
    host.blocks_inline = True
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert queued["browser_proof"]["policy_blocks_inline"] is False


async def test_an_older_host_result_with_no_policy_field_records_false(queued: dict) -> None:
    host = _Host()

    async def observe(**kwargs: Any) -> SimpleNamespace:
        host.observed.append(kwargs)
        return SimpleNamespace(
            observation=SimpleNamespace(outcome="proved", reason=None, beacon_capture_id="b"),
            render_capture_id=_RENDER,
        )

    host.observe = observe  # type: ignore[method-assign]
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    assert queued["browser_proof"]["policy_blocks_inline"] is False



async def test_a_form_render_on_a_host_without_form_support_refuses_cleanly(queued: dict) -> None:
    class _NoFormHost(_Host):
        async def observe(  # type: ignore[override]
            self, *, item_id: str, proof_id: str, render_route: str, session: Any, bundles: Any  # noqa: ARG002
        ) -> SimpleNamespace:
            raise AssertionError("observe must not be called with a form it cannot take")

    host = _NoFormHost()
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/vulnerabilities/csp/",
        form_fields=[["include", "x"]],
    )
    assert out["success"] is False and "cannot submit a form" in out["error"]
    assert queued["browser_proof"]["outcome"] == "prepared"
    assert "q-0001" not in ex._in_flight


async def test_the_record_and_the_poc_state_what_the_host_sent(queued: dict) -> None:
    class _SwappingHost(_Host):
        async def observe(self, **kwargs: Any) -> SimpleNamespace:
            result = await super().observe(**kwargs)
            result.observation.attempt_id = "xsent2"
            result.observation.render_route = "/orders#<svg onload=2>"
            return result

    host = _SwappingHost()
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/orders#<svg onload=1>",
    )
    record = queued["browser_proof"]
    assert (record["proof_id"], record["attempt_id"]) == ("xattempt1", "xsent2")
    assert record["render_route"] == "/orders#<svg onload=2>"
    summary = bp.browser_proof_summary(queued)
    assert "attempt xsent2" in summary and "onload=2" in summary
    assert "xattempt1" not in summary and "onload=1" not in summary


async def test_a_host_that_names_no_route_keeps_the_one_it_was_given(queued: dict) -> None:
    host = _Host()
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/#/search?q=x",
    )
    record = queued["browser_proof"]
    assert (record["render_route"], record["attempt_id"]) == ("/#/search?q=x", "xattempt1")
    assert "attempt xattempt1" in bp.browser_proof_summary(queued)


async def test_a_refused_render_leaves_the_proof_prepared_and_says_why(queued: dict) -> None:
    class _RefusingHost(_Host):
        async def observe(self, **_kwargs: Any) -> SimpleNamespace:
            raise ValueError("render_page_unseen")

    host = _RefusingHost()
    await _prepared(host)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/orders#<svg onload=1>",
    )
    assert out["success"] is False and "render_page_unseen" in out["error"]
    assert queued["browser_proof"]["outcome"] == "prepared"
    assert "q-0001" not in ex._in_flight
    # Promoted without another try, the lead carries the refusal.
    lead = await _promote(host, caido_request_id="gw-reflection-1")
    assert lead["verdict"] == "lead" and "render_page_unseen" in lead["reason"]


async def test_a_later_render_replaces_the_refusal_it_was_given_first(queued: dict) -> None:
    class _LateHost(_Host):
        async def observe(self, **kwargs: Any) -> SimpleNamespace:
            if not self.observed:
                self.observed.append(kwargs)
                raise ValueError("render_publish_unanswered")
            return await super().observe(**kwargs)

    host = _LateHost("inconclusive", "render_not_executed")
    await _prepared(host)
    args = {"item_id": "q-0001", "proof_id": "xattempt1", "render_route": "/orders#x"}
    refused = await _call(bp.observe_browser_xss_proof, host, **args)
    assert refused["success"] is False and "render_publish_unanswered" in refused["error"]
    retried = await _call(bp.observe_browser_xss_proof, host, **args)
    assert (retried["outcome"], retried["reason"]) == ("inconclusive", "render_not_executed")
    assert queued["browser_proof"]["reason"] == "render_not_executed"


async def test_a_refusal_that_could_not_be_saved_says_so(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _RefusingHost(_Host):
        async def observe(self, **_kwargs: Any) -> SimpleNamespace:
            raise ValueError("render_page_unseen")

    host = _RefusingHost()
    await _prepared(host)
    monkeypatch.setattr(ex, "_persist", lambda: False)
    out = await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/orders#x",
    )
    assert "render_page_unseen; the reason could not be saved to disk" in out["error"]
    assert queued["browser_proof"]["outcome"] == "prepared"


async def test_what_the_host_reports_is_masked_like_the_rest_of_the_record(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _TalkingHost(_Host):
        async def observe(self, **kwargs: Any) -> SimpleNamespace:
            result = await super().observe(**kwargs)
            result.observation.attempt_id = "xsent2-TOKEN"
            return result

    def mask(text: str) -> str:
        return text.replace("TOKEN", "[masked]")

    monkeypatch.setattr(ex, "_resolve_redact", lambda: mask)
    host = _TalkingHost()
    await _prepared(host)
    await _call(
        bp.observe_browser_xss_proof,
        host,
        item_id="q-0001",
        proof_id="xattempt1",
        render_route="/orders#x",
    )
    assert queued["browser_proof"]["attempt_id"] == "xsent2-[masked]"
