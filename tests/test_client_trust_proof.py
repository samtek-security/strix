# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Client-trust proof tool: only a host-proved bracket promotes a candidate that attempted one."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import client_trust_proof as ct
from strix.tools.exploitation import tool as ex


if TYPE_CHECKING:
    from pathlib import Path

_FIELDS = {
    "impact": "I",
    "technical_analysis": "TA",
    "poc_script_code": "submit phrase=success token=<computed>",
    "remediation_steps": "check the token on the server",
    "assumptions": "A",
    "counterevidence": "C",
    "severity_change_conditions": "S",
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N",
        "attack_complexity": "L",
        "privileges_required": "N",
        "user_interaction": "N",
        "scope": "U",
        "confidentiality": "N",
        "integrity": "L",
        "availability": "N",
    },
    "cwe": "CWE-602",
}
_ACCEPTED = "gw-0123456789ab-" + "2" * 32
_ARGS = {
    "item_id": "q-0001",
    "form_capture_id": "gw-0123456789ab-" + "0" * 32,
    "token_field": "token",
    "computed_value": "38581812b435834ebf84ebcc2c6424d6",
    "recipe_field": "phrase",
    "recipe_steps": ["rot13", "md5"],
    "accepted_marker": "Well done!",
    "rejected_marker": "Invalid token.",
}


def _proved(**changes: Any) -> dict[str, Any]:
    captures = {
        key: f"gw-0123456789ab-{n}" + "0" * 31 for n, key in enumerate(ct._RECORD_KEYS[2:], start=1)
    }
    return {
        "outcome": "proved",
        "reason": "computed_value_accepted",
        **captures,
        "accepted_capture_id": _ACCEPTED,
        **changes,
    }


class _Host:
    def __init__(self, answer: Any = None, error: Exception | None = None) -> None:
        self.answer = _proved() if answer is None else answer
        self.error = error
        self.calls: list[dict[str, Any]] = []
        self.in_flight_seen: list[bool] = []

    async def prove(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        self.in_flight_seen.append(kwargs["item_id"] in ex._in_flight)
        if self.error is not None:
            raise self.error
        return self.answer


def _ctx(host: Any, name: str) -> ToolContext:
    context = {ct.CLIENT_TRUST_PROOF_KEY: host, "sandbox_session": "SESSION", "caido_client": "C"}
    return ToolContext(context=context, tool_name=name, tool_call_id="c", tool_arguments="{}")


async def _call(tool: Any, host: Any, **args: Any) -> dict[str, Any]:
    return json.loads(await tool.on_invoke_tool(_ctx(host, tool.name), json.dumps(args)))


async def _prove(host: Any, **changes: Any) -> dict[str, Any]:
    return await _call(ct.prove_client_trust, host, **{**_ARGS, **changes})


async def _promote(host: Any, **extra: Any) -> dict[str, Any]:
    return await _call(
        ex.promote_finding, host, item_id="q-0001", status="exploited", **_FIELDS, **extra
    )


@pytest.fixture
def queued(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.chdir(tmp_path)  # ReportState writes recon_runs/ under the current directory
    ex.hydrate_queue_from_disk(tmp_path)
    ex._queue["q-0001"] = {
        "id": "q-0001",
        "title": "Client-computed token on the phrase form",
        "guard_evidence": "token = md5(rot13(phrase)) in the page script",
        "minimal_witness": "POST phrase=success token=<computed>",
        "confidence": "high",
        "endpoint": "/vulnerabilities/javascript/",
        "status": "queued",
    }
    rs = ReportState("run")
    set_global_report_state(rs)
    yield ex._queue["q-0001"]
    set_global_report_state(None)
    ex._queue.clear()


async def test_without_a_host_the_tool_refuses_and_leaves_the_item(queued: dict) -> None:
    out = await _prove(None)
    assert out["success"] is False
    assert "not available" in out["error"]
    assert "client_trust_proof" not in queued


async def test_the_host_gets_the_agent_form_and_the_run_session(
    queued: dict, tmp_path: Path
) -> None:
    host = _Host()
    out = await _prove(host)
    assert out == {"success": True, "outcome": "proved", "accepted_capture_id": _ACCEPTED}
    call = host.calls[0]
    assert call["recipe_steps"] == ("rot13", "md5")
    assert (call["session"], call["bundles"]) == ("SESSION", "C")
    assert {k: call[k] for k in _ARGS if k != "recipe_steps"} == {
        k: v for k, v in _ARGS.items() if k != "recipe_steps"
    }
    assert host.in_flight_seen == [True]
    assert "q-0001" not in ex._in_flight
    assert queued["client_trust_proof"] == _proved()
    # Recon's findings gate reads the record from disk, so the capture ids must survive redaction.
    saved = json.loads((tmp_path / "exploitation_queue.json").read_text(encoding="utf-8"))
    assert saved["q-0001"]["client_trust_proof"] == _proved()


@pytest.mark.parametrize(
    ("changes", "named"),
    [
        ({"form_capture_id": ""}, "form_capture_id"),
        ({"token_field": "t" * 201}, "token_field"),
        ({"computed_value": "c" * 1025}, "computed_value"),
        ({"rejected_marker": ""}, "rejected_marker"),
        ({"recipe_steps": []}, "recipe_steps"),
        ({"recipe_steps": ["md5"] * 17}, "recipe_steps"),
        ({"recipe_steps": ["md5", ""]}, "recipe_steps"),
    ],
)
async def test_a_malformed_form_description_sends_nothing(
    queued: dict, changes: dict, named: str
) -> None:
    host = _Host()
    out = await _prove(host, **changes)
    assert out["success"] is False
    assert named in out["error"]
    assert host.calls == []
    assert "client_trust_proof" not in queued


async def test_a_resolved_or_busy_item_sends_nothing(queued: dict) -> None:
    host = _Host()
    ex._in_flight.add("q-0001")
    try:
        assert (await _prove(host))["success"] is False
    finally:
        ex._in_flight.discard("q-0001")
    queued["status"] = "lead"
    assert (await _prove(host))["success"] is False
    assert host.calls == []


@pytest.mark.usefixtures("queued")
async def test_a_proved_item_is_not_proved_again() -> None:
    host = _Host()
    await _prove(host)
    again = await _prove(host)
    assert again["success"] is False
    assert len(host.calls) == 1


@pytest.mark.parametrize(
    ("answer", "outcome", "reason"),
    [
        (_proved(accepted_capture_id=""), "inconclusive", "proof_captures_missing"),
        (_proved(accepted_capture_id=7), "inconclusive", "proof_captures_missing"),
        (_proved(control_capture_id=""), "inconclusive", "proof_captures_missing"),
        (_proved(pairing_after_capture_id=None), "inconclusive", "proof_captures_missing"),
        (_proved(control_capture_id=" "), "inconclusive", "proof_captures_missing"),
        (_proved(control_capture_id=_ACCEPTED), "inconclusive", "proof_captures_missing"),
        (_proved(outcome="verified"), "failed", "host_answer_unreadable"),
        ("proved", "failed", "host_answer_unreadable"),
        (
            _proved(outcome="inconclusive", reason="pairing_not_accepted"),
            "inconclusive",
            "pairing_not_accepted",
        ),
    ],
)
async def test_only_a_proved_answer_with_its_capture_is_kept_as_proof(
    queued: dict, answer: Any, outcome: str, reason: str
) -> None:
    out = await _prove(_Host(answer))
    assert (out["outcome"], out["reason"]) == (outcome, reason)
    assert "accepted_capture_id" not in out
    assert queued["client_trust_proof"]["accepted_capture_id"] == ""
    assert ct.client_trust_proof_gate(queued, _ACCEPTED)[0] == "lead"


@pytest.mark.parametrize(
    "message", ["token=abc123 was rejected", "<html>body</html>", "abc123secret"]
)
async def test_a_host_refusal_shows_only_a_reason_code(queued: dict, message: str) -> None:
    out = await _prove(_Host(error=ValueError(message)))
    assert out["error"].endswith("host_refused")
    assert queued["client_trust_proof"]["reason"] == "host_refused"


async def test_a_host_reason_that_is_not_a_code_is_not_kept(queued: dict) -> None:
    out = await _prove(_Host(_proved(outcome="inconclusive", reason="body said token=abc123")))
    assert out["reason"] == "host_reason_unreadable"
    assert queued["client_trust_proof"]["reason"] == "host_reason_unreadable"


async def test_the_record_keeps_only_known_keys(queued: dict) -> None:
    await _prove(_Host(_proved(body="secret page", fields={"token": "x"})))
    assert set(queued["client_trust_proof"]) == set(ct._RECORD_KEYS)


async def test_a_host_error_is_refused_and_records_a_failed_attempt(queued: dict) -> None:
    out = await _prove(_Host(error=ValueError("client_trust_capture_unbound")))
    assert out["success"] is False
    assert "capture_unbound" in out["error"]
    assert queued["client_trust_proof"]["outcome"] == "failed"
    assert queued["client_trust_proof"]["reason"] == "client_trust_capture_unbound"
    assert ct.client_trust_proof_gate(queued, None)[0] == "lead"
    assert "q-0001" not in ex._in_flight


async def test_an_interrupted_attempt_stays_an_unproved_attempt(
    queued: dict, tmp_path: Path
) -> None:
    out = await _prove(_Host(error=RuntimeError("timed out with Bearer secret-token-123")))
    assert out["success"] is False
    assert "secret-token" not in json.dumps(out)
    assert queued["client_trust_proof"]["reason"] == "attempt_interrupted"
    saved = json.loads((tmp_path / "exploitation_queue.json").read_text(encoding="utf-8"))
    assert saved["q-0001"]["client_trust_proof"]["outcome"] == "inconclusive"
    out = await _promote(None, caido_request_id=_ACCEPTED)
    assert out["verdict"] == "lead", out
    assert "attempt_interrupted" in out["reason"]


async def test_an_attempt_that_cannot_be_saved_sends_nothing(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host()
    monkeypatch.setattr(ex, "_persist", lambda: False)
    out = await _prove(host)
    assert out["success"] is False
    assert host.calls == []
    assert "client_trust_proof" not in queued


async def test_an_item_holding_a_browser_proof_is_not_proved_this_way(queued: dict) -> None:
    host = _Host()
    queued["browser_proof"] = {"proof_id": "x", "outcome": "prepared"}
    out = await _prove(host)
    assert out["success"] is False
    assert host.calls == []


@pytest.mark.usefixtures("queued")
async def test_an_unproved_attempt_files_a_lead_whatever_was_cited() -> None:
    await _prove(_Host(_proved(outcome="inconclusive", reason="control_not_rejected")))
    out = await _promote(None, caido_request_id=_ACCEPTED)
    assert out["verdict"] == "lead", out
    assert out["downgraded_from"] == "exploited"
    assert "control_not_rejected" in out["reason"]


async def test_a_proved_item_cites_only_its_accepted_capture(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _prove(_Host())
    seen: dict[str, Any] = {}

    async def fake_promote(*_args: Any, **kwargs: Any) -> str:
        seen.update(kwargs)
        return json.dumps({"success": True, "verdict": "exploited"})

    monkeypatch.setattr(ex, "_promote_exploited", fake_promote)
    wrong = await _promote(None, caido_request_id="gw-other-1")
    assert wrong["success"] is False
    assert _ACCEPTED in wrong["errors"][0]
    assert seen == {}
    assert queued["status"] == "queued"

    out = await _promote(None)
    assert out["verdict"] == "exploited"
    assert seen["caido_request_id"] == _ACCEPTED
    assert "derived the token itself" in seen["poc_description"]
    assert _ACCEPTED in seen["poc_description"]


def test_a_record_read_back_unproved_is_a_lead_whatever_capture_it_holds() -> None:
    item = {"client_trust_proof": _proved(outcome="inconclusive")}
    assert ct.client_trust_proof_gate(item, _ACCEPTED)[0] == "lead"


@pytest.mark.parametrize("missing", ["control_capture_id", "pairing_after_capture_id"])
def test_a_restored_record_missing_a_capture_is_a_lead(missing: str) -> None:
    record = _proved()
    del record[missing]
    assert ct.client_trust_proof_gate({"client_trust_proof": record}, None)[0] == "lead"


async def test_a_run_without_a_saved_queue_sends_nothing(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host()
    monkeypatch.setattr(ex, "_queue_path", None)
    out = await _prove(host)
    assert out["success"] is False
    assert host.calls == []
    assert "client_trust_proof" not in queued


@pytest.mark.parametrize("record", [None, "proved", [], 0])
def test_an_unreadable_restored_record_is_a_lead(record: Any) -> None:
    assert ct.client_trust_proof_gate({"client_trust_proof": record}, None)[0] == "lead"


@pytest.mark.parametrize("changes", [{"pairing_capture_id": _ACCEPTED}, {"control_capture_id": ""}])
def test_a_restored_record_with_a_reused_or_blank_capture_is_a_lead(changes: dict) -> None:
    item = {"client_trust_proof": _proved(**changes)}
    assert ct.client_trust_proof_gate(item, None)[0] == "lead"


def test_an_item_without_an_attempt_keeps_todays_gate() -> None:
    assert ct.client_trust_proof_gate({"id": "q-1"}, "gw-1") == ("none", None)


async def test_a_browser_proof_lead_is_not_overturned_by_a_client_trust_proof(
    queued: dict,
) -> None:
    await _prove(_Host())
    queued["browser_proof"] = {"proof_id": "x", "outcome": "proved", "render_capture_id": "gw-r"}
    out = await _promote(None, caido_request_id=_ACCEPTED)
    assert out["verdict"] == "lead", out
    assert "two kinds of proof" in out["reason"]


async def test_a_browser_proof_is_not_prepared_on_a_client_trust_item(queued: dict) -> None:
    from strix.tools.exploitation import browser_proof as bp  # noqa: PLC0415

    class _BrowserHost:
        def prepare(self, _item_id: str) -> Any:
            raise AssertionError("prepared on an item holding a client-trust proof")

    await _prove(_Host())
    tool = bp.prepare_browser_xss_proof
    context = {bp.BROWSER_XSS_PROOF_KEY: _BrowserHost()}
    ctx = ToolContext(context=context, tool_name=tool.name, tool_call_id="c", tool_arguments="{}")
    args = {"item_id": "q-0001", "input_name": "q", "source_kind": "dom"}
    out = json.loads(await tool.on_invoke_tool(ctx, json.dumps(args)))
    assert out["success"] is False
    assert "client-trust proof" in out["error"]
    assert "browser_proof" not in queued


_LEAK = "leakedsecret42"


@pytest.mark.parametrize(
    "host",
    [
        _Host(error=ValueError(_LEAK)),
        _Host(error=RuntimeError(_LEAK)),
        _Host(_proved(outcome="inconclusive", reason=_LEAK)),
        _Host(_proved(reason=_LEAK)),
        *(_Host(_proved(**{key: f"gw-0123456789ab-{_LEAK}"})) for key in ct._RECORD_KEYS[2:]),
        *(
            _Host(_proved(outcome="refused", reason="refused_by_host", **{key: _LEAK}))
            for key in ct._RECORD_KEYS[2:]
        ),
    ],
)
async def test_no_host_text_reaches_the_agent_the_queue_or_the_report(
    queued: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: _Host
) -> None:
    # Every place the host's answer or error can surface: the tool's answer, the item's record,
    # the saved queue and a promotion's outcome and PoC text.
    seen: dict[str, Any] = {}

    async def fake_promote(*_args: Any, **kwargs: Any) -> str:
        seen.update(kwargs)
        return json.dumps({"success": True, "verdict": "exploited"})

    monkeypatch.setattr(ex, "_promote_exploited", fake_promote)
    tool = ct.prove_client_trust
    answer = await tool.on_invoke_tool(_ctx(host, tool.name), json.dumps(_ARGS))
    promoted = await _promote(None)
    surfaces = [
        answer,
        json.dumps(queued.get("client_trust_proof")),
        (tmp_path / "exploitation_queue.json").read_text(encoding="utf-8"),
        json.dumps(promoted),
        json.dumps(seen, default=str),
    ]
    assert all(_LEAK not in text for text in surfaces)


@pytest.mark.parametrize("key", ["reason", *ct._RECORD_KEYS[2:]])
async def test_a_restored_record_is_read_through_the_same_checks(
    queued: dict, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    seen: dict[str, Any] = {}

    async def fake_promote(*_args: Any, **kwargs: Any) -> str:
        seen.update(kwargs)
        return json.dumps({"success": True, "verdict": "exploited"})

    monkeypatch.setattr(ex, "_promote_exploited", fake_promote)
    outcome = "inconclusive" if key == "reason" else "proved"
    queued["client_trust_proof"] = _proved(outcome=outcome, **{key: _LEAK})
    out = await _promote(None)
    assert out["verdict"] == "lead", out
    assert _LEAK not in json.dumps(out) + json.dumps(seen, default=str)


async def test_an_unreadable_attempt_survives_a_failed_save(
    queued: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host()
    queued["client_trust_proof"] = None
    monkeypatch.setattr(ex, "_persist", lambda: False)
    assert (await _prove(host))["success"] is False
    assert "client_trust_proof" in queued
    assert ct.client_trust_proof_gate(queued, None)[0] == "lead"


def test_the_summary_shows_no_host_text_whatever_record_it_is_given() -> None:
    record = _proved(**dict.fromkeys(ct._RECORD_KEYS[2:], _LEAK))
    assert _LEAK not in ct.client_trust_proof_summary({"client_trust_proof": record})


@pytest.mark.parametrize("reason", ["control_not_rejected", "pairing_not_accepted", ""])
def test_a_proof_naming_a_failure_is_not_proof(reason: str) -> None:
    record = ct._record(_proved(reason=reason))
    assert record["outcome"] == "inconclusive"
    assert (
        ct.client_trust_proof_gate({"client_trust_proof": _proved(reason=reason)}, None)[0]
        == "lead"
    )


@pytest.mark.parametrize(
    "saved", [_proved(reason=_LEAK, body=_LEAK), _proved(control_capture_id=_LEAK), _LEAK]
)
async def test_a_restored_record_is_listed_only_through_the_loader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, saved: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    item = {"id": "q-0001", "status": "queued", "client_trust_proof": saved}
    (tmp_path / "exploitation_queue.json").write_text(
        json.dumps({"q-0001": item}), encoding="utf-8"
    )
    ex.hydrate_queue_from_disk(tmp_path)
    try:
        tool = ex.list_exploitation_queue
        listed = await tool.on_invoke_tool(_ctx(None, tool.name), "{}")
        assert _LEAK not in listed
        assert "client_trust_proof" in ex._queue["q-0001"]
        assert ct.client_trust_proof_gate(ex._queue["q-0001"], None)[0] == "lead"
    finally:
        ex._queue.clear()


def test_every_read_of_a_stored_record_goes_through_the_loader() -> None:
    # The record key may be named only by the loader, the writer and the presence check; every
    # other function reaches the record by calling them. Found by walking the whole package.
    import ast  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    import strix  # noqa: PLC0415

    allowed = {"has_record", "stored_record", "_store"}
    key_uses: list[str] = []
    calls: list[str] = []
    for path in sorted(Path(strix.__file__).parent.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in ast.walk(tree):
            if not isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for node in ast.walk(func):
                named = (isinstance(node, ast.Constant) and node.value == ct.RECORD_KEY) or (
                    isinstance(node, ast.Name | ast.Attribute)
                    and (getattr(node, "id", None) or getattr(node, "attr", None)) == "RECORD_KEY"
                )
                if named:
                    key_uses.append(f"{path.name}:{func.name}")
                if isinstance(node, ast.Call):
                    callee = node.func
                    name = getattr(callee, "id", None) or getattr(callee, "attr", None)
                    if name in {*allowed, "has_client_trust_record", "listed_item"}:
                        calls.append(f"{path.name}:{func.name}")
    # The runner's context key shares the string and is not a record read.
    outside = sorted(
        use for use in key_uses if use.split(":")[1] not in allowed and "runner.py" not in use
    )
    assert outside == []
    assert {use.split(":")[1] for use in key_uses if "runner.py" not in use} == allowed
    # list, prove (x6), gate (x2), summary, promote, browser prepare, listed (x2).
    assert len(calls) >= 14, calls


_NINE = (
    "control_capture_id",
    "accepted_capture_id",
    "control_after_capture_id",
    "pairing_control_capture_id",
    "pairing_capture_id",
    "pairing_after_capture_id",
    "repeat_pairing_control_capture_id",
    "repeat_pairing_capture_id",
    "repeat_pairing_after_capture_id",
)


async def test_a_recorded_run_shows_all_nine_captures(
    queued: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    async def fake_promote(*_args: Any, **kwargs: Any) -> str:
        seen.update(kwargs)
        return json.dumps({"success": True, "verdict": "exploited"})

    monkeypatch.setattr(ex, "_promote_exploited", fake_promote)
    answer = _proved()
    await _prove(_Host(answer))
    saved = json.loads((tmp_path / "exploitation_queue.json").read_text(encoding="utf-8"))
    for record in (queued["client_trust_proof"], saved["q-0001"]["client_trust_proof"]):
        assert len({record[key] for key in _NINE}) == 9
    listed = json.loads(
        await ex.list_exploitation_queue.on_invoke_tool(_ctx(None, "list_exploitation_queue"), "{}")
    )
    assert all(listed["items"][0]["client_trust_proof"][key] == answer[key] for key in _NINE)
    await _promote(None)
    assert all(answer[key] in seen["poc_description"] for key in _NINE)


@pytest.mark.parametrize("key", _NINE[6:])
def test_a_proof_without_its_repeat_pairing_is_not_proof(key: str) -> None:
    assert ct._record(_proved(**{key: ""}))["outcome"] == "inconclusive"
