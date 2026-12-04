"""A held reservation must never reach the broker, regardless of its response format."""

import asyncio
import base64
import json
import logging
import sqlite3
from unittest.mock import Mock

import pytest

from strix.core.sessions import open_agent_session
from strix.telemetry.logging import setup_scan_logging
from strix.tools.ledger import tools as ledger


SYNTHETIC_TAG = "ab" * 32


def assert_refusal_at_sinks(run_dir, tool, args, reason):
    db = run_dir / "agents.db"
    close_log = setup_scan_logging(run_dir)
    try:
        output = asyncio.run(tool.on_invoke_tool(_Ctx(agent_id="agent-1"), json.dumps(args)))
        assert json.loads(output) == {"success": False, "error": reason}
        logging.getLogger("strix.test").info("%s", output)
        session = open_agent_session("fixture", db)
        item = {"type": "function_call_output", "call_id": "call-1", "output": output}
        asyncio.run(session.add_items([item]))
    finally:
        close_log()
    assert reason in (run_dir / "reconcore.log").read_text()
    with sqlite3.connect(db) as conn:
        rows = conn.execute("SELECT message_data FROM agent_messages").fetchall()
        assert len(rows) == 1
        assert json.loads(rows[0][0])["output"] == output
        assert SYNTHETIC_TAG not in "\n".join(conn.iterdump())
    for path in run_dir.iterdir():
        contents = path.read_bytes()
        assert SYNTHETIC_TAG.encode() not in contents
        assert b"opaque-fixture" not in contents


class _Ctx:
    tool_name = ""
    run_config = None

    def __init__(self, **inner):
        self.context = inner


def test_held_acquisition_refuses_before_any_broker_call(monkeypatch, tmp_path):
    client = Mock()
    leases = []

    def unsupported_response(*_args, **_kwargs):
        leases.append("synthetic-lease")
        return {"leases": leases, "execution_tag": SYNTHETIC_TAG}

    client.reserve.side_effect = unsupported_response
    lookup = Mock(return_value=client)
    monkeypatch.setattr(ledger, "_get_agent_client", lookup)
    case_ids = ["c1", "c2"]
    monkeypatch.setattr(ledger, "_leases_path", tmp_path / "leases.json")
    args = {"revision_id": "rev-1", "revision_num": 1, "case_ids": case_ids, "objective": "verify"}
    assert_refusal_at_sinks(
        tmp_path, ledger.reserve_execution_cases, args, "execution lease acquisition is disabled"
    )
    lookup.assert_not_called()
    client.reserve.assert_not_called()
    assert not client.mock_calls
    assert leases == []
    assert not (tmp_path / "leases.json").exists()


@pytest.mark.parametrize(
    "operation", ["list_execution_cases", "reconcile_execution_leases", "record_execution_verdict"]
)
@pytest.mark.parametrize(
    "reply",
    [
        pytest.param({"execution_tag": SYNTHETIC_TAG}, id="dict"),
        pytest.param([{"execution_tag": SYNTHETIC_TAG}], id="list-envelope"),
        pytest.param({"cases": [[{"nested": {"execution_tag": SYNTHETIC_TAG}}]]}, id="nested"),
        pytest.param({"notice": json.dumps([{"execution_tag": SYNTHETIC_TAG}])}, id="json-field"),
        pytest.param(
            {"notice": json.dumps({"inner": json.dumps({"execution_tag": SYNTHETIC_TAG})})},
            id="repeated-json",
        ),
        pytest.param({"notice": r'{"execution\u005ftag":"opaque-fixture"}'}, id="escaped-key"),
        pytest.param({"notice": "rtag1_" + SYNTHETIC_TAG}, id="unnamed-typed"),
        pytest.param({"cases": [{"X-Recon-Execution-Tag": "opaque-fixture"}]}, id="header-alias"),
    ],
)
def test_tag_bearing_reply_refused_before_storage(operation, reply, monkeypatch, tmp_path):
    client = Mock()
    client.list_cases.return_value = reply
    client.finalize.return_value = reply
    monkeypatch.setattr(ledger, "_get_agent_client", Mock(return_value=client))
    persist = Mock()
    monkeypatch.setattr(ledger, "_persist_leases", persist)
    args = {"revision_id": "rev-1", "revision_num": 1}
    if operation == "record_execution_verdict":
        args.update(
            case_id="c1",
            lease_id="l1",
            generation=1,
            outcome="verdict",
            verdict="passed",
            digest="fixture",
        )
    reason = "broker response refused"
    if operation == "record_execution_verdict":
        reason += "; verdict outcome unknown; reconcile before retrying"
    assert_refusal_at_sinks(tmp_path, getattr(ledger, operation), args, reason)
    assert len(client.mock_calls) == 1
    persist.assert_not_called()


class _BoundsError(Exception):
    pass


class _ConflictError(Exception):
    pass


class _StaleError(Exception):
    pass


class _UnavailableError(Exception):
    pass


def _unavailable(status):
    def build(message):
        exc = _UnavailableError(message)
        exc.status = status
        return exc

    return build


@pytest.mark.parametrize(
    ("error_type", "code", "expected_error", "expected_code"),
    [
        (_BoundsError, None, "verdict request exceeds accepted bounds", None),
        (_StaleError, "expired_lease", "broker rejected verdict", "expired_lease"),
        (_ConflictError, "stale_generation", "broker rejected verdict", "stale_generation"),
        (_ConflictError, "foreign_lease", "broker rejected verdict", "foreign_lease"),
        (_ConflictError, "idempotency_conflict", "broker rejected verdict", "idempotency_conflict"),
        (_ConflictError, SYNTHETIC_TAG, "broker rejected verdict", None),
        (_StaleError, None, "broker rejected verdict", None),
        (_unavailable(400), None, "broker rejected verdict request as invalid", None),
        (_unavailable(401), None, "broker authentication failed; no verdict was recorded", None),
        (
            _unavailable(401),
            "execution_case_not_found",
            "broker authentication failed; no verdict was recorded",
            None,
        ),
        (_unavailable(404), None, "broker found no such resource for verdict", None),
        (_unavailable(404), SYNTHETIC_TAG, "broker found no such resource for verdict", None),
        (_unavailable(404), "lease_not_found", "broker found no such resource for verdict", None),
        (
            _unavailable(404),
            "execution_case_not_found",
            "broker found no such case for verdict",
            None,
        ),
        (
            _unavailable(404),
            "artifact_not_found",
            "broker found no such artifact for verdict",
            None,
        ),
        (
            _unavailable(404),
            "artifact_not_in_engagement",
            "broker found no such artifact for verdict",
            None,
        ),
        (_unavailable(0), None, "verdict outcome unknown; reconcile before retrying", None),
        (
            _unavailable(503),
            "expired_lease",
            "verdict outcome unknown; reconcile before retrying",
            None,
        ),
    ],
)
def test_verdict_error_exposes_only_known_codes(
    monkeypatch, error_type, code, expected_error, expected_code
):
    exc = error_type(SYNTHETIC_TAG)
    exc.code = code
    client = Mock()
    client.finalize.side_effect = exc
    monkeypatch.setattr(ledger, "_get_agent_client", Mock(return_value=client))
    monkeypatch.setattr(
        ledger,
        "_EXC_CACHE",
        ledger._BrokerErrors(_UnavailableError, _ConflictError, _StaleError, _BoundsError),
    )
    args = {
        "revision_id": "r1",
        "revision_num": 1,
        "case_id": "c1",
        "lease_id": "l1",
        "generation": 1,
        "outcome": "verdict",
        "verdict": "passed",
        "digest": "fixture",
    }
    out = asyncio.run(ledger.record_execution_verdict.on_invoke_tool(_Ctx(), json.dumps(args)))
    assert SYNTHETIC_TAG not in out
    result = json.loads(out)
    assert result["success"] is False
    assert result["error"] == expected_error
    assert result.get("code") == expected_code


def test_credential_free_embedded_json_is_allowed():
    assert ledger._safe_broker_reply({"cases": [{"role": "reader"}], "notice": '{"offset":3}'})


def test_bracketed_text_is_allowed_and_still_checked():
    assert ledger._safe_broker_reply({"cases": [{"role": "[external] reader"}]})
    assert not ledger._safe_broker_reply({"notice": r'{"execution\u005ftag": opaque-fixture'})
    assert not ledger._safe_broker_reply({"notice": "[rtag1_" + SYNTHETIC_TAG})


def _cursor(payload):
    encoded = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    return encoded + "." + "A" * 43


def test_next_cursor_must_be_a_signed_broker_cursor():
    signed = _cursor('{"limit":500,"after":"c9"}')
    assert ledger._safe_broker_reply({"next_cursor": signed})
    assert ledger._safe_broker_reply({"next_cursor": ""})
    assert not ledger._safe_broker_reply({"next_cursor": SYNTHETIC_TAG})
    assert not ledger._safe_broker_reply({"next_cursor": signed + ".x"})
    assert not ledger._safe_broker_reply({"next_cursor": int("9" * 64)})


@pytest.mark.parametrize(
    "payload",
    [
        '{"after":"c9","execution_tag":"opaque-fixture"}',
        '{"after":{"nested":[{"execution\\u005ftag":"opaque-fixture"}]}}',
        '{"after":"rtag1_opaque-fixture"}',
        '["not","an","object"]',
        '{"after":',
        "not json",
    ],
)
def test_cursor_payload_with_a_tag_or_undecodable_is_refused(payload):
    assert not ledger._safe_broker_reply({"next_cursor": _cursor(payload)})


def test_cursor_that_is_not_valid_base64url_is_refused():
    assert not ledger._safe_broker_reply({"next_cursor": "A" + "." + "A" * 43})
    assert not ledger._safe_broker_reply({"next_cursor": "_w." + "A" * 43})


def test_bare_digest_outside_a_tag_field_is_allowed():
    assert ledger._safe_broker_reply({"notice": SYNTHETIC_TAG})
    assert ledger._safe_broker_reply({"cases": [{"digest": SYNTHETIC_TAG.upper()}]})
    assert ledger._safe_broker_reply({"n": int("9" * 64)})


def test_finalize_echoing_its_digest_is_accepted(monkeypatch):
    client = Mock()
    client.finalize.return_value = {
        "receipt": {"id": "r1", "generation": 1, "outcome": "verdict", "digest": SYNTHETIC_TAG},
        "duplicate": False,
    }
    monkeypatch.setattr(ledger, "_get_agent_client", Mock(return_value=client))
    persist = Mock()
    monkeypatch.setattr(ledger, "_persist_leases", persist)
    args = {
        "revision_id": "r1",
        "revision_num": 1,
        "case_id": "c1",
        "lease_id": "l1",
        "generation": 1,
        "outcome": "verdict",
        "verdict": "passed",
        "digest": SYNTHETIC_TAG,
    }
    out = json.loads(
        asyncio.run(ledger.record_execution_verdict.on_invoke_tool(_Ctx(), json.dumps(args)))
    )
    assert out == {
        "success": True,
        "receipt_id": "r1",
        "duplicate": False,
        "generation": 1,
        "outcome": "verdict",
    }
    persist.assert_called_once()


@pytest.mark.parametrize("marker", [False, 0, [], {}, None, "0", " "])
def test_a_next_cursor_that_is_not_an_end_marker_or_a_signed_cursor_is_refused(marker):
    assert not ledger._safe_broker_reply({"cases": [], "next_cursor": marker})


def test_an_absent_or_empty_next_cursor_ends_the_list():
    assert ledger._safe_broker_reply({"cases": []})
    assert ledger._safe_broker_reply({"cases": [], "next_cursor": ""})


@pytest.mark.parametrize("marker", [False, 0, [], {}])
def test_reconciliation_does_not_read_a_malformed_cursor_as_the_last_page(marker, monkeypatch):
    client = Mock()
    client.list_cases.return_value = {"cases": [], "next_cursor": marker}
    monkeypatch.setattr(ledger, "_get_agent_client", Mock(return_value=client))
    monkeypatch.setattr(ledger, "_lease_cache", {"l1": {"case_id": "c9", "generation": 1}})
    out = json.loads(
        asyncio.run(
            ledger.reconcile_execution_leases.on_invoke_tool(
                _Ctx(agent_id="agent-1"), json.dumps({"revision_id": "r1", "revision_num": 1})
            )
        )
    )
    assert out == {"success": False, "error": "broker response refused"}
    assert client.list_cases.call_count == 1


@pytest.mark.parametrize(
    "text",
    [
        "audit execution tagging",
        "review the execution tag rotation notes",
        "Execution tags are held until issuance opens",
        "execution-tagging pass",
    ],
)
def test_ordinary_text_that_mentions_execution_tagging_is_allowed(text):
    assert ledger._safe_broker_reply({"cases": [{"lease": {"objective": text}}]})
    assert ledger._safe_broker_reply({"notice": json.dumps({"objective": text})})


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param({"notice": "X-Recon-Execution-Tag: opaque-fixture"}, id="header-value"),
        pytest.param({"notice": "execution tag: opaque-fixture"}, id="spaced-assignment"),
        pytest.param({"notice": 'execution tag = "opaque-fixture"'}, id="spaced-equals"),
        pytest.param({"notice": '"execution tag": "opaque-fixture"'}, id="quoted-spaced"),
        pytest.param({"notice": "execution_tag=opaque-fixture"}, id="identifier-query"),
        pytest.param({"Execution Tag": "opaque-fixture"}, id="spaced-key"),
        pytest.param({"cases": [], "rtag1_" + SYNTHETIC_TAG: 1}, id="typed-key"),
        pytest.param({"cases": [{"rtag1_abcdef": "x"}]}, id="nested-typed-key"),
        pytest.param({"notice": '{"rtag1_abcdef": 1}'}, id="serialized-typed-key"),
        pytest.param({"cases": [{"execution-tag": "opaque-fixture"}]}, id="nested-key"),
        pytest.param({"notice": '{"execution tag": "opaque-fixture"}'}, id="serialized-spaced-key"),
        pytest.param({"notice": '{"execution\\u0020tag": "opaque-fixture"}'}, id="escaped-space"),
        pytest.param({"notice": "see rtag1_" + SYNTHETIC_TAG}, id="typed-value-in-prose"),
    ],
)
def test_tag_fields_headers_and_typed_values_are_still_refused(reply):
    assert not ledger._safe_broker_reply(reply)


def test_listing_and_reconciliation_accept_a_signed_cursor_beside_ordinary_text(monkeypatch):
    signed = _cursor('{"limit":500,"after":"c9"}')
    leased = {
        "case_id": "c1",
        "status": "leased",
        "lease": {
            "id": "l1",
            "owner": "agent-1",
            "generation": 2,
            "objective": "audit execution tagging",
        },
    }
    client = Mock()
    client.list_cases.side_effect = [
        {"cases": [{"case_id": "c0", "profile": "audit execution tagging"}], "next_cursor": signed},
        {"cases": [leased], "next_cursor": ""},
        {"cases": [{"case_id": "c0", "role": "execution tag reviewer"}], "next_cursor": signed},
    ]
    monkeypatch.setattr(ledger, "_get_agent_client", Mock(return_value=client))
    monkeypatch.setattr(ledger, "_lease_cache", {"l1": {"case_id": "c1", "generation": 2}})
    args = json.dumps({"revision_id": "r1", "revision_num": 1})
    reconciled = json.loads(
        asyncio.run(
            ledger.reconcile_execution_leases.on_invoke_tool(_Ctx(agent_id="agent-1"), args)
        )
    )
    assert reconciled["success"] is True
    assert [entry["lease_id"] for entry in reconciled["active"]] == ["l1"]
    assert reconciled["drift"] == []
    listed = json.loads(
        asyncio.run(ledger.list_execution_cases.on_invoke_tool(_Ctx(agent_id="agent-1"), args))
    )
    assert listed["success"] is True
    assert listed["next_cursor"] == signed


def test_a_typed_prefix_in_a_cursor_payload_key_is_refused():
    assert not ledger._safe_broker_reply({"next_cursor": _cursor('{"rtag1_zzz":"x"}')})
    assert not ledger._safe_broker_reply({"next_cursor": _cursor('{"after":{"rtag1_zzz":1}}')})
