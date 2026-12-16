"""The receipt id a verdict finalizes with is the one a clean check verdict can cite."""

import asyncio
import json
import re
from unittest.mock import Mock

import pytest

from strix.tools.ledger import tools as ledger


# The engine's check ledger accepts a clean verdict's provenance only in this form.
CITABLE_RECEIPT = re.compile(r"receipt-[A-Za-z0-9_-]{1,120}")
VERDICT = {
    "case_id": "c1",
    "lease_id": "l1",
    "generation": 1,
    "outcome": "verdict",
    "verdict": "passed",
    "digest": "fixture",
    "revision_id": "rev-1",
    "revision_num": 1,
}


class _Ctx:
    tool_name = ""
    run_config = None

    def __init__(self, **inner):
        self.context = inner


def _finalize(monkeypatch, **extra):
    client = Mock()
    client.finalize.side_effect = lambda *_a, **kw: {
        "receipt": {
            "id": kw["receipt_id"],
            "generation": kw["generation"],
            "outcome": kw["outcome"],
        },
        "duplicate": False,
    }
    monkeypatch.setattr(ledger, "_get_agent_client", Mock(return_value=client))
    monkeypatch.setattr(ledger, "_persist_leases", Mock())
    args = json.dumps(VERDICT | extra)
    out = json.loads(
        asyncio.run(ledger.record_execution_verdict.on_invoke_tool(_Ctx(agent_id="a1"), args))
    )
    assert out["success"] is True
    assert client.finalize.call_count == 1
    return out, client.finalize.call_args.kwargs


def test_minted_receipt_id_is_citable_and_is_what_finalize_received(monkeypatch):
    out, sent = _finalize(monkeypatch)
    assert CITABLE_RECEIPT.fullmatch(out["receipt_id"])
    assert len(out["receipt_id"]) <= 128
    assert sent["receipt_id"] == out["receipt_id"]


def test_each_verdict_mints_its_own_receipt_id(monkeypatch):
    first, _ = _finalize(monkeypatch)
    second, _ = _finalize(monkeypatch)
    assert first["receipt_id"] != second["receipt_id"]


@pytest.mark.parametrize("given", ["receipt-prior-attempt", "R-ORIG"])
def test_a_retry_keeps_the_receipt_id_it_was_given(monkeypatch, given):
    out, sent = _finalize(monkeypatch, receipt_id=given, idempotency_key="ik-prior")
    assert sent["receipt_id"] == given
    assert out["receipt_id"] == given
