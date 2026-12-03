"""reserve_execution_cases hands the agent each case's execution id (recon#2113)."""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

from strix.llm import redaction
from strix.tools.ledger import tools as ledger


class _Ctx:
    tool_name = ""
    run_config = None

    def __init__(self, **inner):
        self.context = inner


class _Client:
    def __init__(self, execution_ids):
        self.execution_ids = execution_ids

    def reserve(self, _revision_id, _revision_num, case_ids, **_kwargs):
        cases = []
        for cid in case_ids:
            entry = {
                "case": {"case_id": cid},
                "lease": {"generation": 1, "acquired_at": "2026-12-02T00:00:00Z"},
            }
            if cid in self.execution_ids:
                entry["execution_id"] = self.execution_ids[cid]
                entry["execution_tag"] = "ab" * 32
            cases.append(entry)
        return {"cases": cases}


def _reserve(monkeypatch, tmp_path, client, case_ids):
    session = MagicMock()
    session.register_execution_tags.side_effect = lambda tags: [
        redaction.register_execution_tag(tag) for tag in tags
    ]
    monkeypatch.setattr(ledger, "_verified_sealed_session", AsyncMock(return_value=session))
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _ctx: client)
    monkeypatch.setattr(ledger, "_leases_path", tmp_path / "leases.json")
    args = {"revision_id": "rev-1", "revision_num": 1, "case_ids": case_ids, "objective": "verify"}
    out = asyncio.run(
        ledger.reserve_execution_cases.on_invoke_tool(_Ctx(agent_id="agent-1"), json.dumps(args))
    )
    return json.loads(out)


def test_each_lease_carries_the_case_execution_id_the_broker_sent(monkeypatch, tmp_path):
    monkeypatch.setattr(redaction, "_execution_tags", set())
    client = _Client({"c1": "ex-agent.v1-tc-0123456789abcdef"})
    out = _reserve(monkeypatch, tmp_path, client, ["c1", "c2"])
    by_case = {lease["case_id"]: lease for lease in out["leases"]}
    assert by_case["c1"]["execution_id"] == "ex-agent.v1-tc-0123456789abcdef"
    assert by_case["c1"]["execution_tag"] == "ab" * 32
    assert "ab" * 32 in redaction._execution_tags
    # An older broker sends none, and the lease then carries none.
    assert "execution_id" not in by_case["c2"]
    assert "execution_tag" not in by_case["c2"]


def test_the_agent_is_told_to_stamp_only_the_request_that_settles_the_case():
    doc = ledger.reserve_execution_cases.description
    assert "X-Recon-Execution-ID" in doc
    assert "X-Recon-Execution-Tag" in doc
    assert "exactly ONE request" in doc
    assert "Never send either on any other request" in doc
