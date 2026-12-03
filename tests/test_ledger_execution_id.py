"""reserve_execution_cases hands the agent each case's execution id (recon#2113)."""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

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
    monkeypatch.setattr(ledger, "_verified_sealed_session", AsyncMock(return_value=session))
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _ctx: client)
    monkeypatch.setattr(ledger, "_leases_path", tmp_path / "leases.json")
    args = {"revision_id": "rev-1", "revision_num": 1, "case_ids": case_ids, "objective": "verify"}
    out = asyncio.run(
        ledger.reserve_execution_cases.on_invoke_tool(_Ctx(agent_id="agent-1"), json.dumps(args))
    )
    return json.loads(out)


def test_credential_response_refused_for_entire_batch(monkeypatch, tmp_path):
    client = _Client({"c1": "ex-agent.v1-tc-0123456789abcdef"})
    out = _reserve(monkeypatch, tmp_path, client, ["c1", "c2"])
    assert out["success"] is False
    assert "leases" not in out
    assert "ab" * 32 not in json.dumps(out)
    assert not (tmp_path / "leases.json").exists()


def test_older_broker_without_credentials(monkeypatch, tmp_path):
    out = _reserve(monkeypatch, tmp_path, _Client({}), ["c1"])
    assert out["success"] is True
    assert "execution_tag" not in out["leases"][0]
