"""A held reservation must never reach the broker, regardless of its response format."""

import asyncio
import json
from unittest.mock import Mock

from strix.tools.ledger import tools as ledger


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
        return {"leases": leases, "execution_tag": "ab" * 32}

    client.reserve.side_effect = unsupported_response
    lookup = Mock(return_value=client)
    monkeypatch.setattr(ledger, "_get_agent_client", lookup)
    case_ids = ["c1", "c2"]
    monkeypatch.setattr(ledger, "_leases_path", tmp_path / "leases.json")
    args = {"revision_id": "rev-1", "revision_num": 1, "case_ids": case_ids, "objective": "verify"}
    out = asyncio.run(
        ledger.reserve_execution_cases.on_invoke_tool(_Ctx(agent_id="agent-1"), json.dumps(args))
    )
    lookup.assert_not_called()
    client.reserve.assert_not_called()
    assert not client.mock_calls
    assert leases == []
    result = json.loads(out)
    assert result["success"] is False
    assert "leases" not in result
    assert not (tmp_path / "leases.json").exists()
