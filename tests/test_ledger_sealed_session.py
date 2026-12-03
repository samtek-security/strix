# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Lease issuance requires the actual agent session to be sealed."""

import json
import os
import sqlite3

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from strix.core.agents import AgentCoordinator
from strix.core.sealed_state import protect_state
from strix.core.sessions import open_agent_session
from strix.llm import redaction
from strix.tools.ledger import tools as ledger


class Sealer:
    def __init__(self):
        self.key = AESGCM.generate_key(bit_length=256)

    def seal(self, purpose, payload):
        nonce = os.urandom(12)
        return nonce + AESGCM(self.key).encrypt(nonce, payload, purpose.encode())

    def open(self, purpose, payload):
        return AESGCM(self.key).decrypt(payload[:12], payload[12:], purpose.encode())


class Ctx:
    tool_name = ""
    run_config = None

    def __init__(self, coordinator):
        self.context = {"coordinator": coordinator, "agent_id": "agent-1", "sealed": True}


class Client:
    def __init__(self):
        self.calls = 0

    def reserve(self, *_args, **_kwargs):
        self.calls += 1
        return {
            "cases": [
                {
                    "case": {"case_id": "c1"},
                    "lease": {"generation": 1},
                    "execution_id": "ex-agent.v1-tc-0123456789abcdef",
                    "execution_tag": "ab" * 32,
                }
            ]
        }


async def reserve(ctx):
    args = {"revision_id": "rev", "revision_num": 1, "case_ids": ["c1"], "objective": "verify"}
    return json.loads(await ledger.reserve_execution_cases.on_invoke_tool(ctx, json.dumps(args)))


@pytest.mark.asyncio
async def test_unsealed_session_refuses_before_broker_and_writes_no_tag(tmp_path, monkeypatch):
    client = Client()
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _: client)
    coordinator = AgentCoordinator()
    session = open_agent_session("agent-1", tmp_path / "agents.db")
    await coordinator.attach_runtime("agent-1", session=session)
    result = await reserve(Ctx(coordinator))
    assert result["success"] is False
    assert client.calls == 0
    assert ("ab" * 32).encode() not in (tmp_path / "agents.db").read_bytes()
    session.close()


@pytest.mark.asyncio
async def test_sealed_reopen_preserves_history_and_withholds_tag(tmp_path, monkeypatch):
    client = Client()
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _: client)
    db = tmp_path / "agents.db"
    key = Sealer()
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        session = open_agent_session("agent-1", db)
        await coordinator.attach_runtime("agent-1", session=session)
        result = await reserve(Ctx(coordinator))
        assert client.calls == 1
        assert result["success"] is False
        assert "ab" * 32 not in json.dumps(result)
        await session.add_items([{"role": "user", "content": "synthetic history"}])
        session.close()
        before = db.read_bytes()
        with pytest.raises(ValueError, match="resume is disabled"):
            open_agent_session("agent-1", db)
        assert db.read_bytes() == before
    with protect_state(tmp_path, key, run_id="run-1"):
        with pytest.raises(ValueError, match="resume is disabled"):
            open_agent_session("another-agent", db)
    assert db.read_bytes() == before


@pytest.mark.asyncio
async def test_fresh_unsealed_write_without_registered_tag(tmp_path, monkeypatch):
    monkeypatch.setattr(redaction, "_execution_tags", set())
    tag = "ab" * 32
    near = tag[:-1]
    db = tmp_path / "agents.db"
    session = open_agent_session("agent-1", db)
    try:
        await session.add_items([{"role": "user", "content": f"tag={tag} near={near}"}])
        with sqlite3.connect(db) as conn:
            raw, = conn.execute("SELECT message_data FROM agent_messages").fetchone()
        assert tag not in raw
        assert json.loads(raw)["content"] == f"tag={redaction.REDACTED} near={near}"
    finally:
        session.close()


@pytest.mark.asyncio
async def test_fresh_sealed_request_digest_survives(tmp_path):
    digest = "dc" * 32
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="fresh"):
        session = open_agent_session("agent-1", db)
        try:
            await session.add_items([{"role": "user", "content": json.dumps({"request_digest": digest})}])
            assert json.loads((await session.get_items())[0]["content"])["request_digest"] == digest
            with sqlite3.connect(db) as conn:
                raw, = conn.execute("SELECT message_data FROM agent_messages").fetchone()
            assert digest not in raw
        finally:
            session.close()


@pytest.mark.asyncio
async def test_runner_refuses_existing_state_before_reading_or_logging(tmp_path, monkeypatch):
    from strix.core import runner

    monkeypatch.setattr(runner, "run_dir_for", lambda _: tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _: pytest.fail("opened log"))
    state = tmp_path / ".state"
    state.mkdir()
    db = state / "agents.db"
    db.write_bytes(b"synthetic retained history")
    with pytest.raises(ValueError, match="session resume is disabled"):
        await runner.run_strix_scan(scan_config={}, scan_id="existing", image="unused")
    assert list(state.iterdir()) == [db]
    assert db.read_bytes() == b"synthetic retained history"
