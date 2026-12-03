# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Lease issuance requires the actual agent session to be sealed."""

import json
import os
import sqlite3

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from strix.core.agents import AgentCoordinator
from strix.core.sealed_state import protect_state, seal_bytes
from strix.core.sessions import _purpose, open_agent_session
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
async def test_missing_legacy_registry_preserves_history(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        session = open_agent_session("agent-1", db)
        await session.add_items([{"role": "user", "content": "synthetic historical message"}])
        session.close()
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE sealed_execution_tags")
            history = conn.execute("SELECT * FROM agent_messages").fetchall()
        assert len(history) == 1
        with pytest.raises(ValueError, match="execution tag registry is missing"):
            open_agent_session("agent-1", db)
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT * FROM agent_messages").fetchall() == history
            assert conn.execute(
                "SELECT name FROM sqlite_schema WHERE name='sealed_execution_tags'"
            ).fetchone() is None


@pytest.mark.asyncio
async def test_registry_write_failure_withholds_tag(tmp_path, monkeypatch):
    client = Client()
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _: client)
    monkeypatch.setattr(redaction, "_execution_tags", set())
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        session = open_agent_session("agent-1", db)
        await coordinator.attach_runtime("agent-1", session=session)
        with sqlite3.connect(db) as conn:
            before = conn.execute("SELECT payload FROM sealed_execution_tags").fetchone()
            conn.execute(
                "CREATE TRIGGER refuse_update BEFORE UPDATE ON sealed_execution_tags "
                "BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END"
            )
        result = await reserve(Ctx(coordinator))
        assert client.calls == 1
        assert result["success"] is False
        assert "ab" * 32 not in json.dumps(result)
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT payload FROM sealed_execution_tags").fetchone() == before
        session.close()


@pytest.mark.asyncio
async def test_sealed_session_keeps_tag_encrypted_across_restart(tmp_path, monkeypatch):
    client = Client()
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _: client)
    monkeypatch.setattr(ledger, "_leases_path", tmp_path / "leases.json")
    monkeypatch.setattr(redaction, "_execution_tags", set())
    key = Sealer()
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        session = open_agent_session("agent-1", db)
        await coordinator.attach_runtime("agent-1", session=session)
        result = await reserve(Ctx(coordinator))
        assert client.calls == 1
        tag = result["leases"][0]["execution_tag"]
        assert redaction.redact_literals_only(tag) == redaction.REDACTED
        await session.add_items(
            [{"type": "function_call_output", "call_id": "c", "output": json.dumps(result)}]
        )
        session.close()
        assert tag.encode() not in db.read_bytes()
        redaction._execution_tags.clear()
        redaction._execution_registry_verified = False
        session = open_agent_session("agent-1", db)
        assert redaction.redact_literals_only(tag) == redaction.REDACTED
        assert tag in json.dumps(await session.get_items())
        session.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["missing", "invalid", "incomplete"])
async def test_bad_tag_registry_refuses_resume(tmp_path, monkeypatch, damage):
    client = Client()
    monkeypatch.setattr(ledger, "_get_agent_client", lambda _: client)
    monkeypatch.setattr(ledger, "_leases_path", tmp_path / "leases.json")
    monkeypatch.setattr(redaction, "_execution_tags", set())
    key = Sealer()
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        session = open_agent_session("agent-1", db)
        await coordinator.attach_runtime("agent-1", session=session)
        result = await reserve(Ctx(coordinator))
        await session.add_items(
            [{"type": "function_call_output", "call_id": "c", "output": json.dumps(result)}]
        )
        session.close()
        with sqlite3.connect(db) as conn:
            if damage == "missing":
                conn.execute("DELETE FROM sealed_execution_tags")
            elif damage == "invalid":
                conn.execute("UPDATE sealed_execution_tags SET payload=?", (b"invalid",))
            else:
                payload = seal_bytes(key, _purpose("execution-tags", "run-1"), b"[]")
                conn.execute("UPDATE sealed_execution_tags SET payload=?", (payload,))
        redaction._execution_tags.clear()
        redaction._execution_registry_verified = False
        with pytest.raises(ValueError):
            open_agent_session("agent-1", db)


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
