# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Lease issuance requires the actual agent session to be sealed."""

import hashlib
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
        assert client.calls == 0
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
async def test_fresh_unsealed_write_without_registered_tag(tmp_path):
    tag = "rtag1_4c00c1c02ba71ba466ecae7493fd7aaf549fb1ef773f59c6346986d3ed10a0ca"
    digest = hashlib.sha256(b"offline request").hexdigest()
    near = tag[:-1]
    db = tmp_path / "agents.db"
    with pytest.raises(ValueError, match="invalid session identifier"):
        open_agent_session(tag, db)
    session = open_agent_session("agent-1", db)
    try:
        item = {"role": "user", "content": f"tag={tag} near={near}", "request_digest": digest}
        await session.add_items([item])
        with sqlite3.connect(db) as conn:
            rows = conn.execute("SELECT message_data FROM agent_messages").fetchall()
            assert tag not in "\n".join(conn.iterdump())
        assert len(rows) == 1
        stored = json.loads(rows[0][0])
        assert stored["content"] == f"tag={redaction.REDACTED} near={near}"
        assert stored["request_digest"] == redaction.REDACTED
        assert digest not in rows[0][0]
    finally:
        session.close()


@pytest.mark.asyncio
async def test_fresh_sealed_request_digest_survives(tmp_path):
    digest = hashlib.sha256(b"synthetic request").hexdigest().encode("ascii")
    receipt = hashlib.sha256(b"synthetic receipt").hexdigest().encode("ascii")
    payload = json.dumps({"request_digest": digest.decode(), "receipt_digest": receipt.decode()})
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="fresh"):
        session = open_agent_session("agent-1", db)
        try:
            await session.add_items([{"role": "user", "content": payload}])
            restored = json.loads((await session.get_items())[0]["content"])
            assert restored["request_digest"].encode("ascii") == digest
            assert restored["receipt_digest"].encode("ascii") == receipt
            with sqlite3.connect(db) as conn:
                raw, = conn.execute("SELECT message_data FROM agent_messages").fetchone()
            assert digest not in raw.encode()
            assert receipt not in raw.encode()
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
    report = tmp_path / "run.json"
    report.write_bytes(b"synthetic retained report")
    monkeypatch.setattr(sqlite3, "connect", lambda *_a, **_k: pytest.fail("opened retained DB"))
    with pytest.raises(ValueError, match="session resume is disabled"):
        await runner.run_strix_scan(scan_config={}, scan_id="existing", image="unused")
    assert list(state.iterdir()) == [db]
    assert db.read_bytes() == b"synthetic retained history"
    assert report.read_bytes() == b"synthetic retained report"


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_orphaned_sidecar_blocks_fresh_sealed_open(tmp_path, suffix):
    db = tmp_path / "agents.db"
    sidecar = tmp_path / (db.name + suffix)
    sidecar.write_bytes(b"prior state")
    with protect_state(tmp_path, Sealer(), run_id="fresh"), pytest.raises(ValueError, match="resume"):
        open_agent_session("root", db)
    assert not db.exists()
    assert sidecar.read_bytes() == b"prior state"


@pytest.mark.asyncio
async def test_fresh_sealed_tag_write_and_failed_update_preserve_ciphertext(tmp_path):
    db = tmp_path / "agents.db"
    digest = hashlib.sha256(b"offline request").hexdigest()
    tag = "rtag1_" + digest
    item = {"role": "user", "content": f"proof {tag}", "request_digest": digest}
    with protect_state(tmp_path, Sealer(), run_id="fresh"):
        session = open_agent_session("root", db)
        try:
            await session.add_items([item])
            stored, = await session.get_items()
            assert stored["content"] == f"proof {redaction.REDACTED}"
            assert stored["request_digest"] == digest
            with sqlite3.connect(db) as conn:
                before = conn.execute("SELECT id, message_data FROM agent_messages").fetchall()
                assert len(before) == 1
                assert "sealed" in json.loads(before[0][1])
                assert digest not in before[0][1]
                conn.execute("CREATE TRIGGER deny_update BEFORE UPDATE ON agent_messages "
                             "BEGIN SELECT RAISE(ABORT, 'synthetic update failure'); END")
            with pytest.raises(sqlite3.IntegrityError, match="synthetic update failure") as exc:
                await session.add_items([item])
            assert tag not in str(exc.value)
        finally:
            session.close()
    with protect_state(tmp_path, Sealer(), run_id="fresh"), pytest.raises(ValueError, match="resume"):
        open_agent_session("root", db)
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT id, message_data FROM agent_messages").fetchall() == before


async def test_missing_marker_cannot_be_recreated_by_another_agent(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="fresh"):
        root = open_agent_session("root", db)
        root.close()
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE sealed_state")
        with pytest.raises(ValueError, match="database marker"):
            open_agent_session("second", db)
        with sqlite3.connect(db) as conn:
            assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='sealed_state'").fetchall()


@pytest.mark.asyncio
async def test_serialized_tags_at_log_and_sqlite_sinks(tmp_path):
    import logging

    tag = "ad" * 32
    escaped = tag.replace("a", r"\u0061")
    payload = '{"inner":{"execution\\u005ftag":"synthetic named secret"},"text":"' + escaped + '","bare":"' + tag + '"}'
    path = tmp_path / "diagnostic.log"
    with path.open("w") as stream:
        handler = logging.StreamHandler(stream)
        handler.addFilter(redaction.RedactingFilter())
        handler.handle(logging.makeLogRecord({"msg": payload}))
    session = open_agent_session("root", tmp_path / "agents.db")
    try:
        await session.add_items([{"role": "user", "content": payload}])
        with sqlite3.connect(tmp_path / "agents.db") as db:
            raw, = db.execute("SELECT message_data FROM agent_messages").fetchone()
        for serialized in (path.read_text(), json.loads(raw)["content"]):
            assert json.loads(serialized) == {
                "inner": {"execution_tag": redaction.REDACTED},
                "text": redaction.REDACTED, "bare": redaction.REDACTED,
            }
    finally:
        session.close()


def test_unsafe_sealed_session_id_refused_before_db_creation(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="fresh"), pytest.raises(ValueError, match="identifier"):
        open_agent_session("ab" * 32, db)
    assert not db.exists()
