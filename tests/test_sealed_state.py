# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
import json
import os
import sqlite3
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from strix.core.agents import AgentCoordinator
from strix.core.sealed_state import protect_state, read_snapshot
from strix.core.sessions import _PooledConnectionSession, open_agent_session
from strix.report.coverage import read_agent_graph


class Sealer:
    def __init__(self):
        self.cipher = AESGCM.generate_key(bit_length=256)

    def seal(self, purpose, payload):
        nonce = os.urandom(12)
        return nonce + AESGCM(self.cipher).encrypt(nonce, payload, purpose.encode())

    def open(self, purpose, payload):
        return AESGCM(self.cipher).decrypt(payload[:12], payload[12:], purpose.encode())


async def test_sealed_graph_and_session_survive_restart(tmp_path):
    canary = "operator question canary 87491 token=fixture-value"
    key = Sealer()
    graph = tmp_path / "agents.json"
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, key):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        assert await coordinator.send("root", {"from": "user", "type": "chat", "content": canary})
        assert canary in read_snapshot(graph)
        restored = AgentCoordinator()
        await restored.restore(json.loads(read_snapshot(graph)))
        assert restored.runtimes["root"].mailbox[0]["content"] == canary
        session = open_agent_session("root", db)
        await coordinator.attach_runtime("root", session=session)
        count, items = await coordinator.consume_pending("root", include_items=True)
        assert count == 1 and items[0]["content"] == canary
        for stored in tmp_path.iterdir():
            if stored.is_file():
                assert canary.encode() not in stored.read_bytes()
        session.close()
        assert canary not in graph.read_text()
        assert canary.encode() not in db.read_bytes()
        resumed = open_agent_session("root", db)
        assert (await resumed.get_items())[0]["content"] == canary
        assert (await resumed.pop_item())["content"] == canary
        resumed.close()
    with pytest.raises(ValueError):
        read_snapshot(graph)
    with pytest.raises(ValueError):
        read_agent_graph(tmp_path)
    with pytest.raises(ValueError):
        open_agent_session("root", db)
    before = graph.read_bytes()
    with pytest.raises(ValueError):
        await coordinator.send("root", {"from": "user", "content": canary})
    assert graph.read_bytes() == before


async def test_protected_state_refuses_plaintext_and_wrong_key(tmp_path):
    db = tmp_path / "agents.db"
    plain = open_agent_session("root", db)
    await plain.add_items([{"role": "user", "content": "prior"}])
    plain.close()
    with protect_state(tmp_path, Sealer()), pytest.raises(ValueError):
        open_agent_session("root", db)
    db.unlink()
    key = Sealer()
    with protect_state(tmp_path, key):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "secret"}])
        session.close()
    with protect_state(tmp_path, Sealer()):
        session = open_agent_session("root", db)
        with pytest.raises(InvalidTag):
            await session.pop_item()
        session.close()
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM agent_messages").fetchone()[0] == 1


async def test_session_ciphertext_cannot_be_moved_to_another_row(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer()):
        session = open_agent_session("root", db)
        await session.add_items(
            [{"role": "user", "content": "one"}, {"role": "user", "content": "two"}]
        )
        with sqlite3.connect(db) as conn:
            first = conn.execute(
                "SELECT message_data FROM agent_messages ORDER BY id LIMIT 1"
            ).fetchone()[0]
            conn.execute(
                "UPDATE agent_messages SET message_data=? "
                "WHERE id=(SELECT max(id) FROM agent_messages)",
                (first,),
            )
        with pytest.raises(InvalidTag):
            await session.get_items()
        with pytest.raises(InvalidTag):
            await session.pop_item()
        session.close()
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM agent_messages").fetchone()[0] == 2


async def test_sealer_failure_does_not_store_partial_plaintext(tmp_path):
    class Failing(Sealer):
        def seal(self, _purpose, _payload):
            raise RuntimeError("sealer unavailable")

    db = tmp_path / "agents.db"
    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, Failing()):
        session = open_agent_session("root", db)
        with pytest.raises(RuntimeError, match="sealer unavailable"):
            await session.add_items([{"role": "user", "content": "private canary"}])
        session.close()
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        with pytest.raises(RuntimeError, match="sealer unavailable"):
            await coordinator.register("root", "agent", parent_id=None, task="private canary")
    assert not graph.exists()
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM agent_messages").fetchone()[0] == 0
    for stored in tmp_path.iterdir():
        if stored.is_file():
            assert b"private canary" not in stored.read_bytes()


async def test_open_session_cannot_switch_providers(tmp_path):
    with protect_state(tmp_path, Sealer()):
        session = open_agent_session("root", tmp_path / "agents.db")
        await session.add_items([{"role": "user", "content": "private"}])
    with protect_state(tmp_path, Sealer()), pytest.raises(ValueError, match="protection changed"):
        await session.add_items([{"role": "user", "content": "private again"}])
    session.close()


async def test_failed_session_write_keeps_sealed_mailbox(tmp_path):
    class BrokenSession:
        async def add_items(self, _items):
            raise RuntimeError("session unavailable")

    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, Sealer()):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        await coordinator.attach_runtime("root", session=BrokenSession())
        await coordinator.send("root", {"from": "user", "type": "chat", "content": "try again"})
        with pytest.raises(RuntimeError, match="session unavailable"):
            await coordinator.consume_pending("root")
        saved = json.loads(read_snapshot(graph))
        assert saved["mailboxes"]["root"][0]["content"] == "try again"
        assert saved["pending_counts"]["root"] == 1


async def test_failed_memory_session_write_rolls_back():
    class Failing(Sealer):
        def seal(self, _purpose, _payload):
            raise RuntimeError("sealer unavailable")

    with protect_state(Path.cwd(), Failing()):
        session = _PooledConnectionSession(session_id="root", db_path=":memory:")
        with pytest.raises(RuntimeError, match="sealer unavailable"):
            await session.add_items([{"role": "user", "content": "private"}])
        assert await session.get_items() == []
        assert await session.pop_item() is None
        assert await session.get_items() == []
        session.close()
