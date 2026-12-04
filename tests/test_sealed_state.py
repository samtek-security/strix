# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
import asyncio
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from strix.core.agents import AgentCoordinator
from strix.core.sealed_state import protect_state, read_snapshot
from strix.core.sessions import _PooledConnectionSession, open_agent_session, replace_session_items
from strix.llm import redaction
from strix.report.coverage import read_agent_graph


if TYPE_CHECKING:
    from strix.core.protected_storage import ProtectedSessionStorage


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
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        assert await coordinator.send(
            "root", {"from": "user", "type": "chat", "id": "msg-1", "content": canary}
        )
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
        coordinator.set_snapshot_path(graph)
    with pytest.raises(ValueError):
        await coordinator.send("root", {"from": "user", "content": canary})
    assert graph.read_bytes() == before


async def test_graph_cannot_move_between_runs_even_when_key_is_shared(tmp_path):
    key = Sealer()
    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
    with protect_state(tmp_path, key, run_id="run-2"), pytest.raises(InvalidTag):
        read_snapshot(graph)
    with protect_state(tmp_path, key, run_id="run-2"), pytest.raises(InvalidTag):
        coordinator.set_snapshot_path(graph)


async def test_protected_state_refuses_plaintext_and_wrong_key(tmp_path):
    db = tmp_path / "agents.db"
    plain = open_agent_session("root", db)
    await plain.add_items([{"role": "user", "content": "prior"}])
    plain.close()
    with protect_state(tmp_path, Sealer(), run_id="run-1"), pytest.raises(ValueError):
        open_agent_session("root", db)
    db.unlink()
    key = Sealer()
    with protect_state(tmp_path, key, run_id="run-1"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "secret"}])
        session.close()
    with protect_state(tmp_path, Sealer(), run_id="run-1"), pytest.raises(InvalidTag):
        open_agent_session("root", db)
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT count(*) FROM agent_messages").fetchone()[0] == 1


async def test_interrupted_first_initialization_can_retry(tmp_path, monkeypatch):
    db = tmp_path / "agents.db"
    key = Sealer()
    link = os.link

    def interrupted(source, _destination):
        with sqlite3.connect(source) as conn:
            assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
            assert conn.execute("SELECT version FROM sealed_state").fetchone() == (2,)
        raise OSError("interrupted before publication")

    with protect_state(tmp_path, key, run_id="run-1"):
        monkeypatch.setattr(os, "link", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            open_agent_session("root", db)
        assert not db.exists()
        monkeypatch.setattr(os, "link", link)
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "private canary"}])
        session.close()
        resumed = open_agent_session("root", db)
        assert (await resumed.get_items())[0]["content"] == "private canary"
        resumed.close()
    assert b"private canary" not in db.read_bytes()


async def test_session_ciphertext_cannot_be_moved_to_another_row(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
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
            if _purpose.startswith("session-key-check:"):
                return super().seal(_purpose, _payload)
            raise RuntimeError("sealer unavailable")

    db = tmp_path / "agents.db"
    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, Failing(), run_id="run-1"):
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
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        session = open_agent_session("root", tmp_path / "agents.db")
        await session.add_items([{"role": "user", "content": "private"}])
    with (
        protect_state(tmp_path, Sealer(), run_id="run-1"),
        pytest.raises(ValueError, match="protection changed"),
    ):
        await session.add_items([{"role": "user", "content": "private again"}])
    session.close()


async def test_failed_session_write_keeps_sealed_mailbox(tmp_path):
    class BrokenSessionSealer(Sealer):
        def seal(self, purpose, payload):
            if purpose.startswith("agent-session:"):
                raise RuntimeError("session unavailable")
            return super().seal(purpose, payload)

    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, BrokenSessionSealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        await coordinator.send(
            "root", {"from": "user", "type": "chat", "id": "m1", "content": "try again"}
        )
        with pytest.raises(RuntimeError, match="session unavailable"):
            await coordinator.consume_pending("root")
        saved = json.loads(read_snapshot(graph))
        assert saved["mailboxes"]["root"][0]["content"] == "try again"
        assert saved["pending_counts"]["root"] == 1
        session.close()


async def test_failed_memory_session_write_rolls_back():
    class Failing(Sealer):
        def seal(self, _purpose, _payload):
            if _purpose.startswith("session-key-check:"):
                return super().seal(_purpose, _payload)
            raise RuntimeError("sealer unavailable")

    with protect_state(Path.cwd(), Failing(), run_id="run-1"):
        session = _PooledConnectionSession(session_id="root", db_path=":memory:")
        with pytest.raises(RuntimeError, match="sealer unavailable"):
            await session.add_items([{"role": "user", "content": "private"}])
        assert await session.get_items() == []
        assert await session.pop_item() is None
        assert await session.get_items() == []
        session.close()


async def test_empty_unsealed_database_with_deleted_history_is_refused(tmp_path):
    db = tmp_path / "agents.db"
    session = open_agent_session("root", db)
    await session.add_items([{"role": "user", "content": "old plaintext canary"}])
    session.close()
    with sqlite3.connect(db) as conn:
        conn.execute("PRAGMA secure_delete=OFF")
        conn.execute("DELETE FROM agent_messages")
    assert b"old plaintext canary" in db.read_bytes()
    with (
        protect_state(tmp_path, Sealer(), run_id="run-1"),
        pytest.raises(ValueError, match="unsealed database"),
    ):
        open_agent_session("root", db)


async def test_missing_database_marker_refuses_unprotected_open(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "private"}])
        session.close()
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE sealed_state")
    with pytest.raises(ValueError, match="database marker"):
        open_agent_session("root", db)
    assert b"private" not in db.read_bytes()


async def test_failed_replacement_preserves_protected_history(tmp_path):
    class Switching(Sealer):
        fail = False

        def seal(self, purpose, payload):
            if self.fail:
                raise RuntimeError("sealer unavailable")
            return super().seal(purpose, payload)

    key = Switching()
    with protect_state(tmp_path, key, run_id="run-1"):
        session = open_agent_session("root", tmp_path / "agents.db")
        await session.add_items([{"role": "user", "content": "original"}])
        key.fail = True
        with pytest.raises(RuntimeError, match="sealer unavailable"):
            await replace_session_items(session, [{"role": "user", "content": "replacement"}])
        assert (await session.get_items())[0]["content"] == "original"
        session.close()


async def test_protected_storage_contract(tmp_path):
    with protect_state(tmp_path, Sealer(), run_id="storage-contract"):
        session = _PooledConnectionSession(session_id="root", db_path=tmp_path / "agents.db")
        storage: ProtectedSessionStorage = session
        try:
            original = {"role": "user", "content": "original"}
            delivery = {"role": "user", "content": "delivery"}
            await storage.add_items([original])
            assert await storage.add_protected_messages([delivery], ["id-1"]) == [delivery]
            assert await storage.add_protected_messages([delivery], ["id-1"]) == []
            assert await storage.get_items(limit=1) == [delivery]
            assert await storage.pop_item() == delivery
            assert await storage.get_items() == [original]
            await storage.replace_protected_items([delivery])
            assert await storage.get_items() == [delivery]
            await storage.clear_session()
            assert await storage.pop_item() is None
        finally:
            session.close()


@pytest.mark.parametrize("bad", [None, "", 7])
async def test_invalid_delivery_ids_refuse_the_whole_batch(tmp_path, bad):
    with protect_state(tmp_path, Sealer(), run_id="storage-ids"):
        session = _PooledConnectionSession(session_id="root", db_path=tmp_path / "agents.db")
        try:
            batch = [{"role": "user", "content": "a"}, {"role": "user", "content": "b"}]
            with pytest.raises(ValueError, match="stable delivery ID"):
                await session.add_protected_messages(batch, ["ok", bad])  # type: ignore[arg-type]
            assert await session.get_items() == []
            with closing(sqlite3.connect(tmp_path / "agents.db")) as observer:
                count = observer.execute("SELECT count(*) FROM sealed_chat_delivery").fetchone()
            assert count == (0,)
        finally:
            session.close()


async def test_key_change_cannot_append_or_clear_history(tmp_path):
    key = Sealer()
    with protect_state(tmp_path, key, run_id="run-1"):
        session = open_agent_session("root", tmp_path / "agents.db")
        await session.add_items([{"role": "user", "content": "original"}])
        original_key = key.cipher
        key.cipher = AESGCM.generate_key(bit_length=256)
        with pytest.raises(InvalidTag):
            await session.add_items([{"role": "user", "content": "replacement"}])
        with pytest.raises(InvalidTag):
            await session.clear_session()
        key.cipher = original_key
        assert (await session.get_items()) == [{"role": "user", "content": "original"}]
        session.close()


async def test_failed_snapshot_does_not_wake_or_queue_message(tmp_path):
    class Switching(Sealer):
        fail = False

        def seal(self, purpose, payload):
            if self.fail and purpose.startswith("agent-graph:"):
                raise RuntimeError("snapshot unavailable")
            return super().seal(purpose, payload)

    key = Switching()
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(tmp_path / "agents.json")
        await coordinator.register("root", "agent", parent_id=None)
        runtime = coordinator.runtimes["root"]
        runtime.wake.clear()
        key.fail = True
        with pytest.raises(RuntimeError, match="snapshot unavailable"):
            await coordinator.send(
                "root", {"from": "user", "type": "chat", "id": "m1", "content": "x"}
            )
        assert runtime.mailbox == []
        assert not runtime.wake.is_set()
        assert coordinator.pending_counts["root"] == 0


async def test_inflight_mailbox_survives_concurrent_snapshot(tmp_path, monkeypatch):
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        graph = tmp_path / "agents.json"
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        await coordinator.send("root", {"from": "user", "type": "chat", "id": "m1", "content": "x"})
        started, release = asyncio.Event(), asyncio.Event()
        add = session.add_protected_messages

        async def delayed(items, ids):
            started.set()
            await release.wait()
            return await add(items, ids)

        monkeypatch.setattr(session, "add_protected_messages", delayed)
        delivery = asyncio.create_task(coordinator.consume_pending("root"))
        await started.wait()
        await coordinator.set_status("root", "running")
        saved = json.loads(read_snapshot(graph))
        assert saved["mailboxes"]["root"][0]["id"] == "m1"
        release.set()
        await delivery
        assert (await session.get_items())[0]["content"] == "x"
        session.close()


async def test_resume_instruction_queue_is_sealed_and_delivered(tmp_path):
    instruction = "exclude sk-ant-api03-LEAK0123456789abcdef.example"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        graph = tmp_path / "agents.json"
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        await coordinator.queue_resume_instruction("root", instruction)
        assert instruction.encode() not in graph.read_bytes()
        assert json.loads(read_snapshot(graph))["mailboxes"]["root"][0]["content"] == instruction
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        await coordinator.consume_pending("root", strict=True)
        assert (await session.get_items())[0]["content"] == instruction
        session.close()


async def test_sealed_resume_instruction_redacts_registered_secrets(tmp_path, monkeypatch):
    monkeypatch.setattr(redaction, "_literal_secrets", {"internal-secret-value"})
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        graph = tmp_path / "agents.json"
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        await coordinator.queue_resume_instruction("root", "exclude internal-secret-value")
        message = json.loads(read_snapshot(graph))["mailboxes"]["root"][0]
        assert message["content"] == "exclude [redacted]"


async def test_retry_after_session_commit_does_not_duplicate_chat(tmp_path):
    class Switching(Sealer):
        fail = False

        def seal(self, purpose, payload):
            if self.fail and purpose.startswith("agent-graph:"):
                raise RuntimeError("snapshot unavailable")
            return super().seal(purpose, payload)

    key = Switching()
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(tmp_path / "agents.json")
        await coordinator.register("root", "agent", parent_id=None)
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        await coordinator.send("root", {"from": "user", "type": "chat", "id": "m1", "content": "x"})
        key.fail = True
        with pytest.raises(RuntimeError, match="snapshot unavailable"):
            await coordinator.consume_pending("root")
        key.fail = False
        session.close()
        resumed = AgentCoordinator()
        graph = tmp_path / "agents.json"
        resumed.set_snapshot_path(graph)
        await resumed.restore(json.loads(read_snapshot(graph)))
        session = open_agent_session("root", tmp_path / "agents.db")
        await resumed.attach_runtime("root", session=session)
        await resumed.consume_pending("root")
        assert len(await session.get_items()) == 1
        session.close()


async def test_session_cannot_move_between_runs_with_shared_key(tmp_path):
    key = Sealer()
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, key, run_id="run-1"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "private"}])
        session.close()
    with protect_state(tmp_path, key, run_id="run-2"), pytest.raises(InvalidTag):
        open_agent_session("root", db)


async def test_retry_after_commit_does_not_duplicate_peer_message(tmp_path):
    key = Sealer()
    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, key, run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "agent", parent_id=None)
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        await coordinator.send("root", {"from": "peer", "content": "hello"})
        saved = json.loads(read_snapshot(graph))
        await coordinator.consume_pending("root")
        resumed = AgentCoordinator()
        resumed.set_snapshot_path(graph)
        await resumed.restore(saved)
        await resumed.attach_runtime("root", session=session)
        await resumed.consume_pending("root")
        assert len(await session.get_items()) == 1
        session.close()


async def test_protected_wait_timeout_delivers_auto_resume(tmp_path):
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(tmp_path / "agents.json")
        await coordinator.register("root", "agent", parent_id=None)
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        await coordinator.park_waiting("root", wait_kind="agents")
        generation = await coordinator.waiting_generation("root")

        assert await coordinator.expire_wait("root", generation, 3) == "resume"
        assert await coordinator.consume_pending("root") == (1, [])
        assert "Waiting timeout reached" in (await session.get_items())[0]["content"]
        session.close()


async def test_legacy_protected_mailbox_entry_is_refused(tmp_path):
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(tmp_path / "agents.json")
        await coordinator.register("root", "agent", parent_id=None)
        session = open_agent_session("root", tmp_path / "agents.db")
        await coordinator.attach_runtime("root", session=session)
        coordinator.runtimes["root"].mailbox.append({"from": "peer", "content": "old"})
        with pytest.raises(ValueError, match="delivery ID"):
            await coordinator.consume_pending("root")
        session.close()


async def test_session_row_cannot_move_between_runs_with_shared_key(tmp_path):
    key = Sealer()
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    with protect_state(first, key, run_id="run-1"):
        session = open_agent_session("root", first / "agents.db")
        await session.add_items([{"role": "user", "content": "one"}])
        session.close()
    with protect_state(second, key, run_id="run-2"):
        session = open_agent_session("root", second / "agents.db")
        await session.add_items([{"role": "user", "content": "two"}])
        with (
            sqlite3.connect(first / "agents.db") as src,
            sqlite3.connect(second / "agents.db") as dst,
        ):
            row = src.execute("SELECT message_data FROM agent_messages").fetchone()[0]
            dst.execute("UPDATE agent_messages SET message_data=?", (row,))
        with pytest.raises(InvalidTag):
            await session.get_items()
        session.close()


async def test_invalid_chat_id_is_rejected_at_enqueue(tmp_path):
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(tmp_path / "agents.json")
        await coordinator.register("root", "agent", parent_id=None)
        with pytest.raises(ValueError, match="requires an ID"):
            await coordinator.send("root", {"from": "user", "type": "chat", "content": "x"})
        assert not coordinator.runtimes["root"].mailbox


async def test_legacy_protected_database_requires_fresh_run(tmp_path):
    key = Sealer()
    db = tmp_path / "agents.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE sealed_state (version INTEGER NOT NULL, marker BLOB NOT NULL)")
        conn.execute("INSERT INTO sealed_state VALUES (1, ?)", (b"legacy",))
    with (
        protect_state(tmp_path, key, run_id="run-1"),
        pytest.raises(ValueError, match="legacy protected session requires a fresh run"),
    ):
        open_agent_session("root", db)


async def test_missing_both_protection_tables_still_refuses_sealed_history(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "private"}])
        session.close()
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE sealed_state")
        conn.execute("DROP TABLE sealed_chat_delivery")
    with pytest.raises(ValueError, match="database marker"):
        open_agent_session("root", db)


async def test_unprotected_session_uses_index_to_detect_sealed_history(tmp_path):
    db = tmp_path / "agents.db"
    session = open_agent_session("root", db)
    await session.add_items([{"role": "user", "content": "plaintext"}])
    session.close()
    with sqlite3.connect(db) as conn:
        plan = conn.execute(
            "EXPLAIN QUERY PLAN SELECT message_data FROM agent_messages "
            "WHERE instr(message_data, 'sealed-state-v1:') > 0"
        ).fetchall()
        assert any("agent_messages_sealed_prefix" in row[3] for row in plan)


async def test_mixed_restore_cannot_bypass_missing_protection_tables(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "private"}])
        session.close()
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE sealed_state")
        conn.execute("DROP TABLE sealed_chat_delivery")
        conn.execute("CREATE TABLE unsealed_session_format (version INTEGER NOT NULL)")
        conn.execute("INSERT INTO unsealed_session_format VALUES (1)")
    with pytest.raises(ValueError, match="database marker"):
        open_agent_session("root", db)


async def test_restored_startup_stop_keeps_followup_until_child_runs(tmp_path):
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        graph = tmp_path / "agents.json"
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "root", None)
        await coordinator.register("child", "child", "root")
        await coordinator.attach_runtime(
            "child", task=asyncio.current_task(), resumable=True, guard_stopped_start=True
        )
        await coordinator.request_stop("child")
        assert await coordinator.send("child", {"from": "root", "content": "Continue"})
        restored = AgentCoordinator()
        restored.set_snapshot_path(graph)
        await restored.restore(json.loads(read_snapshot(graph)))
        session = open_agent_session("child", tmp_path / "agents.db")
        await restored.attach_runtime("child", session=session)
        await restored.prepare_child_resume("child")
        assert await restored.consume_pending("child", strict=True) == (0, [])
        assert restored.pending_counts["child"] == 1
        await restored.attach_runtime("child", task=asyncio.current_task(), resumable=True)
        assert await restored.wait_for_message("child", timeout=0.1)
        assert await restored.start_cycle("child")
        assert await restored.consume_pending("child", strict=True) == (1, [])
        assert (await session.get_items())[-1]["content"].endswith("Continue")
        session.close()


async def test_stop_during_failed_protected_delivery_settles_and_preserves_mail(
    tmp_path, monkeypatch
):
    graph = tmp_path / "agents.json"
    with protect_state(tmp_path, Sealer(), run_id="run-1"):
        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(graph)
        await coordinator.register("root", "root", None)
        await coordinator.register("child", "child", "root")
        session = open_agent_session("child", tmp_path / "agents.db")
        await session.add_items([{"role": "assistant", "content": "evidence"}])
        await coordinator.attach_runtime(
            "child", session=session, resumable=True, guard_stopped_start=True
        )
        await coordinator.send("child", {"from": "root", "content": "queued"})

        async def fail_after_stop(*_args):
            await coordinator.request_stop("child")
            assert not await coordinator.join_stopped("child", timeout=0.01)
            raise OSError("write failed")

        monkeypatch.setattr(session, "add_protected_messages", fail_after_stop)
        with pytest.raises(OSError, match="write failed"):
            await coordinator.consume_pending("child")
        assert coordinator.statuses["child"] == "stopped"
        assert await coordinator.join_stopped("child", timeout=0.1)
        assert coordinator.runtimes["child"].mailbox[0]["content"] == "queued"
        assert (await session.get_items())[0]["content"] == "evidence"
        saved = json.loads(read_snapshot(graph))
        assert saved["statuses"]["child"] == "stopped"
        assert saved["mailbox_stop_cutoffs"]["child"] == 1
        assert saved["pending_counts"]["child"] == 1
        assert [m["content"] for m in saved["mailboxes"]["child"]] == ["queued"]
        session.close()


async def test_pop_that_fails_the_callers_check_keeps_the_record(tmp_path):
    canary = "operator question canary 55012"
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-pop"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": canary}])

        def refuse(item):
            assert item["content"] == canary
            raise ValueError("the caller's check refused the record")

        with pytest.raises(ValueError, match="refused the record"):
            await session.pop_item(validate=refuse)
        assert [item["content"] for item in await session.get_items()] == [canary]

        seen = []
        popped = await session.pop_item(validate=seen.append)
        assert popped["content"] == canary and seen == [popped]
        assert await session.get_items() == []
        assert await session.pop_item(validate=seen.append) is None
        assert len(seen) == 1
        session.close()


async def test_a_validated_pop_refuses_a_validator_that_returns_anything(tmp_path):
    canary = "operator question canary 77310"
    db = tmp_path / "agents.db"
    returned = []
    with protect_state(tmp_path, Sealer(), run_id="run-pop-async"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": canary}])

        async def check(_item):
            raise AssertionError("never awaited")

        def generator(_item):
            yield _item

        async def async_generator(_item):
            yield _item

        def keep(validator):
            def run(item):
                returned.append(validator(item))
                return returned[-1]

            return run

        for refused in (check, generator, async_generator, lambda _item: True):
            with pytest.raises(TypeError, match="synchronous"):
                await session.pop_item(validate=keep(refused))
            assert [item["content"] for item in await session.get_items()] == [canary]
        session.close()
    for result in returned:
        if hasattr(result, "close") and not hasattr(result, "aclose"):
            result.close()
    plain = open_agent_session("plain", tmp_path / "plain.db")
    await plain.add_items([{"role": "user", "content": canary}])
    with pytest.raises(ValueError, match="sealed session"):
        await plain.pop_item(validate=lambda _item: None)
    assert [item["content"] for item in await plain.get_items()] == [canary]
    plain.close()


async def test_a_refused_validator_result_is_left_as_the_caller_had_it(tmp_path):
    class Resource:
        closed = False

        def close(self):
            self.closed = True

    def started():
        yield 1
        yield 2

    running = started()
    next(running)
    resource = Resource()
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run-pop-resource"):
        session = open_agent_session("root", db)
        await session.add_items([{"role": "user", "content": "kept"}])
        for held in (resource, running):
            with pytest.raises(TypeError, match="synchronous"):
                await session.pop_item(validate=lambda _item, held=held: held)
        assert resource.closed is False
        assert next(running) == 2  # a started generator was not closed under its owner
        assert len(await session.get_items()) == 1
        session.close()
