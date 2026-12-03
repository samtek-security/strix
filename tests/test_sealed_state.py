# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
import asyncio
import json
import os
import sqlite3
from contextlib import closing, nullcontext
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from strix.core.agents import AgentCoordinator
from strix.core.sealed_state import protect_state, read_snapshot
from strix.core.sessions import _PooledConnectionSession, open_agent_session, replace_session_items
from strix.llm import redaction
from strix.llm.redaction import REDACTED
from strix.report.coverage import read_agent_graph


class Sealer:
    def __init__(self):
        self.cipher = AESGCM.generate_key(bit_length=256)

    def seal(self, purpose, payload):
        nonce = os.urandom(12)
        return nonce + AESGCM(self.cipher).encrypt(nonce, payload, purpose.encode())

    def open(self, purpose, payload):
        return AESGCM(self.cipher).decrypt(payload[:12], payload[12:], purpose.encode())


async def test_sealed_graph_and_session_preserve_history_and_refuse_reopen(tmp_path):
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
        with pytest.raises(ValueError, match="resume is disabled"):
            open_agent_session("root", db)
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
    with (
        protect_state(tmp_path, Sealer(), run_id="run-1"),
        pytest.raises(ValueError, match="resume is disabled"),
    ):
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
        with pytest.raises(ValueError, match="resume is disabled"):
            open_agent_session("root", db)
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
            if _purpose.startswith(("session-key-check:", "execution-tags:")):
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
            if _purpose.startswith(("session-key-check:", "execution-tags:")):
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
        pytest.raises(ValueError, match="resume is disabled"),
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
    with pytest.raises(ValueError, match="resume is disabled"):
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
        resumed = AgentCoordinator()
        graph = tmp_path / "agents.json"
        resumed.set_snapshot_path(graph)
        await resumed.restore(json.loads(read_snapshot(graph)))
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
    with (
        protect_state(tmp_path, key, run_id="run-2"),
        pytest.raises(ValueError, match="resume is disabled"),
    ):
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
        pytest.raises(ValueError, match="resume is disabled"),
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
    with pytest.raises(ValueError, match="resume is disabled"):
        open_agent_session("root", db)


async def test_retained_unsealed_session_refused_before_sqlite_open(tmp_path, monkeypatch):
    db = tmp_path / "agents.db"
    session = open_agent_session("root", db)
    await session.add_items([{"role": "user", "content": "plaintext"}])
    session.close()
    before = db.read_bytes()
    monkeypatch.setattr(sqlite3, "connect", lambda *_a, **_kw: pytest.fail("opened retained DB"))
    with pytest.raises(ValueError, match="resume is disabled"):
        open_agent_session("another-agent", db)
    assert db.read_bytes() == before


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
    with pytest.raises(ValueError, match="resume is disabled"):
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


@pytest.mark.asyncio
async def test_second_agent_cannot_recreate_missing_marker(tmp_path):
    db = tmp_path / "agents.db"
    with protect_state(tmp_path, Sealer(), run_id="run"):
        first = open_agent_session("first", db)
        try:
            digest = "ab" * 32
            await first.add_items(
                [
                    {
                        "role": "user",
                        "content": "X-Recon-Execution-Tag: legacy-sentinel",
                        "request_digest": digest,
                        "receipt_digest": digest,
                    }
                ]
            )
            item = (await first.get_items())[0]
            assert "legacy-sentinel" not in item["content"]
            assert item["request_digest"] == item["receipt_digest"] == digest
        finally:
            first.close()
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE sealed_state")
        before = db.read_bytes()
        with pytest.raises(ValueError, match="database marker"):
            open_agent_session("second", db)
        assert db.read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("sealed", [False, True])
async def test_nested_legacy_tag_in_stored_objects_and_json(tmp_path, sealed):

    payload = "ab" * 32
    nested = {"rows": [{"execution_tag": payload}, {"X-Recon-Execution-Tag": "legacy-sentinel"}]}
    encoded = json.dumps(nested).replace('": ', '"\n:\n')
    db = tmp_path / "agents.db"
    scope = protect_state(tmp_path, Sealer(), run_id="fresh") if sealed else nullcontext()
    with scope, closing(open_agent_session("first", db)) as session:
        await session.add_items(
            [
                {
                    "role": "user",
                    "content": encoded,
                    "metadata": nested,
                    "request_digest": payload,
                    "headers": f"X-Recon-Execution-Tag: {payload}",
                    "typed": f"rtag1_{payload}",
                }
            ]
        )
        (stored,) = await session.get_items()
    expected = {"rows": [{"execution_tag": REDACTED}, {"X-Recon-Execution-Tag": REDACTED}]}
    assert stored["metadata"] == json.loads(stored["content"]) == expected
    assert stored["headers"] == f"X-Recon-Execution-Tag: {REDACTED}"
    assert stored["typed"] == REDACTED
    assert stored["request_digest"] == (payload if sealed else REDACTED)
    if not sealed:
        with closing(sqlite3.connect(db)) as conn:
            dump = "\n".join(conn.iterdump())
        assert "legacy-sentinel" not in dump and payload not in dump


@pytest.mark.asyncio
@pytest.mark.parametrize("sealed", [False, True])
async def test_colliding_storage_keys_refuse_batch_without_changing_prior_history(tmp_path, sealed):

    scope = protect_state(tmp_path, Sealer(), run_id="fresh") if sealed else nullcontext()
    with scope, closing(open_agent_session("root", tmp_path / "agents.db")) as session:
        prior = {"role": "user", "content": r"[path] C:\users\demo"}
        await session.add_items([prior])
        collision = {"execution_tag=one": "first", "execution_tag=two": "second"}
        with pytest.raises(ValueError, match="overwrite"):
            await session.add_items([{"role": "user", "content": "next"}, collision])
        assert await session.get_items() == [prior]


@pytest.mark.asyncio
async def test_unsealed_json_number_uses_original_spelling_at_write(tmp_path):

    number = "1e" + "0" * 62
    with closing(open_agent_session("root", tmp_path / "agents.db")) as session:
        await session.add_items([{"role": "user", "content": '{"number":' + number + "}"}])
        (item,) = await session.get_items()
        assert json.loads(item["content"]) == {"number": "[redacted]"}


@pytest.mark.asyncio
async def test_reject_credential_shaped_sealed_ids_before_sqlite(tmp_path, monkeypatch):

    db = tmp_path / "agents.db"
    digest = "bc" * 32
    with protect_state(tmp_path, Sealer(), run_id="fresh"):
        with closing(open_agent_session("first", db)) as session:
            await session.add_items([{"role": "user", "content": "retained"}])
        before = db.read_bytes()
        with monkeypatch.context() as m:
            m.setattr(sqlite3, "connect", lambda *_a, **_k: pytest.fail("opened SQLite"))
            for bad in (digest, "rtag1_" + digest, digest.replace("b", r"\u0062")):
                with pytest.raises(ValueError, match="invalid session identifier"):
                    open_agent_session(bad, db)
        assert db.read_bytes() == before


@pytest.mark.asyncio
async def test_persisted_serialized_values_strictly_reparse(tmp_path):

    db = tmp_path / "agents.db"
    token = "ab" * 32
    fields = [
        '{"bad":',
        '{"x":1,"x":2}',
        '{"x":NaN}',
        '{"x":1e9999}',
        '{"execution\\u005ftag":"sentinel"}',
        '{"x":1e' + "0" * 62 + "}",
    ]
    with closing(open_agent_session("root", db)) as session:
        await session.add_items([{"role": "user", "content": f} for f in fields])
        await session.add_items(
            [{"role": "user", "content": "prefix " + token.replace("a", r"\u0061")}]
        )
    with closing(sqlite3.connect(db)) as conn:
        values = [
            json.loads(row[0])["content"]
            for row in conn.execute("SELECT message_data FROM agent_messages ORDER BY id")
        ]
    assert values[:4] == [json.dumps(REDACTED)] * 4

    def invalid(token):
        pytest.fail(f"nonstandard numeric constant {token}")

    assert [json.loads(v, parse_constant=invalid) for v in values[:-1]] == [
        REDACTED,
        REDACTED,
        REDACTED,
        REDACTED,
        {"execution_tag": REDACTED},
        {"x": REDACTED},
    ]
    assert values[-1] == REDACTED


async def test_prefixed_multiline_label_scrubbed_in_sealed_history(tmp_path):
    digest = "be" * 32
    with (
        protect_state(tmp_path, Sealer(), run_id="fresh"),
        closing(open_agent_session("root", tmp_path / "agents.db")) as session,
    ):
        await session.add_items(
            [
                {
                    "role": "user",
                    "content": 'failure: {"execution_tag":\n"' + digest + '"}',
                    "request_digest": digest,
                }
            ]
        )
        (item,) = await session.get_items()
    assert item["content"] == REDACTED
    assert item["request_digest"].encode("ascii") == digest.encode("ascii")
