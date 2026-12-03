# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""SDK session helpers for Recon agents."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sqlite3
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from weakref import WeakKeyDictionary

from agents.items import ItemHelpers
from agents.memory import SQLiteSession
from agents.memory.session_settings import resolve_session_limit

from strix.core.sealed_state import StateSealer, binding_for, is_sealed, open_bytes, seal_bytes
from strix.llm import redaction


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from agents.items import TResponseInputItem
    from agents.memory import Session


logger = logging.getLogger(__name__)

# Tools whose call arguments or output reflect the target or an external
# system verbatim: the exploitation workflow's Level-3 live-request proof, raw
# HTTP captures from the proxy, fetched web pages/search results, and
# arbitrary MCP results. A call to one of these never goes through
# shape-based redaction, whatever it contains - a target's own leaked
# credential is the finding, not noise to scrub, and shape-based matching
# can't tell "Recon's own token" from "a target's token" when both happen to
# be a JWT or a Bearer string. It still gets Recon's exact registered
# literals scrubbed (redact_literals_in_structure): that match has no such
# ambiguity, so there is nothing to weigh against leaving a genuine Recon
# credential on disk. Scoped at the whole-call granularity (not per-field)
# since splitting a single call's arguments into redact/don't-redact halves
# is itself a correctness risk this isn't worth taking for the few
# surrounding fields (title/description context) it would spare.
#
# stop_agent belongs here too: its output can carry a stopped agent's own
# evidence verbatim (strix.tools.agents_graph.tools._session_items_payload),
# which can itself be the output of one of these tools - shape-redacting the
# stopper's copy would scrub the exact credential the stop was meant to save.
_UNREDACTED_TOOL_NAMES = frozenset(
    {
        "view_request",
        "repeat_request",
        "list_requests",
        "list_sitemap",
        "view_sitemap_entry",
        "call_mcp",
        "promote_finding",
        "exec_command",
        "write_stdin",
        "web_search",
        "web_get_contents",
        "stop_agent",
    }
)


_BARE_BROKER_TAG = re.compile(r"(?<![0-9A-Fa-f])[0-9a-f]{64}(?![0-9A-Fa-f])")


def _scrub_unsealed_item(value: Any) -> Any:
    if isinstance(value, str):
        return _BARE_BROKER_TAG.sub(redaction.REDACTED, value)
    if isinstance(value, list):
        return [_scrub_unsealed_item(child) for child in value]
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            safe_key = _scrub_unsealed_item(key)
            if safe_key in result:
                raise ValueError("credential redaction would overwrite a session field")
            result[safe_key] = _scrub_unsealed_item(child)
        return result
    return value


def _purpose(kind: str, *parts: object) -> str:
    return kind + ":" + json.dumps(parts, ensure_ascii=True, separators=(",", ":"))


def verify_protected_session_marker(
    conn: sqlite3.Connection, sealer: StateSealer, run_id: str
) -> None:
    row = conn.execute("SELECT version, marker FROM sealed_state").fetchone()
    if row is not None and row[0] == 1:
        raise ValueError("legacy protected session requires a fresh run")
    if row is None or row[0] != 2:
        raise ValueError("invalid protected session key marker")
    if open_bytes(sealer, _purpose("session-key-check", run_id), row[1]) != b"protected-session-v2":
        raise ValueError("invalid protected session key marker")


def _create_execution_tag_registry(
    conn: sqlite3.Connection, sealer: StateSealer, run_id: str
) -> None:
    conn.execute(
        "CREATE TABLE sealed_execution_tags "
        "(id INTEGER PRIMARY KEY CHECK (id=1), payload BLOB NOT NULL)"
    )
    payload = seal_bytes(sealer, _purpose("execution-tags", run_id), b"[]")
    conn.execute("INSERT INTO sealed_execution_tags VALUES (1, ?)", (payload,))


def _read_execution_tag_registry(
    conn: sqlite3.Connection, sealer: StateSealer, run_id: str
) -> list[str]:
    row = conn.execute("SELECT payload FROM sealed_execution_tags WHERE id=1").fetchone()
    if row is None:
        raise ValueError("execution tag registry is missing")
    tags = json.loads(open_bytes(sealer, _purpose("execution-tags", run_id), row[0]))
    if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
        raise ValueError("invalid execution tag registry")
    if len(tags) != len(set(tags)):
        raise ValueError("invalid execution tag registry")
    return tags


def _session_execution_tags(value: Any, depth: int = 0) -> set[str]:
    if depth > 64:
        raise ValueError("session history is too deeply nested")
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return set()
        if isinstance(value, str):
            return set()
    if isinstance(value, dict):
        tags: set[str] = set()
        for key, item in value.items():
            if key in {"execution_tag", "execution-tag", "x-recon-execution-tag"}:
                if not isinstance(item, str):
                    raise ValueError("invalid execution tag in session")
                tags.add(item)
            else:
                tags.update(_session_execution_tags(item, depth + 1))
        return tags
    if isinstance(value, list):
        return set().union(*(_session_execution_tags(item, depth + 1) for item in value))
    return set()


def _verify_protected_db(path: Path, sealer: StateSealer, run_id: str) -> None:
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        marked = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sealed_state'"
        ).fetchone()
        if marked is None:
            raise ValueError("protected session cannot reuse an unsealed database") from None
        verify_protected_session_marker(conn, sealer, run_id)
        registry = conn.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='sealed_execution_tags'"
        ).fetchone()
        if registry is None:
            raise ValueError("execution tag registry is missing")


def _prepare_protected_db(path: Path, sealer: StateSealer, run_id: str) -> None:
    if path.exists():
        _verify_protected_db(path, sealer, run_id)
        return

    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    os.close(fd)
    try:
        with closing(sqlite3.connect(temporary)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            marker = seal_bytes(
                sealer, _purpose("session-key-check", run_id), b"protected-session-v2"
            )
            with conn:
                conn.execute(
                    "CREATE TABLE sealed_state (version INTEGER NOT NULL, marker BLOB NOT NULL)"
                )
                conn.execute("INSERT INTO sealed_state VALUES (2, ?)", (marker,))
                _create_execution_tag_registry(conn, sealer, run_id)
        try:
            os.link(temporary, path)
        except FileExistsError:
            _verify_protected_db(path, sealer, run_id)
    finally:
        Path(temporary).unlink()


class _PooledConnectionSession(SQLiteSession):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        db_path = kwargs.get("db_path", args[1] if len(args) > 1 else ":memory:")
        self._bound_binding = binding_for(Path(db_path))
        self._bound_sealer = self._bound_binding[0] if self._bound_binding else None
        self._run_id = self._bound_binding[1] if self._bound_binding else ""
        if self._bound_sealer is not None and str(db_path) != ":memory:":
            _prepare_protected_db(Path(db_path), self._bound_sealer, self._run_id)
        super().__init__(*args, **kwargs)
        try:
            self._init_protection()
        except Exception:
            self.close()
            raise

    def _init_protection(self) -> None:
        with self._locked_connection() as conn:
            marked = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sealed_state'"
                ).fetchone()
                is not None
            )
            sealer = self._bound_sealer
            if marked and sealer is None:
                raise ValueError("sealed session requires a sealer")
            if not marked and sealer is None:
                _refuse_sealed_history(conn)
            if sealer is not None and not marked:
                marker = seal_bytes(
                    sealer, _purpose("session-key-check", self._run_id), b"protected-session-v2"
                )
                conn.execute(
                    "CREATE TABLE sealed_state (version INTEGER NOT NULL, marker BLOB NOT NULL)"
                )
                conn.execute("INSERT INTO sealed_state VALUES (2, ?)", (marker,))
                _create_execution_tag_registry(conn, sealer, self._run_id)
                conn.commit()
            elif sealer is not None:
                verify_protected_session_marker(conn, sealer, self._run_id)
            if sealer is not None:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS sealed_chat_delivery "
                    "(session_id TEXT NOT NULL, message_hash TEXT NOT NULL, marker BLOB NOT NULL, "
                    "PRIMARY KEY (session_id, message_hash))"
                )
                conn.commit()
            else:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS chat_delivery "
                    "(session_id TEXT NOT NULL, message_hash TEXT NOT NULL, "
                    "PRIMARY KEY (session_id, message_hash))"
                )
                conn.commit()

        if self._bound_sealer is not None:
            self._restore_execution_tags()

    def _restore_execution_tags(self) -> None:
        sealer = self._session_sealer()
        if sealer is None:
            raise ValueError("execution tag registry requires a sealed session")
        with self._locked_connection() as conn:
            verify_protected_session_marker(conn, sealer, self._run_id)
            tags = set(_read_execution_tag_registry(conn, sealer, self._run_id))
            rows = conn.execute(
                "SELECT id, session_id, message_data FROM agent_messages"
            ).fetchall()
            for row_id, session_id, raw in rows:
                item = _open_session_item(sealer, self._run_id, session_id, row_id, raw)
                if not _session_execution_tags(item).issubset(tags):
                    raise ValueError("execution tag registry is incomplete")
            for tag in tags:
                redaction.register_execution_tag(tag)
            redaction.mark_execution_registry_verified()

    def register_execution_tags(self, tags: list[str]) -> None:
        sealer = self._session_sealer()
        if sealer is None:
            raise ValueError("execution tags require a sealed session")
        with self._locked_connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                verify_protected_session_marker(conn, sealer, self._run_id)
                known = _read_execution_tag_registry(conn, sealer, self._run_id)
                for tag in tags:
                    redaction.register_execution_tag(tag)
                value = seal_bytes(
                    sealer,
                    _purpose("execution-tags", self._run_id),
                    json.dumps(sorted(set(known) | set(tags))).encode(),
                )
                conn.execute("UPDATE sealed_execution_tags SET payload=? WHERE id=1", (value,))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def _session_sealer(self) -> StateSealer | None:
        binding = binding_for(Path(self.db_path))
        sealer = binding[0] if binding else None
        if self._bound_binding != binding:
            raise ValueError("session protection changed while open")
        return sealer

    @contextmanager
    def _locked_connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise RuntimeError("SQLiteSession is closed")
            if self._is_memory_db:
                yield self._shared_connection
                return
            connection = sqlite3.connect(str(self.db_path), check_same_thread=False)
            try:
                yield connection
            finally:
                connection.close()

    async def add_items(self, items: list[TResponseInputItem]) -> None:
        self._session_sealer()
        await super().add_items(await self._redact_for_storage(items))

    def _insert_items(self, conn: sqlite3.Connection, items: list[TResponseInputItem]) -> None:
        sealer = self._session_sealer()
        if sealer is None:
            super()._insert_items(conn, [_scrub_unsealed_item(item) for item in items])
            return
        try:
            verify_protected_session_marker(conn, sealer, self._run_id)
            conn.execute(
                "INSERT OR IGNORE INTO agent_sessions (session_id) VALUES (?)", (self.session_id,)
            )
            for item in items:
                row = conn.execute(
                    "INSERT INTO agent_messages (session_id, message_data) VALUES (?, '{}')",
                    (self.session_id,),
                )
                purpose = _purpose("agent-session", self._run_id, self.session_id, row.lastrowid)
                sealed = seal_bytes(sealer, purpose, json.dumps(item).encode("utf-8"))
                conn.execute(
                    "UPDATE agent_messages SET message_data=? WHERE id=?",
                    (json.dumps({"sealed": sealed.decode("ascii")}), row.lastrowid),
                )
            conn.execute(
                "UPDATE agent_sessions SET updated_at=CURRENT_TIMESTAMP WHERE session_id=?",
                (self.session_id,),
            )
        except BaseException:
            conn.rollback()
            raise

    async def get_items(self, limit: int | None = None) -> list[TResponseInputItem]:
        sealer = self._session_sealer()
        if sealer is None:
            items = await super().get_items(limit)
            if any(_is_sealed_item(item) for item in items):
                raise ValueError("sealed session requires a sealer")
            return items

        def read() -> list[TResponseInputItem]:
            with self._locked_connection() as conn:
                self._session_sealer()
                verify_protected_session_marker(conn, sealer, self._run_id)
                bound = resolve_session_limit(limit, self.session_settings)
                if bound is None:
                    rows = conn.execute(
                        "SELECT id, message_data FROM agent_messages "
                        "WHERE session_id=? ORDER BY id",
                        (self.session_id,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, message_data FROM agent_messages WHERE session_id=? "
                        "ORDER BY id DESC LIMIT ?",
                        (self.session_id, bound),
                    ).fetchall()[::-1]
                out = []
                for row_id, raw in rows:
                    out.append(
                        _open_session_item(sealer, self._run_id, self.session_id, row_id, raw)
                    )
                return out

        return await asyncio.to_thread(read)

    async def pop_item(self) -> TResponseInputItem | None:
        sealer = self._session_sealer()
        if sealer is None:
            await self.get_items(limit=1)
            return await super().pop_item()

        def pop() -> TResponseInputItem | None:
            with self._locked_connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._session_sealer()
                    verify_protected_session_marker(conn, sealer, self._run_id)
                    row = conn.execute(
                        "SELECT id, message_data FROM agent_messages "
                        "WHERE session_id=? ORDER BY id DESC LIMIT 1",
                        (self.session_id,),
                    ).fetchone()
                    if row is None:
                        conn.rollback()
                        return None
                    result = _open_session_item(
                        sealer, self._run_id, self.session_id, row[0], row[1]
                    )
                    conn.execute("DELETE FROM agent_messages WHERE id=?", (row[0],))
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
                return result

        return await asyncio.to_thread(pop)

    async def clear_session(self) -> None:
        sealer = self._session_sealer()
        if sealer is None:
            await super().clear_session()
            return

        def clear() -> None:
            with self._locked_connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._session_sealer()
                    verify_protected_session_marker(conn, sealer, self._run_id)
                    conn.execute(
                        "DELETE FROM agent_messages WHERE session_id=?", (self.session_id,)
                    )
                    conn.execute(
                        "DELETE FROM agent_sessions WHERE session_id=?", (self.session_id,)
                    )
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise

        await asyncio.to_thread(clear)

    async def replace_protected_items(self, items: list[TResponseInputItem]) -> None:
        sealer = self._session_sealer()
        if sealer is None:
            raise ValueError("session is not protected")
        items = await self._redact_for_storage(items)

        def replace() -> None:
            with self._locked_connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._session_sealer()
                    verify_protected_session_marker(conn, sealer, self._run_id)
                    conn.execute(
                        "DELETE FROM agent_messages WHERE session_id=?", (self.session_id,)
                    )
                    conn.execute(
                        "DELETE FROM agent_sessions WHERE session_id=?", (self.session_id,)
                    )
                    if items:
                        self._insert_items(conn, items)
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise

        await asyncio.to_thread(replace)

    async def add_protected_messages(
        self, items: list[TResponseInputItem], message_ids: list[str | None]
    ) -> list[TResponseInputItem]:
        sealer = self._session_sealer()
        if sealer is None or len(items) != len(message_ids):
            raise ValueError("protected message batch is invalid")
        items = await self._redact_for_storage(items)

        def add() -> list[TResponseInputItem]:
            inserted = []
            with self._locked_connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._session_sealer()
                    verify_protected_session_marker(conn, sealer, self._run_id)
                    for item, message_id in zip(items, message_ids, strict=True):
                        digest = (
                            hashlib.sha256(message_id.encode()).hexdigest() if message_id else None
                        )
                        purpose = _purpose("chat-delivery", self._run_id, self.session_id, digest)
                        if digest:
                            row = conn.execute(
                                "SELECT marker FROM sealed_chat_delivery "
                                "WHERE session_id=? AND message_hash=?",
                                (self.session_id, digest),
                            ).fetchone()
                            if row is not None:
                                _verify_delivery_marker(sealer, purpose, row[0])
                                continue
                        self._insert_items(conn, [item])
                        if digest:
                            marker = seal_bytes(sealer, purpose, b"delivered")
                            conn.execute(
                                "INSERT INTO sealed_chat_delivery VALUES (?, ?, ?)",
                                (self.session_id, digest, marker),
                            )
                        inserted.append(item)
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
            return inserted

        return await asyncio.to_thread(add)

    async def add_mailbox_messages(
        self, items: list[TResponseInputItem], message_ids: list[str]
    ) -> list[TResponseInputItem]:
        if self._session_sealer() is not None or len(items) != len(message_ids):
            raise ValueError("mailbox message batch is invalid")
        items = await self._redact_for_storage(items)

        def add() -> list[TResponseInputItem]:
            inserted = []
            with self._locked_connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._session_sealer()
                    for item, message_id in zip(items, message_ids, strict=True):
                        digest = hashlib.sha256(message_id.encode()).hexdigest()
                        cursor = conn.execute(
                            "INSERT OR IGNORE INTO chat_delivery VALUES (?, ?)",
                            (self.session_id, digest),
                        )
                        if cursor.rowcount:
                            self._insert_items(conn, [item])
                            inserted.append(item)
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
            return inserted

        return await asyncio.to_thread(add)

    async def _redact_for_storage(
        self, items: list[TResponseInputItem]
    ) -> list[TResponseInputItem]:
        if self._session_sealer() is not None:
            with redaction.preserve_sealed_execution_tags():
                return await self._redact_items(items)
        return await self._redact_items(items)

    async def _redact_items(self, items: list[TResponseInputItem]) -> list[TResponseInputItem]:
        unredacted_call_ids = await self._unredacted_call_ids(items)
        return [
            cast(
                "TResponseInputItem",
                self._redact_item(cast("dict[str, Any]", item), unredacted_call_ids),
            )
            for item in items
        ]

    async def _unredacted_call_ids(self, new_items: list[Any]) -> set[str]:
        """``call_id`` values whose originating call was an unredacted tool.

        Checked against ``new_items`` first; the whole session history is
        read only when an output's call isn't there, since a call and its
        output can land in separate ``add_items`` batches (a resume replays
        the call from a prior process) and getting this the wrong way -
        treating an unredacted tool's output as unknown and redacting it -
        is the one mistake this exists to prevent. Skipping the full-history
        read whenever the batch already resolves itself (the common case: a
        normal turn persists a call and its output together) keeps this
        O(1) in the session's length instead of O(n) per ``add_items`` call.
        """
        batch_call_ids = {
            item["call_id"]
            for item in new_items
            if isinstance(item, dict)
            and item.get("type") == "function_call"
            and isinstance(item.get("call_id"), str)
        }
        unredacted_call_ids = {
            item["call_id"]
            for item in new_items
            if _is_unredacted_call(item) and isinstance(item.get("call_id"), str)
        }
        unresolved = {
            item["call_id"]
            for item in new_items
            if isinstance(item, dict)
            and item.get("type") == "function_call_output"
            and isinstance(item.get("call_id"), str)
            and item["call_id"] not in batch_call_ids
        }
        if not unresolved:
            return unredacted_call_ids
        # Explicit ``limit=None``: this lookup must see the whole history
        # regardless of any session-settings default limit, or a call made
        # far enough back could be missed and its output wrongly redacted.
        existing: list[Any] = await self.get_items(limit=None)
        unredacted_call_ids.update(
            item["call_id"]
            for item in existing
            if _is_unredacted_call(item) and item.get("call_id") in unresolved
        )
        return unredacted_call_ids

    def _redact_item(self, item: Any, unredacted_call_ids: set[str]) -> Any:
        if not isinstance(item, dict):
            return item
        item_type = item.get("type")
        if item_type == "function_call" and item.get("name") in _UNREDACTED_TOOL_NAMES:
            return redaction.redact_literals_in_structure(item)
        if item_type == "function_call_output" and item.get("call_id") in unredacted_call_ids:
            return redaction.redact_literals_in_structure(item)
        if item_type in ("function_call", "function_call_output"):
            # A non-denylisted tool's own call/output is Recon/LLM-synthesized
            # content (queue_finding, notes, todo, ...) - safe to scan for a
            # shape-matched secret.
            return redaction.redact_structure_json_aware(item)
        # Anything else - a plain user/assistant message, an inter-agent
        # mailbox relay, a seeded ``--instruction`` - may carry
        # operator-supplied content the scan depends on verbatim. A test
        # credential for an authenticated scan is exactly this shape: it
        # must reach the model, not get shape-redacted away as if it were a
        # leaked secret. Only Recon's own exact registered literals are safe
        # to remove here.
        return redaction.redact_literals_in_structure(item)


def _refuse_sealed_history(conn: sqlite3.Connection) -> None:
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "sealed_chat_delivery" in tables:
        raise ValueError("sealed session requires its database marker")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS agent_messages_sealed_prefix "
        "ON agent_messages (instr(message_data, 'sealed-state-v1:'))"
    )
    rows = conn.execute(
        "SELECT message_data FROM agent_messages WHERE instr(message_data, 'sealed-state-v1:') > 0"
    )
    for (raw,) in rows:
        try:
            item = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise ValueError("session may contain sealed history without its marker") from exc
        if _is_sealed_item(item):
            raise ValueError("sealed session requires its database marker")


def _verify_delivery_marker(sealer: StateSealer, purpose: str, marker: bytes) -> None:
    if open_bytes(sealer, purpose, marker) != b"delivered":
        raise ValueError("invalid protected delivery marker")


def _open_session_item(
    sealer: StateSealer, run_id: str, session_id: str, row_id: int, raw: str
) -> TResponseInputItem:
    item = json.loads(raw)
    if not isinstance(item, dict) or not isinstance(item.get("sealed"), str):
        raise TypeError("protected session contains an unsealed item")
    payload = open_bytes(
        sealer,
        _purpose("agent-session", run_id, session_id, row_id),
        item["sealed"].encode("ascii"),
    )
    return cast("TResponseInputItem", json.loads(payload))


def _is_sealed_item(item: Any) -> bool:
    value = item.get("sealed") if isinstance(item, dict) else None
    return isinstance(value, str) and is_sealed(value.encode("utf-8"))


def _is_unredacted_call(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and item.get("type") == "function_call"
        and item.get("name") in _UNREDACTED_TOOL_NAMES
    )


def open_agent_session(agent_id: str, path: Path) -> SQLiteSession:
    path.parent.mkdir(parents=True, exist_ok=True)
    return _PooledConnectionSession(session_id=agent_id, db_path=path)


async def seed_initial_input(session: Session, initial_input: Any) -> bool:
    """Commit an agent's opening identity/task input before its first run cycle."""
    items = ItemHelpers.input_to_new_input_list(initial_input)
    if not items:
        return False
    async with session_write_lock(session):
        if await session.get_items():
            return False
        await session.add_items(items)
    return True


_IMAGE_REJECTED_TEXT = "[image rejected by the model]"
_IMAGE_ELIDED_TEXT = "[older screenshot elided to bound context memory]"
_INHERITED_IMAGE_TEXT = "[screenshot omitted from inherited context]"


def _output_has_image(item_dict: dict[str, Any]) -> bool:
    return (
        item_dict.get("type") == "function_call_output"
        and isinstance(item_dict.get("output"), list)
        and any(isinstance(b, dict) and b.get("type") == "input_image" for b in item_dict["output"])
    )


def _elided_output(item_dict: dict[str, Any], text: str) -> dict[str, Any]:
    # Replace only image blocks; sibling text blocks are preserved.
    output = item_dict.get("output")
    blocks = output if isinstance(output, list) else []
    return {
        "type": "function_call_output",
        "call_id": item_dict.get("call_id"),
        "output": [
            {"type": "input_text", "text": text}
            if isinstance(block, dict) and block.get("type") == "input_image"
            else block
            for block in blocks
        ],
    }


_session_write_locks: WeakKeyDictionary[Session, asyncio.Lock] = WeakKeyDictionary()


def session_write_lock(session: Session) -> asyncio.Lock:
    """Lock serialising all out-of-band writes to ``session``."""
    lock = _session_write_locks.get(session)
    if lock is None:
        lock = asyncio.Lock()
        _session_write_locks[session] = lock
    return lock


async def _rewrite_session(
    session: Session,
    transform: Callable[[list[Any]], tuple[list[Any], bool]],
) -> bool:
    """Read-modify-write a session under its write lock, restoring on failure."""
    async with session_write_lock(session):
        items = await session.get_items()
        if not items:
            return False
        rebuilt, changed = transform(list(items))
        if not changed:
            return False
        rebuilt_items = cast("list[TResponseInputItem]", rebuilt)
        if isinstance(session, _PooledConnectionSession) and session._session_sealer() is not None:
            await session.replace_protected_items(rebuilt_items)
            return True
        original_items = cast("list[TResponseInputItem]", list(items))
        await session.clear_session()
        try:
            await session.add_items(rebuilt_items)
        except Exception:
            logger.exception("session rewrite failed; restoring original items")
            await session.clear_session()
            await session.add_items(original_items)
            raise
        return True


async def replace_session_items(
    session: Session,
    new_items: list[Any],
    *,
    expected_len: int | None = None,
) -> bool:
    """Overwrite the session's items, restoring the originals on failure.

    When ``expected_len`` is given, the rewrite is skipped if the session no
    longer has that many items (a concurrent writer changed it), so a slow
    compaction summary can't clobber newer turns.
    """
    async with session_write_lock(session):
        original = list(await session.get_items())
        if expected_len is not None and len(original) != expected_len:
            logger.warning(
                "skipping session rewrite: expected %d items, found %d",
                expected_len,
                len(original),
            )
            return False
        rebuilt = cast("list[TResponseInputItem]", new_items)
        if isinstance(session, _PooledConnectionSession) and session._session_sealer() is not None:
            await session.replace_protected_items(rebuilt)
            return True
        await session.clear_session()
        try:
            await session.add_items(rebuilt)
        except Exception:
            logger.exception("session rewrite failed; restoring original items")
            await session.clear_session()
            await session.add_items(original)
            raise
        return True


async def strip_all_images_from_session(session: Session) -> bool:
    """Replace every image tool output with a text placeholder (rejection recovery)."""

    def _transform(items: list[Any]) -> tuple[list[Any], bool]:
        rebuilt: list[Any] = []
        changed = False
        for item in items:
            item_dict = cast("dict[str, Any]", item) if isinstance(item, dict) else None
            if item_dict is not None and _output_has_image(item_dict):
                rebuilt.append(_elided_output(item_dict, _IMAGE_REJECTED_TEXT))
                changed = True
            else:
                rebuilt.append(item)
        return rebuilt, changed

    return await _rewrite_session(session, _transform)


async def enforce_image_budget(session: Session, max_images: int) -> bool:
    """Keep only the most recent ``max_images`` image outputs; elide older ones."""
    if max_images < 0:
        return False

    def _transform(items: list[Any]) -> tuple[list[Any], bool]:
        image_indices = [
            i
            for i, item in enumerate(items)
            if isinstance(item, dict) and _output_has_image(cast("dict[str, Any]", item))
        ]
        if len(image_indices) <= max_images:
            return items, False
        to_elide = set(image_indices[: len(image_indices) - max_images])
        rebuilt = [
            _elided_output(cast("dict[str, Any]", item), _IMAGE_ELIDED_TEXT)
            if i in to_elide
            else item
            for i, item in enumerate(items)
        ]
        return rebuilt, True

    return await _rewrite_session(session, _transform)


def scrub_images_from_items(items: list[Any], *, text: str = _INHERITED_IMAGE_TEXT) -> list[Any]:
    """Return a copy of ``items`` with every image block replaced by text."""

    def _scrub(obj: Any) -> Any:
        if isinstance(obj, dict):
            if obj.get("type") == "input_image":
                return {"type": "input_text", "text": text}
            return {k: _scrub(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_scrub(v) for v in obj]
        return obj

    return [_scrub(item) for item in items]
