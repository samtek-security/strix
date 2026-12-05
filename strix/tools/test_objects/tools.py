# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Registry of target objects owned by this test and their cleanup instructions.

Derived from usestrix/strix's Apache-2.0 test-object registry. State is persisted
under the run directory so resumed scans retain ownership and account leases.
"""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import re
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from agents import RunContextWrapper, function_tool

from strix.report.writer import csv_safe


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_MIN_IDENTIFIER_CHARS = 3
_MAX_IDENTIFIER_CHARS = 200
_MAX_HINT_CHARS = 500
_ISSUED_IDENTIFIER_RE = re.compile(r"[0-9@]")
_CREATED_RE = re.compile(r"(?<![\w.,:/-])201(?![\w.,:/-])")
_REGISTRATION_REMINDER = (
    "Note: this output shows HTTP 201 Created. If this test just created objects on the "
    "target, your next call must be register_test_object with every identifier returned "
    "and a cleanup hint. Register identifiers only, never secrets, tokens or passwords."
)

_objects: dict[str, dict[str, Any]] = {}
_lock = threading.RLock()
_path: Path | None = None


def hydrate_test_objects_from_disk(state_dir: Path) -> None:
    """Load this run's registry, discarding malformed records."""
    global _path  # noqa: PLW0603
    _path = state_dir / "test_objects.json"
    with _lock:
        _objects.clear()
        if not _path.exists():
            return
        try:
            data = cast("object", json.loads(_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            logger.exception("test_objects.json at %s is unreadable; starting empty", _path)
            return
        if isinstance(data, dict):
            entries = cast("dict[object, object]", data)
            _objects.update(
                {
                    identifier: cast("dict[str, Any]", entry)
                    for identifier, entry in entries.items()
                    if isinstance(identifier, str) and isinstance(entry, dict)
                }
            )


def _persist() -> None:
    if _path is None:
        return
    try:
        _path.parent.mkdir(parents=True, exist_ok=True)
        temporary = _path.with_name(f".{_path.name}.tmp")
        temporary.write_text(json.dumps(_objects, ensure_ascii=False), encoding="utf-8")
        temporary.replace(_path)
    except OSError:
        logger.exception("test objects persist to %s failed", _path)


def _append_csv_row(identifier: str, entry: dict[str, Any]) -> None:
    if _path is None:
        return
    path = _path.parent.parent / "test_objects.csv"
    try:
        new_file = not path.exists()
        with path.open("a", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)
            if new_file:
                writer.writerow(
                    ["identifier", "kind", "source", "created_at", "agent", "cleanup_hint"]
                )
            writer.writerow(
                csv_safe(value)
                for value in (
                    identifier,
                    entry["kind"],
                    entry["source"],
                    entry["created_at"],
                    entry.get("agent_name") or "",
                    entry.get("cleanup_hint") or "",
                )
            )
    except OSError:
        logger.exception("test objects export to %s failed", path)


def register(
    identifier: str,
    kind: str,
    source: str,
    agent_id: str | None = None,
    *,
    agent_name: str | None = None,
    cleanup_hint: str = "",
) -> bool:
    """Atomically register one issued identifier; the first owner wins."""
    identifier = identifier.strip()
    if not _MIN_IDENTIFIER_CHARS <= len(identifier) <= _MAX_IDENTIFIER_CHARS:
        return False
    if source == "agent" and (
        not isinstance(agent_id, str)
        or not agent_id.strip()
        or not _ISSUED_IDENTIFIER_RE.search(identifier)
    ):
        return False
    hint = cleanup_hint.strip()[:_MAX_HINT_CHARS]
    if source == "agent" and not hint:
        return False
    with _lock:
        if identifier in _objects:
            return False
        entry = {
            "kind": kind.strip() or "object",
            "source": source,
            "agent_id": agent_id,
            "agent_name": agent_name,
            "cleanup_hint": hint,
            "created_at": datetime.now(UTC).isoformat(),
        }
        _objects[identifier] = entry
        _persist()
        _append_csv_row(identifier, entry)
    return True


def seed_provisioned_accounts(instructions: str) -> int:
    """Register usernames from structured credential blocks as an account pool."""
    names = re.findall(r"<username>\s*([^<\s][^<]*?)\s*</username>", instructions or "")
    return sum(register(name, "account", "provisioned") for name in names)


def claim_provisioned_account(agent_id: str) -> str | None:
    """Atomically lease one seeded account, returning an existing lease on retry."""
    with _lock:
        for identifier, entry in _objects.items():
            if entry.get("source") == "provisioned" and entry.get("leased_to") == agent_id:
                return identifier
        for identifier, entry in _objects.items():
            if entry.get("source") == "provisioned" and not entry.get("leased_to"):
                entry["leased_to"] = agent_id
                _persist()
                return identifier
    return None


def release_provisioned_accounts(agent_id: str) -> None:
    """Return every account leased to an exiting specialist to the pool."""
    changed = False
    with _lock:
        for entry in _objects.values():
            if entry.get("source") == "provisioned" and entry.get("leased_to") == agent_id:
                entry.pop("leased_to", None)
                changed = True
        if changed:
            _persist()


def lookup_test_objects(agent_id: str) -> list[dict[str, Any]]:
    """Return copies of objects owned by, or provisioned to, one agent."""
    with _lock:
        return [
            {"identifier": identifier, **entry}
            for identifier, entry in _objects.items()
            if entry.get("agent_id") == agent_id or entry.get("leased_to") == agent_id
        ]


def with_registration_reminder(result: Any) -> Any:
    """Append a registration reminder to shell output reporting 201 Created."""
    if isinstance(result, str) and _CREATED_RE.search(result):
        return f"{result}\n{_REGISTRATION_REMINDER}"
    return result


@function_tool(timeout=30, strict_mode=False)
async def register_test_object(
    ctx: RunContextWrapper,
    identifiers: list[str],
    kind: str,
    cleanup_hint: str,
) -> str:
    """Record objects you just created on the target as this specialist's own.

    Call this immediately after a create succeeds. Register only target-issued
    identifiers for objects this test created, never pre-existing objects or secrets.

    Args:
        identifiers: IDs, emails, usernames, or names exactly as the target issued them.
        kind: Object type, for example account, record, upload, role, or tenant.
        cleanup_hint: Concrete deletion or restoration instruction, such as an API path.
    """
    raw_context: object = ctx.context
    inner = cast("dict[str, Any]", raw_context) if isinstance(raw_context, dict) else {}
    agent_id = inner.get("agent_id") if isinstance(inner.get("agent_id"), str) else None
    raw_names: object = getattr(inner.get("coordinator"), "names", None)
    names = cast("dict[str, str]", raw_names) if isinstance(raw_names, dict) else {}
    agent_name = names.get(agent_id) if agent_id else None

    def _run() -> list[str]:
        return [
            identifier
            for identifier in identifiers
            if register(
                identifier,
                kind,
                "agent",
                agent_id,
                agent_name=agent_name,
                cleanup_hint=cleanup_hint,
            )
        ]

    added = await asyncio.to_thread(_run)
    return json.dumps({"success": bool(added), "registered": added})
