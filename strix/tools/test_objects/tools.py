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
from urllib.parse import urlsplit, urlunsplit

from agents import RunContextWrapper, function_tool

from strix.report.writer import csv_safe


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_MAX_IDENTIFIER_CHARS = 200
_MAX_HINT_CHARS = 500
_CREDENTIAL_BLOCK_RE = re.compile(
    r"<credential\b(?![^>]*?/\s*>)[^>]*>(.*?)</credential\s*>", re.I | re.S
)
_USERNAME_RE = re.compile(r"<username>\s*([^<\s][^<]*?)\s*</username>", re.I)
_CREATED_RE = re.compile(
    r"(?:\bHTTP(?:/\d+(?:\.\d+)?|\s+status(?:\s+code)?\s*[:=]?|\s+)\s*201\b"
    r"|(?m:^[ \t]*201[ \t]+Created[ \t]*$))",
    re.I,
)
_REGISTRATION_REMINDER = (
    "Note: this output shows HTTP 201 Created. If this test just created objects on the "
    "target, your next call must be register_test_object with every identifier returned "
    "and a cleanup hint. Register identifiers only, never secrets, tokens or passwords."
)

_objects: dict[str, dict[str, Any]] = {}
_lock = threading.RLock()
_path: Path | None = None
_writes_enabled = False


def _object_key(target: str, kind: str, identifier: str) -> str:
    try:
        parsed = urlsplit(target)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        normalized_target = target
    else:
        if parsed.scheme and parsed.netloc and hostname is not None:
            userinfo = parsed.username or ""
            if parsed.password is not None:
                userinfo += f":{parsed.password}"
            if userinfo:
                userinfo += "@"
            normalized_host = hostname.casefold()
            if ":" in normalized_host:
                normalized_host = f"[{normalized_host}]"
            netloc = f"{userinfo}{normalized_host}{f':{port}' if port is not None else ''}"
            normalized_target = urlunsplit(
                (parsed.scheme.casefold(), netloc, parsed.path, parsed.query, parsed.fragment)
            )
        elif parsed.scheme:
            normalized_target = urlunsplit(
                (
                    parsed.scheme.casefold(),
                    parsed.netloc,
                    parsed.path,
                    parsed.query,
                    parsed.fragment,
                )
            )
        else:
            normalized_target = target
    return json.dumps(
        [normalized_target, kind, identifier], ensure_ascii=False, separators=(",", ":")
    )


def _export_path() -> Path | None:
    return _path.parent.parent / "test_objects.csv" if _path is not None else None


def hydrate_test_objects_from_disk(state_dir: Path) -> None:
    """Load this run's registry; an unreadable file disables every later write."""
    global _path, _writes_enabled  # noqa: PLW0603
    _path = state_dir / "test_objects.json"
    with _lock:
        _objects.clear()
        _writes_enabled = False
        if not _path.exists():
            export_path = _export_path()
            if export_path is not None and export_path.exists():
                logger.error(
                    "test_objects.json is missing while %s survives; registry is read-only",
                    export_path,
                )
                return
            _writes_enabled = True
            if not _persist():
                _writes_enabled = False
                return
            _rebuild_csv()
            return
        try:
            data = cast("object", json.loads(_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            logger.exception("test_objects.json at %s is unreadable; registry is read-only", _path)
            return
        if not isinstance(data, dict):
            logger.error("test_objects.json at %s is not an object; registry is read-only", _path)
            return
        loaded: dict[str, dict[str, Any]] = {}
        invalid = False
        for old_key, raw_entry in cast("dict[object, object]", data).items():
            if not isinstance(old_key, str) or not isinstance(raw_entry, dict):
                invalid = True
                continue
            entry = cast("dict[str, Any]", raw_entry)
            identifier = entry.get("identifier", old_key)
            kind = entry.get("kind")
            target = entry.get("target", "")
            source = entry.get("source")
            created_at = entry.get("created_at")
            if (
                not isinstance(target, str)
                or not isinstance(identifier, str)
                or not identifier.strip()
                or not isinstance(kind, str)
                or not kind.strip()
                or not isinstance(source, str)
                or not source.strip()
                or not isinstance(created_at, str)
                or not created_at.strip()
            ):
                invalid = True
                continue
            entry["identifier"] = identifier
            entry["target"] = target
            loaded[_object_key(target, kind.casefold(), identifier)] = entry
        _objects.update(loaded)
        if invalid:
            logger.error(
                "test_objects.json at %s has invalid cleanup records; registry is read-only",
                _path,
            )
            return
        _writes_enabled = True
        _rebuild_csv()


def _persist() -> bool:
    if _path is None or not _writes_enabled:
        return False
    try:
        _path.parent.mkdir(parents=True, exist_ok=True)
        temporary = _path.with_name(f".{_path.name}.tmp")
        temporary.write_text(json.dumps(_objects, ensure_ascii=False), encoding="utf-8")
        temporary.replace(_path)
    except OSError:
        logger.exception("test objects persist to %s failed", _path)
        return False
    else:
        return True


def _rebuild_csv() -> bool:
    """Atomically regenerate the operator cleanup export from authoritative state."""
    if _path is None or not _writes_enabled:
        return False
    path = _export_path()
    if path is None:
        return False
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with temporary.open("w", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(
                ["target", "identifier", "kind", "source", "created_at", "agent", "cleanup_hint"]
            )
            for entry in _objects.values():
                writer.writerow(
                    csv_safe(value)
                    for value in (
                        entry.get("target") or "",
                        entry["identifier"],
                        entry["kind"],
                        entry["source"],
                        entry["created_at"],
                        entry.get("agent_name") or "",
                        entry.get("cleanup_hint") or "",
                    )
                )
        temporary.replace(path)
    except OSError:
        logger.exception("test objects export to %s failed", path)
        return False
    else:
        return True


def register(
    identifier: str,
    kind: str,
    source: str,
    agent_id: str | None = None,
    *,
    target: str = "",
    agent_name: str | None = None,
    cleanup_hint: str = "",
) -> bool:
    """Atomically register one issued identifier; the first owner wins."""
    identifier = identifier.strip()
    normalized_target = target.strip()
    normalized_kind = kind.strip() or "object"
    hint = cleanup_hint.strip()[:_MAX_HINT_CHARS]
    if (
        not identifier
        or len(identifier) > _MAX_IDENTIFIER_CHARS
        or (
            source == "agent"
            and (
                not isinstance(agent_id, str)
                or not agent_id.strip()
                or not normalized_target
                or not hint
            )
        )
    ):
        return False
    key = _object_key(normalized_target, normalized_kind.casefold(), identifier)
    with _lock:
        if key in _objects:
            _rebuild_csv()
            return False
        entry = {
            "target": normalized_target,
            "identifier": identifier,
            "kind": normalized_kind,
            "source": source,
            "agent_id": agent_id,
            "agent_name": agent_name,
            "cleanup_hint": hint,
            "created_at": datetime.now(UTC).isoformat(),
        }
        _objects[key] = entry
        if not _persist():
            del _objects[key]
            return False
        _rebuild_csv()
    return True


def seed_provisioned_accounts(instructions: str) -> int:
    """Register usernames from structured credential blocks as an account pool."""
    names = [
        name
        for block in _CREDENTIAL_BLOCK_RE.findall(instructions or "")
        for name in _USERNAME_RE.findall(block)
    ]
    return sum(register(name, "account", "provisioned") for name in names)


def claim_provisioned_account(agent_id: str) -> str | None:
    """Atomically lease one seeded account, returning an existing lease on retry."""
    with _lock:
        for entry in _objects.values():
            if entry.get("source") == "provisioned" and entry.get("leased_to") == agent_id:
                return str(entry["identifier"])
        for entry in _objects.values():
            if entry.get("source") == "provisioned" and not entry.get("leased_to"):
                entry["leased_to"] = agent_id
                if _persist():
                    return str(entry["identifier"])
                entry.pop("leased_to", None)
                return None
    return None


def provisioned_account_for_agent(agent_id: str) -> str | None:
    """Return an existing account lease without allocating a new one."""
    with _lock:
        for entry in _objects.values():
            if entry.get("source") == "provisioned" and entry.get("leased_to") == agent_id:
                return str(entry["identifier"])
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
            dict(entry)
            for entry in _objects.values()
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
    target: str,
    cleanup_hint: str,
) -> str:
    """Record objects you just created on the target as this specialist's own.

    Call this immediately after a create succeeds. Register only target-issued
    identifiers for objects this test created, never pre-existing objects or secrets.

    Args:
        identifiers: IDs, emails, usernames, or names exactly as the target issued them.
        kind: Object type, for example account, record, upload, role, or tenant.
        target: Exact target origin or workspace path that issued the object.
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
                target=target,
                agent_name=agent_name,
                cleanup_hint=cleanup_hint,
            )
        ]

    added = await asyncio.to_thread(_run)
    return json.dumps({"success": bool(added), "registered": added})
