# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Optional authenticated sealing for a run's coordinator and session state."""

from __future__ import annotations

import base64
import threading
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Protocol


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator
    from pathlib import Path


class StateSealer(Protocol):
    def seal(self, purpose: str, payload: bytes) -> bytes: ...

    def open(self, purpose: str, payload: bytes) -> bytes: ...


_PREFIX = b"sealed-state-v1:"
_lock = threading.RLock()
_sealers: dict[Path, tuple[StateSealer, str]] = {}
_opened_sessions: dict[Path, dict[Path, set[str]]] = {}


_launch_sessions: ContextVar[dict[Path, set[str]] | None] = ContextVar("fresh_launch", default=None)


@asynccontextmanager
async def fresh_launch() -> AsyncIterator[None]:
    """Share newly created databases only between agents of the current launch."""
    databases = {}
    token = _launch_sessions.set(databases)
    try:
        yield
    finally:
        databases.clear()
        _launch_sessions.reset(token)


@contextmanager
def fresh_session(path: Path, session_id: str) -> Iterator[bool]:
    """Serialize first creation and prohibit reopening an agent within this launch."""
    parent = path.parent.resolve()
    with _lock:
        databases = _opened_sessions.get(parent)
        if databases is None:
            databases = _launch_sessions.get()
        if databases is None:
            databases = {}
        ids = databases.get(path.absolute())
        if ids is None:
            files = (
                path.with_name(path.name + suffix) for suffix in ("", "-wal", "-shm", "-journal")
            )
            if any(file.exists() or file.is_symlink() for file in files):
                raise ValueError("session resume is disabled")
            ids = set()
        elif session_id in ids:
            raise ValueError("session resume is disabled")
        first = not ids
        yield first
        ids.add(session_id)
        databases[path.absolute()] = ids


def is_sealed(value: bytes) -> bool:
    return value.startswith(_PREFIX)


@contextmanager
def protect_state(state_dir: Path, sealer: StateSealer, *, run_id: str) -> Iterator[None]:
    """Bind a sealer to one run directory for the lifetime of its worker."""
    if not run_id:
        raise ValueError("protected state requires a run ID")
    path = state_dir.resolve()
    with _lock:
        if path in _sealers:
            raise RuntimeError("state directory already has a sealer")
        _sealers[path] = (sealer, run_id)
        _opened_sessions[path] = {}
    try:
        yield
    finally:
        with _lock:
            del _sealers[path]
            del _opened_sessions[path]


def binding_for(path: Path) -> tuple[StateSealer, str] | None:
    with _lock:
        return _sealers.get(path.parent.resolve())


def sealer_for(path: Path) -> StateSealer | None:
    binding = binding_for(path)
    return binding[0] if binding else None


def seal_bytes(sealer: StateSealer, purpose: str, value: bytes) -> bytes:
    return _PREFIX + base64.b64encode(sealer.seal(purpose, value))


def open_bytes(sealer: StateSealer, purpose: str, value: bytes) -> bytes:
    if not is_sealed(value):
        raise ValueError("protected state is not sealed")
    return sealer.open(purpose, base64.b64decode(value[len(_PREFIX) :], validate=True))


def read_snapshot(path: Path) -> str:
    payload = path.read_bytes()
    binding = binding_for(path)
    if binding is not None:
        payload = open_bytes(binding[0], "agent-graph:" + binding[1], payload)
    elif is_sealed(payload):
        raise ValueError("sealed state requires a sealer")
    return payload.decode("utf-8")
