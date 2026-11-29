# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Optional authenticated sealing for a run's coordinator and session state."""

from __future__ import annotations

import base64
import threading
from contextlib import contextmanager
from typing import TYPE_CHECKING, Protocol


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class StateSealer(Protocol):
    def seal(self, purpose: str, payload: bytes) -> bytes: ...

    def open(self, purpose: str, payload: bytes) -> bytes: ...


_PREFIX = b"sealed-state-v1:"
_lock = threading.Lock()
_sealers: dict[Path, StateSealer] = {}


def is_sealed(value: bytes) -> bool:
    return value.startswith(_PREFIX)


@contextmanager
def protect_state(state_dir: Path, sealer: StateSealer) -> Iterator[None]:
    """Bind a sealer to one run directory for the lifetime of its worker."""
    path = state_dir.resolve()
    with _lock:
        if path in _sealers:
            raise RuntimeError("state directory already has a sealer")
        _sealers[path] = sealer
    try:
        yield
    finally:
        with _lock:
            del _sealers[path]


def sealer_for(path: Path) -> StateSealer | None:
    with _lock:
        return _sealers.get(path.parent.resolve())


def seal_bytes(sealer: StateSealer, purpose: str, value: bytes) -> bytes:
    return _PREFIX + base64.b64encode(sealer.seal(purpose, value))


def open_bytes(sealer: StateSealer, purpose: str, value: bytes) -> bytes:
    if not is_sealed(value):
        raise ValueError("protected state is not sealed")
    return sealer.open(purpose, base64.b64decode(value[len(_PREFIX) :], validate=True))


def read_snapshot(path: Path) -> str:
    payload = path.read_bytes()
    sealer = sealer_for(path)
    if sealer is not None:
        payload = open_bytes(sealer, "agent-graph", payload)
    elif is_sealed(payload):
        raise ValueError("sealed state requires a sealer")
    return payload.decode("utf-8")
