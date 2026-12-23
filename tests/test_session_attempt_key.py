from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from strix.runtime import session_manager
from strix.runtime.backends import _BACKENDS, _BIND_MOUNT_BACKENDS, register_backend


if TYPE_CHECKING:
    from collections.abc import Iterator


# Two genuinely concurrent attempts of the SAME scan (recon#4803: a heartbeat-timed-out activity
# overlapping its own retry) must never let one tear down, or silently take over, the other's
# cached sandbox session or its shared heartbeat. session_manager does not try to tell the two
# apart by identity - four review rounds on an identity-keyed design found it kept colliding with
# the ordinary, legitimate case of a later PHASE of the same scan reusing and eventually tearing
# down the same session. Instead, every destructive or state-changing operation (cleanup,
# claiming or releasing the heartbeat) takes an optional ``is_current`` guard, checked under the
# per-scan lock right before acting. This module never calls the recon control plane itself; the
# guard is the caller's own closure. These tests exercise session_manager's own half: the guard
# is honored, the lock serializes creation, and an absent guard stays fully unconditional.


@dataclass
class _RuntimeSettings:
    backend: str


@dataclass
class _Settings:
    runtime: _RuntimeSettings


class _Client:
    def __init__(self) -> None:
        self.deleted: list[Any] = []

    async def delete(self, session: Any) -> None:
        self.deleted.append(session)


@dataclass
class _Endpoint:
    host: str = "127.0.0.1"
    port: int = 8080
    tls: bool = False


class _Session:
    """Just enough of a real sandbox session for the non-deferred create_or_reuse path, which
    resolves Caido's exposed port before bootstrap_caido (patched to a no-op below) ever runs."""

    async def resolve_exposed_port(self, _port: int) -> _Endpoint:
        return _Endpoint()


class _Heartbeat:
    """Stands in for runner._SandboxHeartbeat: just enough state for claim_heartbeat to touch."""

    def __init__(self) -> None:
        self.alive: Any = None


async def _no_caido(*_args: Any, **_kwargs: Any) -> None:
    return None


class _Backend:
    """Bring-up gated on an event, so a test can hold a session "mid-flight" the way an
    overlapping retry would find it: already cached, not yet resolved."""

    def __init__(self) -> None:
        self.gate = asyncio.Event()
        self.gate.set()  # resolves immediately unless a test clears it
        self.calls = 0
        self.client = _Client()
        self.session = _Session()

    async def __call__(self, **_kwargs: Any) -> tuple[Any, Any]:
        self.calls += 1
        await self.gate.wait()
        return self.client, self.session


@pytest.fixture
def backend(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> Iterator[_Backend]:
    name = f"attempt-key-{request.node.name}"
    fake = _Backend()
    register_backend(name, fake, supports_bind_mounts=True)
    monkeypatch.setattr(session_manager, "bootstrap_caido", _no_caido)
    monkeypatch.setattr(
        session_manager, "load_settings", lambda: _Settings(runtime=_RuntimeSettings(backend=name))
    )
    yield fake
    _BACKENDS.pop(name, None)
    _BIND_MOUNT_BACKENDS.discard(name)


async def _create(scan_id: str, **kwargs: Any) -> dict[str, Any]:
    return await session_manager.create_or_reuse(
        scan_id, image="img", local_sources=[], defer=True, **kwargs
    )


def _always_current() -> bool:
    return True


def _never_current() -> bool:
    return False


@pytest.mark.asyncio
async def test_cleanup_with_no_guard_stays_unconditional(backend: _Backend) -> None:
    """Backward compatibility: a caller that asks nothing about currency (``is_current``
    omitted, the default ``None``) tears the session down unconditionally - exactly the
    behavior every caller before this guard existed relied on."""
    scan_id = "guard-cleanup-unconditional"
    await _create(scan_id)
    assert await session_manager.cleanup(scan_id) is True
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_cleanup_honors_a_refusing_guard(backend: _Backend) -> None:
    scan_id = "guard-cleanup-refused"
    await _create(scan_id)
    refused = await session_manager.cleanup(scan_id, is_current=_never_current)
    assert refused is False
    assert backend.client.deleted == []
    # A later call whose own guard says yes still tears it down.
    torn_down = await session_manager.cleanup(scan_id, is_current=_always_current)
    assert torn_down is True
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_cleanup_with_a_guard_still_succeeds_when_nothing_is_cached() -> None:
    """A guard naming an absent session must not read as "someone else owns it" - there is
    nothing here for anyone to own."""
    result = await session_manager.cleanup(
        "guard-cleanup-nothing-cached", is_current=_never_current
    )
    assert result is True


@pytest.mark.asyncio
async def test_claim_heartbeat_installs_without_a_guard(backend: _Backend) -> None:
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-claim-install"
    bundle = await _create(scan_id)
    hb = _Heartbeat()
    claimed = await session_manager.claim_heartbeat(scan_id, bundle, hb, "alive-callback")
    assert claimed is True
    assert hb.alive == "alive-callback"
    assert bundle["_heartbeat"] is hb
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_claim_heartbeat_honors_a_refusing_guard(backend: _Backend) -> None:
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-claim-refused"
    bundle = await _create(scan_id)
    original_hb = _Heartbeat()
    original_hb.alive = "original"
    bundle["_heartbeat"] = original_hb
    stale_hb = _Heartbeat()
    claimed = await session_manager.claim_heartbeat(
        scan_id, bundle, stale_hb, "stale-callback", is_current=_never_current
    )
    assert claimed is False
    # The session's own recorded heartbeat and its liveness callback are untouched.
    assert bundle["_heartbeat"] is original_hb
    assert original_hb.alive == "original"
    assert stale_hb.alive is None
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_claim_heartbeat_can_release_the_alive_callback(backend: _Backend) -> None:
    """The retain-between-phases path: giving up the liveness callback (``alive=None``) without
    tearing anything down, same guard as installing it."""
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-claim-release"
    bundle = await _create(scan_id)
    hb = _Heartbeat()
    hb.alive = "watching"
    await session_manager.claim_heartbeat(scan_id, bundle, hb, "watching")
    released = await session_manager.claim_heartbeat(scan_id, bundle, hb, None)
    assert released is True
    assert hb.alive is None
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_a_stale_attempts_duplicate_heartbeat_can_never_stop_the_live_one(
    backend: _Backend,
) -> None:
    """The scenario #4803 names, and the reason runner.py's own heartbeat-start before the lock
    is harmless under this design: attempt A creates the session and claims its heartbeat.
    Attempt B, a genuinely concurrent retry, reuses the cache entry, starts its OWN heartbeat
    object (modelled here directly, the way runner.py would), and tries to claim it - but B's
    own guard (asking the control plane whether B is still current) refuses. B's heartbeat is
    never recorded or stopped as if it were the real one; A's own heartbeat and liveness callback
    survive untouched, and A can still clean up normally afterward.
    """
    scan_id = "guard-overlap"
    bundle = await _create(scan_id)
    a_hb = _Heartbeat()
    await session_manager.claim_heartbeat(scan_id, bundle, a_hb, "a-watchdog")

    b_hb = _Heartbeat()  # B's own, independently started heartbeat object
    b_claimed = await session_manager.claim_heartbeat(
        scan_id, bundle, b_hb, "b-watchdog", is_current=_never_current
    )
    assert b_claimed is False
    assert bundle["_heartbeat"] is a_hb
    assert a_hb.alive == "a-watchdog"
    assert b_hb.alive is None  # B's own object was never touched by the guard refusal either

    torn_down = await session_manager.cleanup(scan_id, is_current=_always_current)
    assert torn_down is True
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_a_later_phase_can_take_over_and_eventually_tear_down(backend: _Backend) -> None:
    """The regression a later review round found in the identity-keyed design: a phased scan
    deliberately retains ONE shared sandbox across several phases, each its own activity
    dispatch. Nothing here compares identities at all, so a later phase reusing the session,
    claiming its own heartbeat, and eventually tearing it down at the end of the LAST phase all
    just work - there is no "recorded owner" for a legitimate later phase to mismatch against.
    """
    scan_id = "guard-phase-handoff"
    bundle = await _create(scan_id)

    # Phase 1 claims the heartbeat, then retains the sandbox (gives up its own alive callback).
    phase1_hb = _Heartbeat()
    await session_manager.claim_heartbeat(scan_id, bundle, phase1_hb, "phase1-watchdog")
    await session_manager.claim_heartbeat(scan_id, bundle, phase1_hb, None)
    assert phase1_hb.alive is None

    # Phase 2 reuses the SAME cached session (a different dispatch, same scan_id) and installs
    # its own watchdog - never refused, because nothing here is keyed to phase 1's identity.
    reused = await _create(scan_id)
    assert reused is bundle
    phase2_hb = _Heartbeat()
    claimed = await session_manager.claim_heartbeat(scan_id, bundle, phase2_hb, "phase2-watchdog")
    assert claimed is True
    assert bundle["_heartbeat"] is phase2_hb

    # Phase 2 is the final phase: its own cleanup_on_exit tears the session down normally.
    torn_down = await session_manager.cleanup(scan_id)
    assert torn_down is True
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_concurrent_create_or_reuse_serializes_on_scan_id(backend: _Backend) -> None:
    """Without a lock, two attempts that BOTH miss the cache before the long bring-up await can
    each cache their own bundle, with the second silently orphaning the first's container and
    heartbeat. create_or_reuse serializes on scan_id, so the second caller waits for the first
    instead of racing its own bring-up."""
    scan_id = "attempt-key-lock"
    backend.gate.clear()  # hold bring-up open so both calls are genuinely in flight together
    try:
        first = asyncio.create_task(
            session_manager.create_or_reuse(scan_id, image="img", local_sources=[])
        )
        await asyncio.sleep(0)  # let the first task start and take the lock
        second = asyncio.create_task(
            session_manager.create_or_reuse(scan_id, image="img", local_sources=[])
        )
        await asyncio.sleep(0.05)
        # Blocked on the lock, not racing its own bring-up: only one call ever reached backend.
        assert not second.done()
        assert backend.calls == 1
        backend.gate.set()
        first_bundle = await first
        second_bundle = await second
        assert second_bundle is first_bundle
        assert backend.calls == 1
    finally:
        backend.gate.set()
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_creation_lock_is_released_once_nobody_still_needs_it(backend: _Backend) -> None:
    """The per-scan_id lock dict must not grow by one entry for every scan_id a long-running
    worker ever creates a session for. It also must not drop an entry while a waiter still holds
    a reference to the OLD lock object - that would let a third, later caller acquire a brand new
    lock for the same scan_id concurrently with the waiter still running under the old one,
    reopening the exact race the lock exists to close."""
    scan_id = "attempt-key-lock-cleanup"
    assert scan_id not in session_manager._CREATION_LOCKS
    assert scan_id not in session_manager._CREATION_LOCK_WAITERS
    try:
        backend.gate.clear()
        first = asyncio.create_task(
            session_manager.create_or_reuse(scan_id, image="img", local_sources=[])
        )
        await asyncio.sleep(0)
        second = asyncio.create_task(
            session_manager.create_or_reuse(scan_id, image="img", local_sources=[])
        )
        await asyncio.sleep(0.05)
        # Two callers in flight for this scan_id (one still blocked on the gated bring-up): the
        # lock must still be tracked for both, not dropped out from under the one still waiting.
        assert session_manager._CREATION_LOCK_WAITERS.get(scan_id) == 2
        backend.gate.set()
        await first
        await second
        assert scan_id not in session_manager._CREATION_LOCKS
        assert scan_id not in session_manager._CREATION_LOCK_WAITERS
    finally:
        backend.gate.set()
        await session_manager.cleanup(scan_id)
