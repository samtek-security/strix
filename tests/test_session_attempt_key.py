from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from strix.core import runner
from strix.runtime import session_manager
from strix.runtime.backends import _BACKENDS, _BIND_MOUNT_BACKENDS, register_backend


if TYPE_CHECKING:
    from collections.abc import Iterator


# Two genuinely concurrent attempts of the SAME scan (recon#4803: a heartbeat-timed-out activity
# overlapping its own retry) must never let one tear down, or silently take over, the other's
# cached sandbox session. These tests exercise session_manager's own half of that: recording which
# attempt a session belongs to, and refusing a cleanup call that does not name that attempt.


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


async def _settle() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


async def _create(scan_id: str, *, attempt_key: str = "", **kwargs: Any) -> dict[str, Any]:
    return await session_manager.create_or_reuse(
        scan_id, image="img", local_sources=[], defer=True, attempt_key=attempt_key, **kwargs
    )


def test_encode_attempt_key_distinguishes_every_field() -> None:
    base = session_manager.encode_attempt_key("launch-a", 3, 1)
    assert base == session_manager.encode_attempt_key("launch-a", 3, 1)
    assert base != session_manager.encode_attempt_key("launch-b", 3, 1)
    assert base != session_manager.encode_attempt_key("launch-a", 4, 1)
    assert base != session_manager.encode_attempt_key("launch-a", 3, 2)
    # None dispatch_seq (no control-plane sequence issued) never collides with a real one.
    none_seq = session_manager.encode_attempt_key("launch-a", None, 1)
    zero_seq = session_manager.encode_attempt_key("launch-a", 0, 1)
    assert none_seq != zero_seq


class _FakeCoverageContext:
    def __init__(self, ref: dict[str, Any] | None) -> None:
        self.ref = ref


def test_runner_session_attempt_key_matches_the_engine_fallbacks() -> None:
    # No coverage context at all (a bare strix scan, or a double with none): "", unchanged from
    # every caller before this field existed.
    assert runner._session_attempt_key(None) == ""
    assert runner._session_attempt_key(_FakeCoverageContext(None)) == ""
    # A real ref with every field: matches encode_attempt_key's own rendering directly.
    ctx = _FakeCoverageContext({"broker_launch_id": "L1", "dispatch_seq": 2, "lease_generation": 3})
    assert runner._session_attempt_key(ctx) == session_manager.encode_attempt_key("L1", 2, 3)
    # Missing/invalid fields fall back exactly like coverage_worker._attempt_identity does:
    # absent launch -> "", absent/invalid dispatch_seq -> None, absent/invalid attempt -> 1.
    ctx = _FakeCoverageContext({})
    assert runner._session_attempt_key(ctx) == session_manager.encode_attempt_key("", None, 1)
    ctx = _FakeCoverageContext({"dispatch_seq": 0, "lease_generation": True})
    assert runner._session_attempt_key(ctx) == session_manager.encode_attempt_key("", None, 1)


@pytest.mark.asyncio
async def test_create_or_reuse_records_the_creating_attempt(backend: _Backend) -> None:
    scan_id = "attempt-key-create"
    try:
        bundle = await _create(scan_id, attempt_key="attempt-a")
        await _settle()
        assert bundle["_attempt_key"] == "attempt-a"
        assert session_manager.session_attempt_key(scan_id) == "attempt-a"
        assert backend.calls == 1
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_unknown_scan_has_no_attempt_key() -> None:
    assert session_manager.session_attempt_key("no-such-scan") == ""


@pytest.mark.asyncio
async def test_reuse_by_a_different_attempt_never_relabels_the_session(backend: _Backend) -> None:
    scan_id = "attempt-key-reuse"
    try:
        first = await _create(scan_id, attempt_key="attempt-a")
        # A second, overlapping attempt reuses the SAME cached bundle (same scan_id, same policy)
        # but must never become its recorded owner, and never pays for a second bring-up.
        second = await _create(scan_id, attempt_key="attempt-b")
        await _settle()
        assert second is first
        assert session_manager.session_attempt_key(scan_id) == "attempt-a"
        assert backend.calls == 1
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_cleanup_refuses_a_mismatched_attempt(backend: _Backend) -> None:
    scan_id = "attempt-key-cleanup-refused"
    await _create(scan_id, attempt_key="attempt-a")
    # A stale attempt's own cleanup call, however it got here, must not tear down a session a
    # newer attempt is recorded as owning. Its own return value says so too: a caller sharing
    # anything else with the session (a heartbeat - see test_cleanup_after_audit_failure_*)
    # must be able to tell a refusal from a real teardown without re-deriving it.
    refused = await session_manager.cleanup(scan_id, attempt_key="attempt-stale")
    assert refused is False
    assert session_manager.session_attempt_key(scan_id) == "attempt-a"
    assert backend.client.deleted == []
    torn_down = await session_manager.cleanup(scan_id, attempt_key="attempt-a")
    assert torn_down is True
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_cleanup_with_no_attempt_key_stays_unconditional(backend: _Backend) -> None:
    """Backward compatibility: a caller that names no attempt (``attempt_key`` omitted, the
    default ``None``) tears the session down regardless of who is recorded as owning it - exactly
    the behavior every caller before this parameter existed relied on."""
    scan_id = "attempt-key-cleanup-unconditional"
    await _create(scan_id, attempt_key="attempt-a")
    await session_manager.cleanup(scan_id)
    assert backend.client.deleted == [backend.session]
    assert session_manager.session_attempt_key(scan_id) == ""


@pytest.mark.asyncio
async def test_overlapping_attempts_only_the_recorded_owner_can_tear_down(
    backend: _Backend,
) -> None:
    """The scenario #4803 names: attempt A creates the session, then a genuinely concurrent
    attempt B (Temporal's own retry of a heartbeat-timed-out A) reuses the same cache entry and
    tries to clean it up under its OWN identity. This module makes no recency or authority
    judgement between A and B - that needs the caller's own fencing with the activity's lease
    issuer, not this module's policy - it only ever honors a cleanup call that names the
    CURRENTLY recorded owner, whichever attempt that is. B's own identity is refused; A's own
    identity, unaffected by B's reuse, still tears the real session down.
    """
    scan_id = "attempt-key-overlap"
    bundle = await _create(scan_id, attempt_key="attempt-a")
    reused = await _create(scan_id, attempt_key="attempt-b")
    assert reused is bundle
    # B, believing it owns the session it just reused, cannot tear it down under its own name.
    b_torn_down = await session_manager.cleanup(scan_id, attempt_key="attempt-b")
    assert b_torn_down is False
    assert backend.client.deleted == []
    assert session_manager.session_attempt_key(scan_id) == "attempt-a"
    # Only a call naming the session's actual recorded owner succeeds.
    a_torn_down = await session_manager.cleanup(scan_id, attempt_key="attempt-a")
    assert a_torn_down is True
    assert backend.client.deleted == [backend.session]
    assert session_manager.session_attempt_key(scan_id) == ""


def test_owns_cached_session_ignores_a_replaced_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real fix for a review round's finding on this PR: ``runner._run_scan`` only stops the
    SANDBOX HEARTBEAT shared with a reused session when this attempt is the session's recorded
    owner. It must decide that from :func:`session_manager.session_attempt_key` directly, never
    from whatever ``session_manager.cleanup`` returns - every existing test fixture replaces
    ``cleanup`` with a stand-in that does not model ownership at all, and must keep getting the
    pre-#4803 "yes, this attempt owns it" so their heartbeat assertions are unaffected by this PR.
    """

    async def _stand_in_cleanup(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(session_manager, "cleanup", _stand_in_cleanup)
    # Nothing in the real cache, and this fixture never populates it: both sides read empty, so
    # this reads as "yes, proceed" regardless of what the replaced cleanup would have done.
    assert runner._owns_cached_session(None, "scan-with-a-replaced-cleanup") is True
    ctx = _FakeCoverageContext({"lease_generation": 1})
    assert runner._owns_cached_session(ctx, "scan-x") is True


@pytest.mark.asyncio
async def test_owns_cached_session_reads_the_real_cache(backend: _Backend) -> None:
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "attempt-key-owns-cached"
    try:
        await _create(scan_id, attempt_key="attempt-a")
        a_ctx = _FakeCoverageContext({"broker_launch_id": "attempt-a"})
        b_ctx = _FakeCoverageContext({"broker_launch_id": "attempt-b"})
        # Patches encode_attempt_key's own rendering so the fakes above read as the exact strings
        # the real session was created under, without needing dispatch_seq/lease_generation too.
        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(session_manager, "encode_attempt_key", lambda launch_id, *_a: launch_id)
        try:
            assert runner._owns_cached_session(a_ctx, scan_id) is True
            assert runner._owns_cached_session(b_ctx, scan_id) is False
            # No coverage context at all against a session a REAL identity owns: a genuine
            # mismatch, not a free pass - exact-match, no special case for an empty side, is
            # what keeps this consistent with session_manager.cleanup's own refusal for the
            # identical case (a review round's own finding on this PR).
            assert runner._owns_cached_session(None, scan_id) is False
        finally:
            monkeypatch.undo()
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_cleanup_with_an_attempt_key_still_succeeds_when_nothing_is_cached() -> None:
    """A review round's own P2 finding: an attempt_key given against an absent session must not
    read as "another owner's session," which session_exists lets cleanup (and
    _owns_cached_session, below) tell apart from a real mismatch."""
    assert session_manager.session_exists("never-created") is False
    assert await session_manager.cleanup("never-created", attempt_key="attempt-a") is True


def test_owns_cached_session_is_true_with_nothing_cached_regardless_of_identity() -> None:
    assert session_manager.session_exists("owns-nothing-cached") is False
    ctx = _FakeCoverageContext({"broker_launch_id": "someone"})
    assert runner._owns_cached_session(ctx, "owns-nothing-cached") is True
    assert runner._owns_cached_session(None, "owns-nothing-cached") is True


@pytest.mark.asyncio
async def test_concurrent_create_or_reuse_serializes_on_scan_id(backend: _Backend) -> None:
    """A review round's own third P1: without a lock, two attempts that BOTH miss the cache
    before the long bring-up await can each cache their own bundle, with the second silently
    orphaning the first's container and heartbeat. create_or_reuse now serializes on scan_id, so
    the second caller waits for the first instead of racing its own bring-up."""
    scan_id = "attempt-key-lock"
    backend.gate.clear()  # hold bring-up open so both calls are genuinely in flight together
    try:
        first = asyncio.create_task(
            session_manager.create_or_reuse(
                scan_id, image="img", local_sources=[], attempt_key="attempt-a"
            )
        )
        await asyncio.sleep(0)  # let the first task start and take the lock
        second = asyncio.create_task(
            session_manager.create_or_reuse(
                scan_id, image="img", local_sources=[], attempt_key="attempt-b"
            )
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
        assert session_manager.session_attempt_key(scan_id) == "attempt-a"
    finally:
        backend.gate.set()
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_creation_lock_is_released_once_nobody_still_needs_it(backend: _Backend) -> None:
    """A review round's own P2 finding: the per-scan_id lock dict must not grow by one entry for
    every scan_id a long-running worker ever creates a session for. It also must not drop an
    entry while a waiter still holds a reference to the OLD lock object - that would let a third,
    later caller acquire a brand new lock for the same scan_id concurrently with the waiter still
    running under the old one, reopening the exact race the lock exists to close."""
    scan_id = "attempt-key-lock-cleanup"
    assert scan_id not in session_manager._CREATION_LOCKS
    assert scan_id not in session_manager._CREATION_LOCK_WAITERS
    try:
        backend.gate.clear()
        first = asyncio.create_task(
            session_manager.create_or_reuse(
                scan_id, image="img", local_sources=[], attempt_key="attempt-a"
            )
        )
        await asyncio.sleep(0)
        second = asyncio.create_task(
            session_manager.create_or_reuse(
                scan_id, image="img", local_sources=[], attempt_key="attempt-b"
            )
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
