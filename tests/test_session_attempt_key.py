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
# overlapping its own retry) must never let one tear down the other's cached sandbox session, and
# must never each start their own heartbeat for it. session_manager settles both without trying
# to tell the two attempts apart by identity - several review rounds on an identity-keyed design
# kept finding real gaps, including a regression against the ordinary, legitimate case of a later
# PHASE of the same scan reusing and eventually tearing down the same session. Instead:
# - cleanup takes an optional ``is_current`` guard, checked under the per-scan lock right before
#   evicting the session, with a refusal a no-op. This module never calls the recon control
#   plane itself; the guard is the caller's own closure.
# - the sandbox's own heartbeat belongs to the sandbox, not to any one attempt: create_or_reuse
#   is the only place one is ever started (via an injected ``heartbeat_factory``, under the same
#   per-scan lock), and cleanup's own internal stop is the only place one is ever stopped. There
#   is exactly one per sandbox, so no attempt ever needs to decide whose heartbeat it is.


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
    """Stands in for runner._SandboxHeartbeat: just enough state for a heartbeat_factory to
    hand back and for create_or_reuse/cleanup to touch."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.alive: Any = None
        self.started = False
        self.stop_calls = 0

    def start(self, _name: str) -> None:
        self.started = True

    @property
    def stopped(self) -> bool:
        return not self.started or self.stop_calls > 0

    async def stop(self) -> None:
        self.stop_calls += 1


def _make_heartbeat_factory(made: list[_Heartbeat]) -> Any:
    """A heartbeat_factory that records every heartbeat it hands back, so a test can assert
    exactly how many were ever created for a scan_id."""

    def _factory(existing_path: str) -> _Heartbeat:
        hb = _Heartbeat(existing_path or f"fresh-{len(made)}")
        made.append(hb)
        return hb

    return _factory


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
async def test_create_or_reuse_starts_exactly_one_heartbeat(backend: _Backend) -> None:
    scan_id = "heartbeat-create"
    made: list[_Heartbeat] = []
    try:
        bundle = await _create(scan_id, heartbeat_factory=_make_heartbeat_factory(made))
        assert len(made) == 1
        hb = made[0]
        assert bundle["_heartbeat"] is hb
        assert hb.started is True
        assert bundle["_heartbeat_path"] == hb.path
        del backend  # only needed to register the fake sandbox backend _create relies on
    finally:
        await session_manager.cleanup(scan_id)
        assert made[0].stop_calls == 1


@pytest.mark.asyncio
async def test_reuse_with_a_live_heartbeat_starts_no_second_one(backend: _Backend) -> None:
    scan_id = "heartbeat-reuse-live"
    made: list[_Heartbeat] = []
    try:
        factory = _make_heartbeat_factory(made)
        first = await _create(scan_id, heartbeat_factory=factory)
        second = await _create(scan_id, heartbeat_factory=factory)
        assert second is first
        assert len(made) == 1  # the live heartbeat was reused, never recreated
        del backend  # only needed to register the fake sandbox backend _create relies on
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_reuse_with_a_stopped_heartbeat_starts_a_fresh_one_on_the_same_path(
    backend: _Backend,
) -> None:
    scan_id = "heartbeat-reuse-stopped"
    made: list[_Heartbeat] = []
    try:
        factory = _make_heartbeat_factory(made)
        bundle = await _create(scan_id, heartbeat_factory=factory)
        original_path = made[0].path
        made[0].stop_calls = 1  # simulate a heartbeat that stopped on its own
        reused = await _create(scan_id, heartbeat_factory=factory)
        assert reused is bundle
        assert len(made) == 2
        assert made[1].path == original_path  # same file the sandbox's own backend still names
        assert bundle["_heartbeat"] is made[1]
        del backend  # only needed to register the fake sandbox backend _create relies on
    finally:
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_concurrent_misses_start_exactly_one_heartbeat(backend: _Backend) -> None:
    """The scenario #4803 names: two genuinely concurrent attempts both miss the cache. Without
    the per-scan lock covering heartbeat creation too, each would start its own heartbeat before
    either reached the lock. create_or_reuse now starts the heartbeat under that same lock, so
    the second caller's own create_or_reuse call never even looks at heartbeat_factory - it
    simply gets the first's already-live heartbeat back."""
    scan_id = "heartbeat-concurrent"
    made: list[_Heartbeat] = []
    factory = _make_heartbeat_factory(made)
    backend.gate.clear()
    try:
        first = asyncio.create_task(
            session_manager.create_or_reuse(
                scan_id, image="img", local_sources=[], heartbeat_factory=factory
            )
        )
        await asyncio.sleep(0)
        second = asyncio.create_task(
            session_manager.create_or_reuse(
                scan_id, image="img", local_sources=[], heartbeat_factory=factory
            )
        )
        await asyncio.sleep(0.05)
        assert not second.done()
        backend.gate.set()
        first_bundle = await first
        second_bundle = await second
        assert second_bundle is first_bundle
        assert len(made) == 1
    finally:
        backend.gate.set()
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_a_later_phase_reuses_the_same_heartbeat_and_eventually_tears_down(
    backend: _Backend,
) -> None:
    """The regression a review round found in the now-removed identity-keyed design: a phased
    scan deliberately retains ONE shared sandbox across several phases, each its own activity
    dispatch. Nothing here tracks identity at all, so a later phase reusing the session and
    eventually tearing it down at the end of the LAST phase just works."""
    scan_id = "heartbeat-phase-handoff"
    made: list[_Heartbeat] = []
    factory = _make_heartbeat_factory(made)
    bundle = await _create(scan_id, heartbeat_factory=factory)
    hb = bundle["_heartbeat"]
    hb.alive = None  # phase 1 retains: gives up its own liveness callback, unconditionally

    # Phase 2 reuses the SAME cached session (a different dispatch, same scan_id).
    reused = await _create(scan_id, heartbeat_factory=factory)
    assert reused is bundle
    assert len(made) == 1  # still the one heartbeat the sandbox has ever had
    hb.alive = "phase2-watchdog"

    # Phase 2 is the final phase: its own cleanup_on_exit tears the session down normally.
    torn_down = await session_manager.cleanup(scan_id)
    assert torn_down is True
    assert backend.client.deleted == [backend.session]
    assert hb.stop_calls == 1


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


@pytest.mark.asyncio
async def test_set_heartbeat_alive_with_no_guard_stays_unconditional(backend: _Backend) -> None:
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-alive-unconditional"
    bundle = await _create(scan_id, heartbeat_factory=_make_heartbeat_factory([]))
    hb = bundle["_heartbeat"]
    assert await session_manager.set_heartbeat_alive(scan_id, hb, "watchdog") is True
    assert hb.alive == "watchdog"
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_set_heartbeat_alive_honors_a_refusing_guard(backend: _Backend) -> None:
    """The scenario a review round found: a stale, genuinely concurrent attempt holds the SAME
    heartbeat object a current attempt reads - overwriting its callback would silently disable
    the real owner's own stall detection even though the object itself was never duplicated."""
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-alive-refused"
    bundle = await _create(scan_id, heartbeat_factory=_make_heartbeat_factory([]))
    hb = bundle["_heartbeat"]
    await session_manager.set_heartbeat_alive(scan_id, hb, "real-owner-watchdog")
    refused = await session_manager.set_heartbeat_alive(
        scan_id, hb, "stale-attempts-watchdog", is_current=_never_current
    )
    assert refused is False
    assert hb.alive == "real-owner-watchdog"
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_set_heartbeat_alive_with_a_guard_still_succeeds_when_nothing_is_cached() -> None:
    hb = _Heartbeat("standalone")
    result = await session_manager.set_heartbeat_alive(
        "guard-alive-nothing-cached", hb, "watchdog", is_current=_never_current
    )
    assert result is True
    assert hb.alive == "watchdog"


def _raising_guard() -> bool:
    raise RuntimeError("the lease authority is unreachable")


@pytest.mark.asyncio
async def test_cleanup_fails_closed_when_the_guard_itself_raises(backend: _Backend) -> None:
    """A review round's own finding: a guard that raises must read exactly like one that
    refused, never like an unconfirmed "maybe" a caller's own best-effort await could
    mistake for success."""
    scan_id = "guard-cleanup-raises"
    await _create(scan_id)
    result = await session_manager.cleanup(scan_id, is_current=_raising_guard)
    assert result is False
    assert backend.client.deleted == []
    await session_manager.cleanup(scan_id)  # no guard: still tears down normally afterward


async def _async_current() -> bool:
    return True


def _truthy_non_bool_guard() -> int:
    return 1


def _none_guard() -> None:
    return None


@pytest.mark.asyncio
async def test_cleanup_fails_closed_on_an_unawaited_async_guard(backend: _Backend) -> None:
    """recon#4803 round 4 review: ``is_current`` is documented and typed as a synchronous
    ``Callable[[], bool]``. A caller that mistakenly hands an async def still gets called the
    same way here - never awaited - and the resulting coroutine object is always truthy, so a
    plain truthiness check would grant access without the guard ever actually running. Checked
    by exact identity against ``True`` instead, so this refuses exactly like ``False`` does."""
    scan_id = "guard-cleanup-async-unawaited"
    await _create(scan_id)
    result = await session_manager.cleanup(scan_id, is_current=_async_current)
    assert result is False
    assert backend.client.deleted == []
    await session_manager.cleanup(scan_id)  # no guard: still tears down normally afterward


@pytest.mark.asyncio
async def test_cleanup_fails_closed_on_a_truthy_non_bool_guard(backend: _Backend) -> None:
    scan_id = "guard-cleanup-truthy-non-bool"
    await _create(scan_id)
    result = await session_manager.cleanup(scan_id, is_current=_truthy_non_bool_guard)
    assert result is False
    assert backend.client.deleted == []
    await session_manager.cleanup(scan_id)  # no guard: still tears down normally afterward


@pytest.mark.asyncio
async def test_cleanup_fails_closed_on_a_guard_that_returns_none(backend: _Backend) -> None:
    scan_id = "guard-cleanup-none"
    await _create(scan_id)
    result = await session_manager.cleanup(scan_id, is_current=_none_guard)
    assert result is False
    assert backend.client.deleted == []
    await session_manager.cleanup(scan_id)  # no guard: still tears down normally afterward


@pytest.mark.asyncio
async def test_set_heartbeat_alive_fails_closed_when_the_guard_itself_raises(
    backend: _Backend,
) -> None:
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-alive-raises"
    bundle = await _create(scan_id, heartbeat_factory=_make_heartbeat_factory([]))
    hb = bundle["_heartbeat"]
    await session_manager.set_heartbeat_alive(scan_id, hb, "real-owner-watchdog")
    result = await session_manager.set_heartbeat_alive(
        scan_id, hb, "unconfirmed-watchdog", is_current=_raising_guard
    )
    assert result is False
    assert hb.alive == "real-owner-watchdog"
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_a_refused_guard_creates_no_sandbox_and_no_heartbeat(backend: _Backend) -> None:
    """The PM's own spec for the folded create_or_reuse: a refusal before creation leaves
    nothing behind - no sandbox, no heartbeat, no cache entry - for anyone to clean up."""
    scan_id = "guard-create-refused"
    made: list[_Heartbeat] = []
    with pytest.raises(session_manager.SessionNotCurrentError):
        await _create(
            scan_id, heartbeat_factory=_make_heartbeat_factory(made), is_current=_never_current
        )
    assert made == []
    assert backend.calls == 0
    assert session_manager._SESSION_CACHE.get(scan_id) is None


@pytest.mark.asyncio
async def test_a_refused_guard_never_touches_a_reused_session_either(backend: _Backend) -> None:
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-reuse-refused"
    made: list[_Heartbeat] = []
    factory = _make_heartbeat_factory(made)
    bundle = await _create(scan_id, heartbeat_factory=factory)
    original_hb = made[0]
    original_hb.alive = "real-owner-watchdog"
    with pytest.raises(session_manager.SessionNotCurrentError):
        await _create(scan_id, heartbeat_factory=factory, is_current=_never_current)
    # Untouched: still cached, same heartbeat, same callback - the refused call changed nothing.
    assert session_manager._SESSION_CACHE[scan_id] is bundle
    assert len(made) == 1
    assert original_hb.alive == "real-owner-watchdog"
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_create_or_reuse_installs_the_alive_callback_atomically(backend: _Backend) -> None:
    """No separate claim step: is_current is confirmed and heartbeat_alive installed before the
    SAME call releases its lock, so there is no window for a concurrent cleanup or a replacement
    session to invalidate what the caller thinks it just got. Not via the deferred path
    (_create): a deferred bring-up runs in its own background task and never reaches the
    publish point this test is about within the call itself."""
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-create-atomic"
    made: list[_Heartbeat] = []
    bundle = await session_manager.create_or_reuse(
        scan_id,
        image="img",
        local_sources=[],
        heartbeat_factory=_make_heartbeat_factory(made),
        heartbeat_alive="watchdog",
        is_current=_always_current,
    )
    assert made[0].alive == "watchdog"
    assert bundle["_heartbeat"] is made[0]
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_an_evicted_session_is_never_handed_out_as_if_still_live(backend: _Backend) -> None:
    """A caller cannot be handed a session that is concurrently being torn down: create_or_reuse
    and cleanup share the same per-scan lock, so a cleanup that already ran leaves nothing for a
    later create_or_reuse call to mistake for the dying session - it gets a genuinely fresh one."""
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-evicted-session"
    made: list[_Heartbeat] = []
    factory = _make_heartbeat_factory(made)
    await _create(scan_id, heartbeat_factory=factory)
    first_hb = made[0]
    await session_manager.cleanup(scan_id)
    assert session_manager._SESSION_CACHE.get(scan_id) is None

    second_bundle = await _create(scan_id, heartbeat_factory=factory)
    assert len(made) == 2
    assert second_bundle["_heartbeat"] is not first_hb
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_a_replacement_bundle_is_never_mistaken_for_an_earlier_one(backend: _Backend) -> None:
    """A caller that captured an earlier bundle, torn down and replaced since, must not mistake
    the NEW bundle's heartbeat for the one it originally held - exercised here the same way
    runner.py would notice: by identity, not just by scan_id."""
    del backend  # only needed to register the fake sandbox backend _create relies on
    scan_id = "guard-replacement-bundle"
    made: list[_Heartbeat] = []
    factory = _make_heartbeat_factory(made)
    first_bundle = await _create(scan_id, heartbeat_factory=factory)
    first_hb = first_bundle["_heartbeat"]
    await session_manager.cleanup(scan_id)

    replacement_bundle = await _create(scan_id, heartbeat_factory=factory)
    assert replacement_bundle is not first_bundle
    assert replacement_bundle["_heartbeat"] is not first_hb
    assert session_manager._SESSION_CACHE[scan_id] is replacement_bundle
    await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_a_lease_flip_during_bring_up_discards_the_result(backend: _Backend) -> None:
    """The PM's own follow-up finding: the per-scan lock only protects against a concurrent
    LOCAL caller, never against the external lease authority changing its mind during the
    real, genuinely slow bring-up. is_current is checked again right before publishing."""
    scan_id = "guard-lease-flips"
    made: list[_Heartbeat] = []
    calls = {"n": 0}

    def flipping_guard() -> bool:
        calls["n"] += 1
        return calls["n"] == 1  # current for the early check, stale by the time of the recheck

    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.create_or_reuse(
            scan_id,
            image="img",
            local_sources=[],
            heartbeat_factory=_make_heartbeat_factory(made),
            is_current=flipping_guard,
        )
    assert session_manager._SESSION_CACHE.get(scan_id) is None
    assert made and made[0].stop_calls == 1  # discarded, not leaked
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_heartbeat_alive_stays_unconditional_through_a_slow_bring_up(
    backend: _Backend,
) -> None:
    """heartbeat_alive is the AGENT's own progress watchdog; there is no agent running yet
    during bring-up, so installing it early could make a merely slow (or failing) bring-up
    look stalled and get reaped. It stays at the heartbeat's own None default until bring-up
    has actually succeeded, installed only right before the bundle publishes."""
    scan_id = "guard-slow-bring-up"
    made: list[_Heartbeat] = []
    backend.gate.clear()
    task = asyncio.create_task(
        session_manager.create_or_reuse(
            scan_id,
            image="img",
            local_sources=[],
            heartbeat_factory=_make_heartbeat_factory(made),
            heartbeat_alive="watchdog",
        )
    )
    try:
        await asyncio.sleep(0.05)
        assert made and made[0].alive is None  # still unconditional while bring-up is in flight
        backend.gate.set()
        bundle = await task
        assert bundle["_heartbeat"].alive == "watchdog"
    finally:
        backend.gate.set()
        await session_manager.cleanup(scan_id)


@pytest.mark.asyncio
async def test_a_lease_flip_during_bring_up_closes_the_caido_client(
    backend: _Backend, monkeypatch: pytest.MonkeyPatch
) -> None:
    """recon#4814: the publish-time discard branch (same scenario as
    test_a_lease_flip_during_bring_up_discards_the_result) must close caido_client before
    discarding the sandbox, same as every other discard/cleanup path in this module - or its
    scheduled CaidoBootstrapHandle task outlives the sandbox being deleted out from under it."""
    scan_id = "guard-lease-flip-closes-caido"
    closed: list[Any] = []
    real_aclose = session_manager.CaidoBootstrapHandle.aclose

    async def _tracking_aclose(self: Any) -> None:
        closed.append(self)
        await real_aclose(self)

    monkeypatch.setattr(session_manager.CaidoBootstrapHandle, "aclose", _tracking_aclose)

    calls = {"n": 0}

    def flipping_guard() -> bool:
        calls["n"] += 1
        return calls["n"] == 1  # current for the early check, stale by the time of the recheck

    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.create_or_reuse(
            scan_id, image="img", local_sources=[], is_current=flipping_guard
        )
    assert closed  # the scheduled caido bootstrap was closed, not leaked
    assert session_manager._SESSION_CACHE.get(scan_id) is None
    assert backend.client.deleted == [backend.session]


@pytest.mark.asyncio
async def test_deferred_bring_up_rejects_a_heartbeat_alive_callback(backend: _Backend) -> None:
    """recon#4814 (dormant gap): the deferred branch caches and returns the heartbeat without
    ever installing a liveness callback on it, so a watchdog would run unconditionally forever
    even once bring-up succeeds. No caller combines these today - refuse the combination
    explicitly rather than silently losing the callback."""
    scan_id = "guard-defer-rejects-heartbeat-alive"
    with pytest.raises(ValueError, match="heartbeat_alive"):
        await session_manager.create_or_reuse(
            scan_id,
            image="img",
            local_sources=[],
            defer=True,
            heartbeat_alive="watchdog",
        )
    assert session_manager._SESSION_CACHE.get(scan_id) is None
    assert backend.client.deleted == []
