"""Cancellation cannot leave an unsent call's admission behind."""

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from strix.core.budget_reservation import ReservationPendingError, wait_for_reservation


@pytest.mark.asyncio
async def test_a_completed_reservation_is_returned():
    released = []
    assert await wait_for_reservation(lambda _cancelled: 7, released.append) == 7
    assert released == []


@pytest.mark.asyncio
async def test_cancellation_releases_a_late_reservation():
    started = threading.Event()
    proceed = threading.Event()
    released = threading.Event()

    def reserve(_cancelled):
        started.set()
        assert proceed.wait(2)
        return 7

    task = asyncio.create_task(wait_for_reservation(reserve, lambda _value: released.set()))
    try:
        assert await asyncio.to_thread(started.wait, 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        proceed.set()
    assert await asyncio.to_thread(released.wait, 1)


@pytest.mark.asyncio
async def test_pending_reservations_retry_without_blocking_a_worker():
    calls = 0

    def reserve(_cancelled):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ReservationPendingError
        return 7

    assert await wait_for_reservation(reserve, lambda _value: None) == 7
    assert calls == 2


@pytest.mark.asyncio
async def test_cancelled_queued_reservation_never_runs():
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(executor)
    started = threading.Event()
    proceed = threading.Event()
    called = threading.Event()

    def occupy_worker():
        started.set()
        proceed.wait(2)

    executor.submit(occupy_worker)
    try:
        for _ in range(100):
            if started.is_set():
                break
            await asyncio.sleep(0.01)
        assert started.is_set()
        task = asyncio.create_task(wait_for_reservation(lambda _c: called.set(), lambda _r: None))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        proceed.set()
    await asyncio.sleep(0.1)
    assert not called.is_set()


@pytest.mark.asyncio
async def test_cancel_after_admission_releases_the_original_ticket(monkeypatch):
    original_shield = asyncio.shield
    caller = asyncio.current_task()
    released = threading.Event()
    tickets = []
    main_thread = threading.get_ident()
    cleanup_threads = []

    def cancel_at_handoff(task):
        protected = original_shield(task)
        task.add_done_callback(lambda _done: caller.cancel())
        return protected

    def release(ticket):
        tickets.append(ticket)
        cleanup_threads.append(threading.get_ident())
        released.set()

    monkeypatch.setattr(asyncio, "shield", cancel_at_handoff)
    ticket = (("run-1", "scan", 2), 7, 512)
    with pytest.raises(asyncio.CancelledError):
        await wait_for_reservation(lambda _cancelled: ticket, release)
    assert await asyncio.to_thread(released.wait, 1)
    assert tickets == [ticket] and cleanup_threads != [main_thread]


@pytest.mark.asyncio
async def test_cancel_releases_when_cleanup_thread_cannot_start(monkeypatch):
    original_shield = asyncio.shield
    caller = asyncio.current_task()
    released = []

    def cancel_at_handoff(task):
        protected = original_shield(task)

        def cancel(_done):
            def fail_start(_thread):
                raise RuntimeError("thread limit")

            patch.setattr(threading.Thread, "start", fail_start)
            caller.cancel()

        task.add_done_callback(cancel)
        return protected

    with monkeypatch.context() as patch:
        patch.setattr(asyncio, "shield", cancel_at_handoff)
        with pytest.raises(asyncio.CancelledError):
            await wait_for_reservation(lambda _cancelled: ("attempt-2", 7), released.append)
    assert released == [("attempt-2", 7)]
