"""Cancellation cannot leave an unsent call's admission behind."""

import asyncio
import threading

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
