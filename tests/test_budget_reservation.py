"""Cancellation cannot leave an unsent call's admission behind."""

import asyncio
import threading

import pytest

from strix.core.budget_reservation import wait_for_reservation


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
        proceed.wait()
        return 7

    task = asyncio.create_task(wait_for_reservation(reserve, lambda _value: released.set()))
    assert await asyncio.to_thread(started.wait, 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    proceed.set()
    assert await asyncio.to_thread(released.wait, 1)
