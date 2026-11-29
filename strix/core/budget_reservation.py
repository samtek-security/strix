# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Cancellation-safe admission for a blocking model budget reservation."""

from __future__ import annotations

import asyncio
import threading
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable


async def wait_for_reservation[T](
    reserve: Callable[[threading.Event], T], release: Callable[[T], None]
) -> T:
    """Return an admission, releasing it if cancellation wins before it is handed off."""
    cancelled = threading.Event()
    lock = threading.Lock()
    ready: list[T] = []

    def acquire() -> T:
        result = reserve(cancelled)
        with lock:
            abandoned = cancelled.is_set()
            if not abandoned:
                ready.append(result)
        if abandoned:
            release(result)
            raise asyncio.CancelledError
        return result

    task = asyncio.create_task(asyncio.to_thread(acquire))
    try:
        result = await asyncio.shield(task)
    except asyncio.CancelledError:
        with lock:
            cancelled.set()
            abandoned = ready[:]
            ready.clear()
        if abandoned:
            await asyncio.to_thread(release, abandoned[0])

        def consume(done: asyncio.Task) -> None:
            if not done.cancelled():
                done.exception()

        task.add_done_callback(consume)
        raise
    else:
        with lock:
            ready.clear()
        return result
