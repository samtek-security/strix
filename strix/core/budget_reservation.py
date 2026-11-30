# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Cancellation-safe admission for a blocking model budget reservation."""

from __future__ import annotations

import asyncio
import logging
import threading
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)


class ReservationPendingError(Exception):
    """Another call holds the budget needed by this request."""


async def wait_for_reservation[T](
    reserve: Callable[[threading.Event], T], release: Callable[[T], None]
) -> T:
    """Return an admission, releasing it if cancellation wins before it is handed off."""
    cancelled = threading.Event()
    lock = threading.Lock()
    ready: list[T] = []

    def acquire() -> T:
        if cancelled.is_set():
            raise asyncio.CancelledError
        result = reserve(cancelled)
        with lock:
            abandoned = cancelled.is_set()
            if not abandoned:
                ready.append(result)
        if abandoned:
            release(result)
            raise asyncio.CancelledError
        return result

    while True:
        task = asyncio.create_task(asyncio.to_thread(acquire))
        try:
            result = await asyncio.shield(task)
        except ReservationPendingError:
            await asyncio.sleep(0.25)
        except asyncio.CancelledError:
            with lock:
                cancelled.set()
                abandoned = ready[:]
                ready.clear()
            if abandoned:
                try:
                    threading.Thread(target=release, args=(abandoned[0],), daemon=False).start()
                except RuntimeError:
                    try:
                        release(abandoned[0])
                    except Exception:
                        logger.exception("could not release an abandoned reservation")

            def consume(done: asyncio.Task[T]) -> None:
                if not done.cancelled():
                    done.exception()

            task.add_done_callback(consume)
            raise
        else:
            with lock:
                ready.clear()
            return result
