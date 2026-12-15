# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The HTTP client behind native-route model calls.

A proxy hop can stop answering on a kept-alive connection without closing it:
every byte the client sends is acknowledged and nothing ever comes back. The
request timeout does not help, since it bounds each read and a model reply
may legitimately take minutes, and every retry on the same pool can land on
another dead connection.

So each request must see response headers within ``LLM_FIRST_BYTE_TIMEOUT``.
A request that does not fails as a read timeout, and the whole pool is
retired so the next request opens a new connection. The request is not sent
again here: a provider may have accepted it, and only the caller's spend
accounting can decide that a second send fits. The turn retry
(:mod:`strix.llm.turn_retry`) sends the turn once more, through that
accounting, on the fresh pool. Each run start, a resume included, also moves
to a fresh pool, so a run never inherits the previous run's connections.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import os
from typing import TYPE_CHECKING

import httpx
from agents.models import openai_provider
from openai import DefaultAsyncHttpxClient


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable


logger = logging.getLogger(__name__)

# The SDK's own default limits, with an explicit keep-alive expiry.
_MAX_CONNECTIONS = 1000
_MAX_KEEPALIVE = 100
_PROXY_ENV = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")


class _Pool:
    def __init__(self, transport: httpx.AsyncBaseTransport) -> None:
        self.transport = transport
        self.active = 0
        self.retired = False


class _TrackedStream(httpx.AsyncByteStream):
    def __init__(
        self, inner: httpx.AsyncByteStream, release: Callable[[], Awaitable[None]]
    ) -> None:
        self._inner = inner
        self._release = release
        self._released = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._inner:
            yield chunk

    async def aclose(self) -> None:
        try:
            await self._inner.aclose()
        finally:
            if not self._released:
                self._released = True
                await self._release()


class FreshPoolTransport(httpx.AsyncBaseTransport):
    """Bounds the wait for response headers and swaps a stalled pool for a fresh one.

    A retired pool keeps serving the replies already under way on it and is
    closed when the last of them ends, so one stalled request does not cut
    off other agents' healthy streams.
    """

    def __init__(self, *, first_byte_timeout: float | None, keepalive_expiry: float) -> None:
        self.first_byte_timeout = first_byte_timeout
        self._keepalive_expiry = keepalive_expiry
        self._pool = _Pool(self._new_transport())

    def _new_transport(self) -> httpx.AsyncBaseTransport:
        limits = httpx.Limits(
            max_connections=_MAX_CONNECTIONS,
            max_keepalive_connections=_MAX_KEEPALIVE,
            keepalive_expiry=self._keepalive_expiry,
        )
        return httpx.AsyncHTTPTransport(limits=limits)

    def configure(self, *, first_byte_timeout: float | None, keepalive_expiry: float) -> None:
        self.first_byte_timeout = first_byte_timeout
        if keepalive_expiry != self._keepalive_expiry:
            self._keepalive_expiry = keepalive_expiry
            self.rotate()

    def rotate(self) -> None:
        """Send every later request over new connections."""
        old, self._pool = self._pool, _Pool(self._new_transport())
        old.retired = True
        if old.active == 0:
            _close_soon(old.transport)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        pool = self._pool
        pool.active += 1
        try:
            async with asyncio.timeout(self.first_byte_timeout):
                response = await pool.transport.handle_async_request(request)
        except TimeoutError:
            await self._release(pool)
            if pool is self._pool:
                self.rotate()
            logger.warning(
                "model request to %s sent no response headers within %.0fs; "
                "later requests use new connections",
                request.url.host,
                self.first_byte_timeout or 0,
            )
            raise httpx.ReadTimeout(
                f"no response headers within {self.first_byte_timeout or 0:.0f}s "
                "(LLM_FIRST_BYTE_TIMEOUT)",
                request=request,
            ) from None
        except BaseException:
            await self._release(pool)
            raise
        assert isinstance(response.stream, httpx.AsyncByteStream)
        response.stream = _TrackedStream(response.stream, functools.partial(self._release, pool))
        return response

    async def _release(self, pool: _Pool) -> None:
        pool.active -= 1
        if pool.retired and pool.active == 0:
            await pool.transport.aclose()

    async def aclose(self) -> None:
        self._pool.retired = True
        await self._pool.transport.aclose()


def _close_soon(transport: httpx.AsyncBaseTransport) -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # Idle connections only; nothing is reading them, and the sockets
        # close when the pool is collected.
        return
    task = loop.create_task(transport.aclose())
    _closing.add(task)
    task.add_done_callback(_closing.discard)


_closing: set[asyncio.Task[None]] = set()


_installed: tuple[httpx.AsyncClient, FreshPoolTransport] | None = None


def install(*, first_byte_timeout: float | None, keepalive_expiry: float) -> bool:
    """Make the SDK's shared HTTP client ride a :class:`FreshPoolTransport`.

    Idempotent: a later call keeps the client, which every model already
    holds, and only updates its settings. Returns whether the transport is in
    place.
    """
    global _installed  # noqa: PLW0603
    # The SDK has no setter for its shared client.
    current = openai_provider._http_client  # pyright: ignore[reportPrivateUsage]
    if _installed is not None and current is _installed[0]:
        _installed[1].configure(
            first_byte_timeout=first_byte_timeout, keepalive_expiry=keepalive_expiry
        )
        return True
    if any(os.environ.get(name) for name in _PROXY_ENV):
        # An explicit transport would bypass the proxy the environment names.
        logger.warning("a proxy is configured; model calls keep the SDK's default HTTP client")
        return False
    if current is not None:
        logger.warning("the SDK's shared HTTP client already exists; replacing it")
    transport = FreshPoolTransport(
        first_byte_timeout=first_byte_timeout, keepalive_expiry=keepalive_expiry
    )
    client = DefaultAsyncHttpxClient(transport=transport)
    openai_provider._http_client = client  # pyright: ignore[reportPrivateUsage]
    _installed = (client, transport)
    return True


def rotate() -> None:
    """Retire the shared pool, if this module installed it."""
    if _installed is not None:
        _installed[1].rotate()
