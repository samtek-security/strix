"""A kept-alive connection that a proxy hop stopped answering must not hang a model call.

The fake endpoint below answers the first request on a connection and then
reads, and acknowledges, every later request on that connection without ever
replying, the way a proxy hop that dropped its upstream side behaves. A new
connection is answered at once.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

import httpx
import pytest
from agents.models import openai_provider
from openai import AsyncOpenAI, DefaultAsyncHttpxClient

from strix.config import loader
from strix.config.models import _with_timeouts, configure_sdk_model_defaults
from strix.core import runner
from strix.llm import model_http


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable


pytestmark = pytest.mark.timeout(30)

_REPLY = json.dumps(
    {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 0,
        "model": "gw-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
    }
).encode()


class _Endpoint:
    """Counts connections and requests; ``answers(conn, nth)`` picks which get a reply."""

    def __init__(
        self, answers: Callable[[int, int], bool], *, hold_until_connections: int = 0
    ) -> None:
        self.answers = answers
        # No reply goes out before this many connections are open, so a test that needs two
        # connections gets them however the event loop schedules the requests.
        self._hold_until = hold_until_connections
        self._opened = asyncio.Event()
        self._unanswered_seen = asyncio.Event()
        self.connections = 0
        self.requests = 0
        self.unanswered = 0
        self.url = ""
        self._server: asyncio.Server | None = None
        self._writers: list[asyncio.StreamWriter] = []

    async def saw_unanswered(self) -> None:
        """Returns once the endpoint has read a request it will not answer. The client can give up
        before a loaded endpoint gets to it, so a count checked straight after the timeout races."""
        await asyncio.wait_for(self._unanswered_seen.wait(), 10)

    async def __aenter__(self) -> Self:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        port = self._server.sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{port}/v1"
        return self

    async def __aexit__(self, *_exc: object) -> None:
        assert self._server is not None
        self._server.close()
        for writer in self._writers:
            writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._server.wait_closed(), 2)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = self.connections
        self.connections += 1
        if self.connections >= self._hold_until:
            self._opened.set()
        self._writers.append(writer)
        nth = 0
        with contextlib.suppress(ConnectionError, asyncio.IncompleteReadError):
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                length = 0
                for line in head.decode("latin-1").split("\r\n"):
                    name, _, value = line.partition(":")
                    if name.strip().lower() == "content-length":
                        length = int(value)
                await reader.readexactly(length)
                self.requests += 1
                await self._opened.wait()
                if not self.answers(conn, nth):
                    self.unanswered += 1
                    self._unanswered_seen.set()
                    await reader.read()  # until the client gives up and closes
                    return
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Content-Length: " + str(len(_REPLY)).encode() + b"\r\n\r\n" + _REPLY
                )
                await writer.drain()
                nth += 1


def _reused_connections_go_dead(_conn: int, nth: int) -> bool:
    return nth == 0


def _always(_conn: int, _nth: int) -> bool:
    return True


def _never(_conn: int, _nth: int) -> bool:
    return False


def _client(base_url: str, http_client: httpx.AsyncClient) -> AsyncOpenAI:
    return AsyncOpenAI(api_key="tok", base_url=base_url, max_retries=0, http_client=http_client)


async def _ask(client: AsyncOpenAI) -> str | None:
    reply = await client.chat.completions.create(
        model="gw-model", messages=[{"role": "user", "content": "hi"}]
    )
    return reply.choices[0].message.content


_STALL_BOUND = 0.5


@contextlib.asynccontextmanager
async def _guarded() -> AsyncIterator[tuple[httpx.AsyncClient, model_http.FreshPoolTransport]]:
    # Unbounded until a test sets the bound just before the request it expects to stall: a loaded
    # host can take longer than the bound to answer a healthy request, which is not a stall.
    transport = model_http.FreshPoolTransport(first_byte_timeout=None, keepalive_expiry=30)
    client = DefaultAsyncHttpxClient(transport=transport)
    try:
        yield client, transport
    finally:
        await client.aclose()


async def _stall(client: AsyncOpenAI, transport: model_http.FreshPoolTransport) -> BaseException:
    """Send the request the endpoint leaves unanswered, under the first-byte bound only."""
    transport.first_byte_timeout = _STALL_BOUND
    try:
        with pytest.raises(Exception) as caught:  # the SDK wraps the timeout
            await asyncio.wait_for(_ask(client), 10)
    finally:
        transport.first_byte_timeout = None
    return caught.value


async def test_without_the_guard_a_reused_dead_connection_hangs_the_call() -> None:
    # The failure being fixed: the default client keeps waiting on the dead socket.
    async with _Endpoint(_reused_connections_go_dead) as endpoint:
        http_client = DefaultAsyncHttpxClient()
        try:
            client = _client(endpoint.url, http_client)
            assert await _ask(client) == "ok"
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(_ask(client), 3)
        finally:
            await http_client.aclose()


async def test_a_stalled_request_fails_fast_and_the_next_one_gets_a_fresh_connection() -> None:
    async with (
        _Endpoint(_reused_connections_go_dead) as endpoint,
        _guarded() as (http_client, transport),
    ):
        client = _client(endpoint.url, http_client)
        assert await _ask(client) == "ok"
        started = time.monotonic()
        caught = await _stall(client, transport)
        # Ended by the bound, well before the 10 s outer wait would have.
        assert _STALL_BOUND <= time.monotonic() - started < 5
        assert isinstance(caught.__cause__ or caught, httpx.ReadTimeout)
        await endpoint.saw_unanswered()
        # Never sent again here: the caller's spend accounting decides on a resend.
        assert (endpoint.requests, endpoint.unanswered) == (2, 1)
        assert await asyncio.wait_for(_ask(client), 10) == "ok"
        assert endpoint.connections == 2


async def test_after_a_stall_no_request_lands_on_the_other_dead_connections() -> None:
    # Two idle connections, both dead. Without the new pool the next request picks the other one.
    endpoint = _Endpoint(_reused_connections_go_dead, hold_until_connections=2)
    async with endpoint, _guarded() as (http_client, transport):
        client = _client(endpoint.url, http_client)
        assert await asyncio.gather(_ask(client), _ask(client)) == ["ok", "ok"]
        assert endpoint.connections == 2
        await _stall(client, transport)
        # Unbounded now, so a request on the other dead connection would hang to the outer wait.
        assert await asyncio.wait_for(_ask(client), 10) == "ok"
        await endpoint.saw_unanswered()
        assert (endpoint.connections, endpoint.unanswered) == (3, 1)


async def test_a_stall_leaves_other_replies_on_the_old_pool_alone() -> None:
    transport = model_http.FreshPoolTransport(first_byte_timeout=5, keepalive_expiry=30)
    async with _Endpoint(_always) as endpoint:
        async with DefaultAsyncHttpxClient(transport=transport) as http_client:
            request = http_client.build_request("POST", endpoint.url + "/chat", content=b"{}")
            response = await http_client.send(request, stream=True)
            transport.rotate()
            # The reply that was already under way still reads to the end.
            assert json.loads(await response.aread())["model"] == "gw-model"
            await response.aclose()
            assert (
                await http_client.post(endpoint.url + "/chat", content=b"{}")
            ).status_code == 200
        assert endpoint.connections == 2


def test_a_changed_keepalive_applies_to_the_next_pool() -> None:
    transport = model_http.FreshPoolTransport(first_byte_timeout=5, keepalive_expiry=30)
    first = transport._pool.transport
    transport.configure(first_byte_timeout=7, keepalive_expiry=30)
    assert transport._pool.transport is first
    assert transport.first_byte_timeout == 7
    transport.configure(first_byte_timeout=7, keepalive_expiry=2)
    pool = transport._pool.transport
    assert pool is not first
    assert isinstance(pool, httpx.AsyncHTTPTransport)
    assert pool._pool._keepalive_expiry == 2


async def test_install_rides_the_shared_client_and_rotate_drops_its_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in model_http._PROXY_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(openai_provider, "_http_client", None)
    monkeypatch.setattr(model_http, "_installed", None)
    # Nothing stalls here, so the bound only has to outlast a loaded host.
    assert model_http.install(first_byte_timeout=30, keepalive_expiry=30)
    shared = openai_provider.shared_http_client()
    assert model_http.install(first_byte_timeout=30, keepalive_expiry=30)
    assert openai_provider.shared_http_client() is shared
    try:
        async with _Endpoint(_always) as endpoint:
            client = _client(endpoint.url, shared)
            assert await _ask(client) == "ok"
            assert await _ask(client) == "ok"
            assert endpoint.connections == 1
            # What a run start (a resume included) does: the next call opens a new connection.
            model_http.rotate()
            assert await _ask(client) == "ok"
            assert endpoint.connections == 2
    finally:
        await shared.aclose()


def test_install_keeps_the_default_client_when_a_proxy_is_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setattr(openai_provider, "_http_client", None)
    monkeypatch.setattr(model_http, "_installed", None)
    assert not model_http.install(first_byte_timeout=0.5, keepalive_expiry=30)
    assert openai_provider._http_client is None


def test_the_settings_bound_the_first_byte_and_keepalive(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(model_http, "install", lambda **kw: seen.update(kw) or True)
    monkeypatch.setattr(loader, "_override", tmp_path / "cli-config.json")
    monkeypatch.setenv("LLM_FIRST_BYTE_TIMEOUT", "75")
    monkeypatch.setenv("LLM_KEEPALIVE_EXPIRY", "3")
    monkeypatch.setattr(loader, "_cached", None)
    configure_sdk_model_defaults(loader.load_settings())
    assert seen == {"first_byte_timeout": 75.0, "keepalive_expiry": 3.0}
    monkeypatch.setenv("LLM_FIRST_BYTE_TIMEOUT", "0")
    monkeypatch.setattr(loader, "_cached", None)
    configure_sdk_model_defaults(loader.load_settings())
    assert seen["first_byte_timeout"] is None


async def test_every_run_start_moves_to_a_fresh_pool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A stall-watchdog resume re-enters the run in the same process.
    class _StopError(Exception):
        pass

    calls: list[str] = []

    def rotated() -> None:
        calls.append("rotate")
        raise _StopError

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(runner, "setup_scan_logging", lambda _run_dir: lambda: None)
    monkeypatch.setattr(
        runner, "configure_sdk_model_defaults", lambda _s: calls.append("configure")
    )
    monkeypatch.setattr(model_http, "rotate", rotated)
    for _ in range(2):
        with pytest.raises(_StopError):
            await runner._run_scan(scan_config={}, scan_id="scan-pool", image="img")
    assert calls == ["configure", "rotate"] * 2


async def test_a_stream_timeout_moves_later_requests_to_a_fresh_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rotations: list[None] = []
    monkeypatch.setattr(model_http, "rotate", lambda: rotations.append(None))

    async def silent() -> AsyncIterator[Any]:
        await asyncio.sleep(30)
        yield None

    with pytest.raises(TimeoutError):
        async for _ in _with_timeouts(silent(), first_event=0.2):
            pass
    assert len(rotations) == 1


def test_the_suite_never_persists_into_the_users_settings_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = Path.home() / ".recon" / "cli-config.json"
    # Checked before the write, so a broken isolation fails here instead of touching it.
    assert not loader._DEFAULT_PATH.is_relative_to(real.parent)
    monkeypatch.setattr(loader, "_override", None)
    monkeypatch.setenv("LLM_STREAM_TOTAL_TIMEOUT", "4321")
    before = real.read_bytes() if real.exists() else None
    loader.persist_current()
    assert "4321" in loader._DEFAULT_PATH.read_text()
    assert (real.read_bytes() if real.exists() else None) == before
