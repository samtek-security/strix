"""Tests for the model-stream idle watchdog.

A turn that streams a few tokens and then goes silent is not covered by the
request timeout: the read timeout resets on every byte, keepalives included.
The watchdog bounds the gap between events so the turn fails and can be
retried instead of parking the agent forever.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING, Any

import pytest
from agents.model_settings import ModelSettings
from agents.models.interface import Model, ModelTracing
from agents.models.openai_chatcompletions import OpenAIChatCompletionsModel
from agents.models.openai_responses import OpenAIResponsesModel
from openai import AsyncOpenAI

from strix.config import loader
from strix.config.loader import load_settings
from strix.config.models import StrixProvider, _TurnGuardModel, _with_timeouts
from strix.llm import request_log, turn_retry


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator


_STALL_SECONDS = 30.0


def _chunk(text: str) -> bytes:
    payload = {
        "id": "chatcmpl-1",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gw-model",
        "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": None}],
    }
    return b"data: " + json.dumps(payload).encode() + b"\n\n"


class _StallingHandler(BaseHTTPRequestHandler):
    """Streams a couple of tokens, then stops producing anything."""

    stop = threading.Event()

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(_chunk("Now"))
        self.wfile.write(_chunk(" spawning"))
        self.wfile.flush()
        self.stop.wait(_STALL_SECONDS)


@contextlib.contextmanager
def _serve(handler: type[_StallingHandler]) -> Iterator[str]:
    handler.stop.clear()
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1"
    finally:
        handler.stop.set()
        server.shutdown()
        server.server_close()


@pytest.fixture
def stalling_gateway() -> Iterator[str]:
    with _serve(_StallingHandler) as base_url:
        yield base_url


class _ServedByRelace(OpenAIChatCompletionsModel):
    async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
        request_log.record_upstream_provider("Relace")
        async for event in super().stream_response(*args, **kwargs):
            yield event


def _stream(base_url: str, *, idle_timeout: float | None) -> AsyncIterator[Any]:
    client = AsyncOpenAI(api_key="tok", base_url=base_url, max_retries=0, timeout=_STALL_SECONDS)
    inner: Model = request_log.RequestLoggingModel(
        _ServedByRelace(model="gw-model", openai_client=client),
        model_name="gw-model",
        provider="openai",
        base_url=base_url,
    )
    return _turn(_TurnGuardModel(inner, stream_idle_timeout=idle_timeout))


def _turn(model: Model) -> AsyncIterator[Any]:
    return model.stream_response(
        None,
        "go",
        ModelSettings(),
        [],
        None,
        [],
        ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )


async def _drain(base_url: str, *, idle_timeout: float | None) -> list[Any]:
    return [event async for event in _stream(base_url, idle_timeout=idle_timeout)]


@pytest.mark.asyncio
async def test_stalled_stream_hangs_without_the_watchdog(stalling_gateway: str) -> None:
    # Repro: tokens arrive, then nothing. Un-watched, the turn just sits there;
    # the request timeout is far away and would reset on any keepalive byte.
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(_drain(stalling_gateway, idle_timeout=None), timeout=2)


@pytest.mark.asyncio
async def test_stalled_stream_is_abandoned_by_the_watchdog(stalling_gateway: str) -> None:
    logged: list[request_log.LlmRequestEvent] = []
    request_log.register_sink(logged.append)
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError, match="stream_idle_timeout"):
            await _drain(stalling_gateway, idle_timeout=1)
    finally:
        request_log.unregister_sink(logged.append)

    assert time.monotonic() - started < _STALL_SECONDS
    # The request log can tell our timeout from a shutdown.
    assert [
        (e.error_type, (e.details or {}).get("upstream_provider"), e.error_message) for e in logged
    ] == [
        (
            "stream_idle_timeout",
            "Relace",
            "attempt cancelled before the reply was consumed: strix:stream_idle_timeout",
        )
    ]


class _OpenAfterReplyHandler(_StallingHandler):
    """Sends a whole Responses API reply, then never ends the stream."""

    status = "completed"

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        kind = f"response.{self.status}"
        response = {
            "id": "resp_1",
            "object": "response",
            "created_at": 0,
            "model": "gw-model",
            "status": self.status,
            "output": [
                {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "status": self.status,
                    "content": [{"type": "output_text", "text": "done", "annotations": []}],
                }
            ],
            "tool_choice": "auto",
            "tools": [],
            "parallel_tool_calls": False,
            "usage": {
                "input_tokens": 100,
                "output_tokens": 7,
                "total_tokens": 107,
                "input_tokens_details": {"cached_tokens": 40, "cache_write_tokens": 0},
                "output_tokens_details": {"reasoning_tokens": 0},
            },
        }
        if self.status == "incomplete":
            response["incomplete_details"] = {"reason": "max_output_tokens"}
        event = {"type": kind, "sequence_number": 0, "response": response}
        self.wfile.write(f"event: {kind}\ndata: {json.dumps(event)}\n\n".encode())
        self.wfile.flush()
        self.stop.wait(_STALL_SECONDS)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "finish_reason"),
    [("completed", "completed"), ("incomplete", "incomplete:max_output_tokens")],
)
async def test_a_reply_on_a_stream_left_open_is_logged_as_the_reply(
    monkeypatch: pytest.MonkeyPatch, status: str, finish_reason: str
) -> None:
    monkeypatch.setattr(_OpenAfterReplyHandler, "status", status)
    logged: list[request_log.LlmRequestEvent] = []
    request_log.register_sink(logged.append)
    token = turn_retry.bind(turn_retry.Scope(turn_retry.RetryLedger(), "root", lambda _: False))
    try:
        with _serve(_OpenAfterReplyHandler) as base_url:
            client = AsyncOpenAI(api_key="tok", base_url=base_url, max_retries=0)
            inner = request_log.RequestLoggingModel(
                OpenAIResponsesModel(model="gw-model", openai_client=client),
                model_name="gw-model",
                provider="openai",
                base_url=base_url,
            )
            guarded = _TurnGuardModel(inner, stream_idle_timeout=0.5)
            events = [event async for event in _turn(guarded)]
    finally:
        turn_retry.reset(token)
        request_log.unregister_sink(logged.append)

    assert [event.type for event in events] == [f"response.{status}"]
    [entry] = logged
    assert (entry.outcome, entry.error_type, entry.error_message) == ("success", None, None)
    assert (entry.status_code, entry.response_id) == (200, "resp_1")
    assert (entry.input_tokens, entry.output_tokens, entry.cached_input_tokens) == (100, 7, 40)
    assert entry.finish_reason == finish_reason


@pytest.mark.asyncio
async def test_events_keep_flowing_while_the_stream_is_alive() -> None:
    async def _live() -> AsyncIterator[Any]:
        for i in range(5):
            await asyncio.sleep(0.05)
            yield f"event-{i}"

    seen: list[Any] = [event async for event in _with_timeouts(_live(), idle=1.0)]

    assert seen == [f"event-{i}" for i in range(5)]


@pytest.mark.asyncio
async def test_first_event_and_whole_stream_are_bounded() -> None:
    async def _slow_start() -> AsyncIterator[Any]:
        await asyncio.sleep(_STALL_SECONDS)
        yield "late"

    async def _endless() -> AsyncIterator[Any]:
        while True:
            await asyncio.sleep(0.05)
            yield "event"

    with pytest.raises(TimeoutError, match="stream_first_event_timeout"):
        [event async for event in _with_timeouts(_slow_start(), idle=5, first_event=0.2)]
    with pytest.raises(TimeoutError, match="stream_idle_timeout"):
        [event async for event in _with_timeouts(_slow_start(), idle=0.2)]
    with pytest.raises(TimeoutError, match="stream_total_timeout"):
        [event async for event in _with_timeouts(_endless(), idle=5, total=0.3)]


@pytest.fixture
def _reset_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for key in (
        "STRIX_LLM",
        "LLM_DISABLE_STREAMING",
        "LLM_STREAM_IDLE_TIMEOUT",
        "LLM_STREAM_FIRST_EVENT_TIMEOUT",
        "LLM_STREAM_TOTAL_TIMEOUT",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)
    yield


class _DummyModel(Model):
    async def get_response(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    def stream_response(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError


def test_idle_timeout_is_configurable(
    monkeypatch: pytest.MonkeyPatch, _reset_settings: None
) -> None:
    monkeypatch.setattr("strix.config.models.MultiProvider.get_model", lambda *_: _DummyModel())
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "45")
    monkeypatch.setenv("LLM_STREAM_FIRST_EVENT_TIMEOUT", "30")
    monkeypatch.setenv("LLM_STREAM_TOTAL_TIMEOUT", "400")
    load_settings()

    model = StrixProvider().get_model("openai/gpt-4o-mini")
    assert isinstance(model, _TurnGuardModel)
    assert model._stream_idle_timeout == 45
    assert model._first_event_timeout == 30
    assert model._total_timeout == 400


def test_idle_timeout_is_off_without_streaming(
    monkeypatch: pytest.MonkeyPatch, _reset_settings: None
) -> None:
    # LLM_DISABLE_STREAMING turns the whole request into one event, so an idle
    # gap would just be the request duration — the request timeout bounds that.
    monkeypatch.setattr("strix.config.models.MultiProvider.get_model", lambda *_: _DummyModel())
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "45")
    monkeypatch.setenv("LLM_DISABLE_STREAMING", "true")
    load_settings()

    model = StrixProvider().get_model("openai/gpt-4o-mini")
    assert isinstance(model, _TurnGuardModel)
    assert model._stream_idle_timeout is model._first_event_timeout is model._total_timeout is None
