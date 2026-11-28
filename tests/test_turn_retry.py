"""A model turn that yields nothing must not be resent unchanged.

A reasoning model can spend its whole output limit thinking and answer with
neither text nor a tool call, or stay silent past the stream timeout. Replaying
the same request only buys the same result while still occupying a model slot,
so the agent gets one changed retry and then fails with the reason.
"""

from __future__ import annotations

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

import pytest
from agents import Agent, RunConfig, RunHooks, function_tool
from agents.model_settings import ModelSettings

from strix.config import loader
from strix.config.models import DEFAULT_MODEL_RETRY, StrixProvider
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.llm import turn_retry


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_LIMIT = 8192


class _Stub(ThreadingHTTPServer):
    """A chat-completions endpoint that plays one scripted reply per request."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.script: list[str] = []
        self.bodies: list[dict[str, Any]] = []
        self.release = threading.Event()


def _chunk(delta: dict[str, Any], finish: str | None = None, usage: int | None = None) -> bytes:
    payload: dict[str, Any] = {
        "id": "chatcmpl-1",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "gw-model",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }
    if usage is not None:
        payload["usage"] = {
            "prompt_tokens": 100,
            "completion_tokens": usage,
            "total_tokens": 100 + usage,
        }
    return b"data: " + json.dumps(payload).encode() + b"\n\n"


class _Handler(BaseHTTPRequestHandler):
    server: _Stub

    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.bodies.append(body)
        script = self.server.script
        kind = script[min(len(self.server.bodies), len(script)) - 1]
        if kind == "empty" and not body.get("stream"):
            self._send_whole_empty_reply()
            return
        if kind == "silent":
            self.server.release.wait(20)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        if kind == "empty":
            self.wfile.write(_chunk({"role": "assistant"}))
            self.wfile.write(_chunk({}, "length", _LIMIT))
        else:
            call = {
                "index": 0,
                "id": f"call_{len(self.server.bodies)}",
                "type": "function",
                "function": {"name": "look", "arguments": "{}"},
            }
            self.wfile.write(_chunk({"role": "assistant", "tool_calls": [call]}))
            self.wfile.write(_chunk({}, "tool_calls", 10))
        self.wfile.write(b"data: [DONE]\n\n")

    def _send_whole_empty_reply(self) -> None:
        reply = json.dumps(
            {
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "created": 0,
                "model": "gw-model",
                "choices": [
                    {"index": 0, "message": {"role": "assistant"}, "finish_reason": "length"}
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": _LIMIT, "total_tokens": 8292},
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


@pytest.fixture
def stub() -> Iterator[_Stub]:
    server = _Stub()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.release.set()
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def _short_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_STREAM_FIRST_EVENT_TIMEOUT", "1")
    monkeypatch.setenv("LLM_STREAM_TOTAL_TIMEOUT", "5")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_BASE_DELAY_S", 0.0)


@function_tool
def look() -> str:
    """Look around."""
    return "nothing"


async def _run(
    stub: _Stub,
    coordinator: AgentCoordinator,
    agent_id: str = "root",
    *,
    model: str = "gw-model",
    settings: ModelSettings | None = None,
    hooks: RunHooks[dict[str, Any]] | None = None,
) -> BaseException | None:
    """Drive the real non-interactive agent loop; return what it raised."""
    if agent_id not in coordinator.statuses:
        await coordinator.register(agent_id, "strix", parent_id=None)
    url = f"http://127.0.0.1:{stub.server_address[1]}/v1"
    retry = replace(
        DEFAULT_MODEL_RETRY,
        backoff=replace(DEFAULT_MODEL_RETRY.backoff, initial_delay=0.0, max_delay=0.0),
    )
    run_config = RunConfig(
        model=model,
        model_provider=StrixProvider(api_key="tok", base_url=url),
        model_settings=ModelSettings(retry=retry, include_usage=True).resolve(settings),
        tracing_disabled=True,
    )
    try:
        await execution.run_agent_loop(
            agent=Agent(name="strix", instructions="test", tools=[look]),
            initial_input="go",
            run_config=run_config,
            context={},
            max_turns=4,
            coordinator=coordinator,
            agent_id=agent_id,
            interactive=False,
            hooks=hooks,
        )
    except Exception as exc:  # noqa: BLE001 - the test inspects it
        return exc
    return None


def _messages(body: dict[str, Any]) -> str:
    return json.dumps(body["messages"])


@pytest.mark.asyncio
async def test_empty_reply_gets_one_larger_retry_then_fails(stub: _Stub) -> None:
    stub.script = ["empty"]
    coordinator = AgentCoordinator()

    exc = await _run(stub, coordinator)

    assert isinstance(exc, turn_retry.TurnFailedError)
    assert len(stub.bodies) == 2
    first, second = stub.bodies
    assert "max_tokens" not in first
    assert second["max_tokens"] == 2 * _LIMIT
    assert second["reasoning_effort"] == "low"
    assert coordinator.statuses["root"] == "failed"
    assert "empty_reply_at_output_limit" in coordinator.errors["root"]


@pytest.mark.asyncio
async def test_silent_stream_gets_one_low_effort_retry_then_fails(stub: _Stub) -> None:
    stub.script = ["silent"]
    coordinator = AgentCoordinator()

    exc = await _run(stub, coordinator)

    assert isinstance(exc, turn_retry.TurnFailedError)
    assert len(stub.bodies) == 2
    first, second = stub.bodies
    assert "reasoning_effort" not in first
    assert second["reasoning_effort"] == "low"
    assert coordinator.statuses["root"] == "failed"
    assert "stream_first_event_timeout" in coordinator.errors["root"]


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["empty", "silent"])
async def test_a_good_retry_carries_the_run_on(stub: _Stub, bad: str) -> None:
    stub.script = [bad, "tool"]
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)

    await _run(stub, coordinator)

    # The run carries on after the tool call, until it runs out of turns.
    assert len(stub.bodies) >= 3
    assert coordinator.turn_retries.counts() == {"root": 1}
    # The change applies to the retry alone.
    assert "reasoning_effort" not in stub.bodies[2]


@pytest.mark.asyncio
async def test_no_request_is_ever_sent_twice(stub: _Stub) -> None:
    for script in (["empty"], ["silent"]):
        stub.script = script
        stub.bodies.clear()
        await _run(stub, AgentCoordinator())
        sent = [json.dumps(body, sort_keys=True) for body in stub.bodies]
        assert len(sent) == len(set(sent))
        assert len({_messages(body) for body in stub.bodies}) == 1


@pytest.mark.asyncio
async def test_retries_are_bounded_per_agent_and_per_run(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(turn_retry, "MAX_RETRIES_PER_RUN", 1)
    stub.script = ["empty"]
    coordinator = AgentCoordinator()
    await _run(stub, coordinator, "a")
    stub.bodies.clear()

    await _run(stub, coordinator, "b")

    assert len(stub.bodies) == 1
    assert "retry limit reached" in coordinator.errors["b"]

    monkeypatch.setattr(turn_retry, "MAX_RETRIES_PER_RUN", 10)
    monkeypatch.setattr(turn_retry, "MAX_RETRIES_PER_AGENT", 1)
    stub.bodies.clear()
    await _run(stub, coordinator, "a")
    assert len(stub.bodies) == 1


@pytest.mark.asyncio
async def test_retry_counts_survive_in_the_run_snapshot(stub: _Stub, tmp_path: Path) -> None:
    stub.script = ["empty"]
    coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(tmp_path / "agents.json")

    await _run(stub, coordinator)

    snapshot = json.loads((tmp_path / "agents.json").read_text())
    assert snapshot["turn_retries"] == {"root": 1}
    restored = AgentCoordinator()
    await restored.restore(snapshot)
    assert restored.turn_retries.counts() == {"root": 1}


@pytest.mark.asyncio
async def test_empty_reply_is_caught_on_the_litellm_route(stub: _Stub) -> None:
    stub.script = ["empty"]

    exc = await _run(stub, AgentCoordinator(), model="litellm/openai/gw-model")

    assert isinstance(exc, turn_retry.TurnFailedError)
    assert [body.get("max_tokens") for body in stub.bodies] == [None, 2 * _LIMIT]


@pytest.mark.asyncio
async def test_empty_reply_is_caught_without_streaming(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_DISABLE_STREAMING", "true")
    monkeypatch.setattr(loader, "_cached", None)
    stub.script = ["empty"]

    exc = await _run(stub, AgentCoordinator())

    assert isinstance(exc, turn_retry.TurnFailedError)
    assert [body.get("max_tokens") for body in stub.bodies] == [None, 2 * _LIMIT]


@pytest.mark.asyncio
async def test_silent_stream_already_at_low_effort_is_not_resent(stub: _Stub) -> None:
    stub.script = ["silent"]
    coordinator = AgentCoordinator()

    await _run(stub, coordinator, settings=ModelSettings(extra_body={"reasoning_effort": "low"}))

    assert len(stub.bodies) == 1
    assert "nothing left to change" in coordinator.errors["root"]


class _Usage(RunHooks[dict[str, Any]]):
    def __init__(self) -> None:
        self.output_tokens: list[int] = []

    async def on_llm_end(
        self,
        context: Any,  # noqa: ARG002
        agent: Any,  # noqa: ARG002
        response: Any,
    ) -> None:
        self.output_tokens.append(response.usage.output_tokens)


@pytest.mark.asyncio
async def test_discarded_empty_reply_is_still_counted(stub: _Stub) -> None:
    stub.script = ["empty", "tool"]
    hooks = _Usage()

    await _run(stub, AgentCoordinator(), hooks=hooks)

    assert hooks.output_tokens[0] == _LIMIT + 10
