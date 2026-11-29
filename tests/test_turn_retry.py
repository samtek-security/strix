"""A model turn that yields nothing must not be resent unchanged.

A reasoning model can spend its whole output limit thinking and answer with
neither text nor a tool call, or stay silent past the stream timeout. Replaying
the same request only buys the same result while still occupying a model slot,
so the agent gets one changed retry and then fails with the reason.
"""

from __future__ import annotations

import asyncio
import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents import Agent, RunConfig, RunHooks, function_tool
from agents.model_settings import ModelSettings
from agents.models.interface import ModelTracing
from openai import AsyncOpenAI
from openai.types.responses import Response, ResponseCompletedEvent, ResponseIncompleteEvent
from openai.types.responses.response_usage import ResponseUsage
from openai.types.shared import Reasoning

from strix.config import loader
from strix.config.models import (
    DEFAULT_MODEL_RETRY,
    StrixProvider,
    _CodexResponsesModel,
    _TurnGuardModel,
)
from strix.core import execution, hooks
from strix.core.agents import AgentCoordinator
from strix.llm import turn_retry


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from agents.models.interface import Model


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
        if kind == "half":
            self.wfile.write(_chunk({"role": "assistant", "content": "Now"}))
            self.wfile.flush()
            self.server.release.wait(20)
            return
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


class _Ledger:
    def __init__(self) -> None:
        self.recorded: list[Any] = []

    def record_sdk_usage(self, *, usage: Any, **_kwargs: Any) -> None:
        self.recorded.append(usage)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("script", "expected"),
    [(["empty", "tool"], [_LIMIT, 10]), (["empty"], [_LIMIT, _LIMIT])],
)
async def test_every_paid_reply_reaches_the_usage_ledger(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch, script: list[str], expected: list[int]
) -> None:
    ledger = _Ledger()
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: ledger)
    stub.script = script

    await _run(stub, AgentCoordinator(), hooks=hooks.ReportUsageHooks(model="gw-model"))

    first_two = ledger.recorded[:2]
    assert [usage.output_tokens for usage in first_two] == expected
    assert [usage.requests for usage in first_two] == [1, 1]


@pytest.mark.asyncio
async def test_a_stall_after_output_is_not_retried_inside_the_turn(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Mixing a second reply into a half-delivered one would corrupt the turn, so
    # the loop replays it as before, within the same bound.
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "1")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(turn_retry, "MAX_RETRIES_PER_AGENT", 2)
    stub.script = ["half"]
    coordinator = AgentCoordinator()

    await _run(stub, coordinator)

    assert len(stub.bodies) == 3
    assert all("reasoning_effort" not in body for body in stub.bodies)
    assert "retry limit reached" in coordinator.errors["root"]


@pytest.mark.asyncio
async def test_a_stall_after_output_is_not_resent_past_the_budget(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "1")
    monkeypatch.setattr(loader, "_cached", None)
    ledger = _Spend()
    ledger.cost = 1.0
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: ledger)
    stub.script = ["half"]
    coordinator = AgentCoordinator()
    guard = hooks.ReportUsageHooks(model="gw-model", max_budget_usd=1.0)

    exc = await _run(stub, coordinator, hooks=guard)

    assert isinstance(exc, hooks.BudgetExceededError)
    assert len(stub.bodies) == 1
    assert coordinator.turn_retries.counts() == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("restarted", [False, True])
async def test_a_stalled_turn_held_by_a_pause_is_counted_when_it_goes_out(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, restarted: bool
) -> None:
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "1")
    monkeypatch.setattr(loader, "_cached", None)
    ledger = _Spend()
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: ledger)
    stub.script = ["half", "tool"]
    coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(tmp_path / "agents.json")

    class _SpentMidTurn(hooks.ReportUsageHooks):
        def check_limits_before_resend(self, context: dict[str, Any]) -> None:
            ledger.cost = 1.0
            super().check_limits_before_resend(context)

    guard = _SpentMidTurn(model="gw-model", max_budget_usd=1.0, budget_policy="pause")
    await _run(stub, coordinator, hooks=guard)
    assert len(stub.bodies) == 1
    assert coordinator.turn_retries.counts() == {}

    guard.set_max_budget_usd(100.0)
    if restarted:
        snapshot = json.loads((tmp_path / "agents.json").read_text())
        coordinator = AgentCoordinator()
        await coordinator.restore(snapshot)
    await _run(stub, coordinator, hooks=guard)

    assert len(stub.bodies) > 1
    assert coordinator.turn_retries.counts() == {"root": 1}


@pytest.mark.asyncio
async def test_a_wrapped_stream_timeout_counts_against_the_bound(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    # LiteLLM reports a request timeout that ends a stream as a 503 around it.
    monkeypatch.setenv("LLM_STREAM_IDLE_TIMEOUT", "0")
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(turn_retry, "MAX_RETRIES_PER_AGENT", 2)
    stub.script = ["half"]
    coordinator = AgentCoordinator()

    await _run(
        stub,
        coordinator,
        model="litellm/openai/gw-model",
        settings=ModelSettings(extra_args={"timeout": 1}),
    )

    assert len(stub.bodies) == 3
    assert coordinator.turn_retries.counts() == {"root": 2}
    assert "retry limit reached" in coordinator.errors["root"]


def _response(*, status: str, output_tokens: int, cached: int) -> Response:
    usage = ResponseUsage.model_validate(
        {
            "input_tokens": 100,
            "output_tokens": output_tokens,
            "total_tokens": 100 + output_tokens,
            "input_tokens_details": {"cached_tokens": cached, "cache_write_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": output_tokens},
        }
    )
    return Response.model_validate(
        {
            "id": "resp",
            "created_at": 0,
            "model": "m",
            "object": "response",
            "output": [],
            "tool_choice": "auto",
            "tools": [],
            "parallel_tool_calls": False,
            "status": status,
            "incomplete_details": {"reason": "max_output_tokens"}
            if status == "incomplete"
            else None,
            "usage": usage,
        }
    )


@pytest.mark.asyncio
async def test_incomplete_responses_reply_is_retried_and_counted() -> None:
    sent: list[ModelSettings] = []

    async def attempt(settings: ModelSettings, **_kwargs: Any) -> Any:
        sent.append(settings)
        if len(sent) == 1:
            yield ResponseIncompleteEvent(
                response=_response(status="incomplete", output_tokens=_LIMIT, cached=60),
                sequence_number=0,
                type="response.incomplete",
            )
        else:
            yield ResponseCompletedEvent(
                response=_response(status="completed", output_tokens=10, cached=30),
                sequence_number=0,
                type="response.completed",
            )

    discarded: list[Any] = []
    scope = turn_retry.Scope(turn_retry.RetryLedger(), "root", lambda _exc: False, discarded.append)
    events = [
        event
        async for event in turn_retry.stream_once_changed(
            scope, ModelSettings(), attempt, takes_effort=True
        )
    ]

    assert [event.type for event in events] == ["response.completed"]
    assert sent[1].max_tokens == 2 * _LIMIT
    assert [usage.output_tokens for usage in discarded] == [_LIMIT]
    assert discarded[0].requests == 1
    assert discarded[0].input_tokens_details.cached_tokens == 60


@pytest.mark.asyncio
async def test_a_model_known_not_to_reason_is_not_sent_an_effort(stub: _Stub) -> None:
    stub.script = ["empty"]

    await _run(stub, AgentCoordinator(), model="gpt-4o-mini")

    assert len(stub.bodies) == 2
    assert "reasoning_effort" not in stub.bodies[1]
    assert stub.bodies[1]["max_tokens"] == 2 * _LIMIT


@pytest.mark.asyncio
async def test_finish_reason_is_noted_on_the_any_llm_route() -> None:
    class _AnyLlmShaped:
        async def _fetch_chat_response(self) -> Any:
            choice = SimpleNamespace(finish_reason="length")
            return SimpleNamespace(choices=[choice])

    model = _AnyLlmShaped()
    turn_retry.watch_finish_reason(cast("Model", model))
    reasons: list[str] = []
    turn_retry._finish.set(reasons)

    await model._fetch_chat_response()

    assert reasons == ["length"]


def test_the_subscription_backend_keeps_a_lowered_effort() -> None:
    client = AsyncOpenAI(api_key="tok", base_url="http://127.0.0.1:1/v1")
    model = _CodexResponsesModel("gpt-5.5", client, reasoning_effort="high")

    lowered = model._codex_settings(ModelSettings(reasoning=Reasoning(effort="low")))
    usual = model._codex_settings(ModelSettings())

    assert lowered.reasoning is not None
    assert lowered.reasoning.effort == "low"
    assert usual.reasoning is not None
    assert usual.reasoning.effort == "high"


class _SilentOnRetry:
    """Empty at the limit first, then never says anything."""

    def __init__(self) -> None:
        self.calls = 0

    async def stream_response(self, *_args: Any, **_kwargs: Any) -> Any:
        self.calls += 1
        if self.calls == 1:
            yield ResponseIncompleteEvent(
                response=_response(status="incomplete", output_tokens=_LIMIT, cached=0),
                sequence_number=0,
                type="response.incomplete",
            )
        else:
            await asyncio.sleep(30)


@pytest.mark.asyncio
async def test_the_larger_retry_keeps_a_watchdog_without_other_timeouts() -> None:
    guard = _TurnGuardModel(cast("Model", _SilentOnRetry()), first_event_timeout=0.2)
    token = turn_retry.bind(turn_retry.Scope(turn_retry.RetryLedger(), "root", lambda _exc: False))
    try:
        stream = guard.stream_response(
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
        with pytest.raises(turn_retry.TurnFailedError, match="stream_first_event_timeout"):
            await asyncio.wait_for(_drain(stream), timeout=5)
    finally:
        turn_retry.reset(token)


async def _drain(stream: Any) -> None:
    async for _event in stream:
        pass


def test_a_lowered_extra_body_effort_reaches_the_subscription_backend() -> None:
    client = AsyncOpenAI(api_key="tok", base_url="http://127.0.0.1:1/v1")
    model = _CodexResponsesModel("gpt-5.5", client, reasoning_effort="max")

    lowered = model._codex_settings(ModelSettings(extra_body={"reasoning_effort": "low"}))

    assert lowered.reasoning is not None
    assert lowered.reasoning.effort == "low"


@pytest.mark.asyncio
async def test_no_effort_is_added_when_the_operator_turned_reasoning_off(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_REASONING_EFFORT", "none")
    monkeypatch.setattr(loader, "_cached", None)
    stub.script = ["silent"]
    coordinator = AgentCoordinator()

    await _run(stub, coordinator)

    assert len(stub.bodies) == 1
    assert "nothing left to change" in coordinator.errors["root"]


class _Spend:
    """A ledger on which every recorded reply costs one dollar."""

    def __init__(self) -> None:
        self.cost = 0.0

    def record_sdk_usage(self, **_kwargs: Any) -> None:
        self.cost += 1.0

    def get_total_llm_cost(self) -> float:
        return self.cost


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("policy", "expected"),
    [("stop", hooks.BudgetExceededError), ("pause", None)],
)
async def test_a_reply_that_spends_the_budget_is_not_resent(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch, policy: Any, expected: type | None
) -> None:
    ledger = _Spend()
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: ledger)
    stub.script = ["empty"]
    guard = hooks.ReportUsageHooks(model="gw-model", max_budget_usd=1.0, budget_policy=policy)

    exc = await _run(stub, AgentCoordinator(), hooks=guard)

    assert len(stub.bodies) == 1
    assert ledger.cost == 1.0
    # A pause parks the agent: the non-interactive loop returns rather than raises.
    assert exc is None if expected is None else isinstance(exc, expected)


@pytest.mark.asyncio
async def test_an_operator_pause_stops_the_resend(stub: _Stub) -> None:
    coordinator = AgentCoordinator()
    stub.script = ["silent"]

    class _PausedMidTurn(hooks.ReportUsageHooks):
        def check_limits_before_resend(self, context: dict[str, Any]) -> None:
            coordinator._operator_paused = True
            super().check_limits_before_resend({**context, "coordinator": coordinator})

    # A paused agent parks until the operator resumes, which never happens here.
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(_run(stub, coordinator, hooks=_PausedMidTurn(model="gw-model")), 3)

    assert len(stub.bodies) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("restarted", [False, True])
async def test_a_turn_resumed_after_a_pause_sends_only_the_changed_request(
    stub: _Stub, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, restarted: bool
) -> None:
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: ledger)
    ledger = _Spend()
    stub.script = ["empty"]
    coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(tmp_path / "agents.json")
    guard = hooks.ReportUsageHooks(model="gw-model", max_budget_usd=1.0, budget_policy="pause")
    await _run(stub, coordinator, hooks=guard)

    guard.set_max_budget_usd(10.0)
    if restarted:
        snapshot = json.loads((tmp_path / "agents.json").read_text())
        coordinator = AgentCoordinator()
        await coordinator.restore(snapshot)
    exc = await _run(stub, coordinator, hooks=guard)

    assert isinstance(exc, turn_retry.TurnFailedError)
    assert len(stub.bodies) == 2
    first, second = stub.bodies
    assert second != first
    assert second.get("max_tokens", second.get("max_completion_tokens")) == 2 * _LIMIT
