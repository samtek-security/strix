# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""One changed retry, and then a recorded failure, for a model turn that yields nothing.

A reasoning model can spend its whole output limit thinking and reply with
neither text nor a tool call, or stay silent until the stream timeout. An
endpoint may keep working on an abandoned request, so replaying it unchanged
stacks load on the model and tends to end the same way.
"""

from __future__ import annotations

import logging
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

import httpx
from agents.exceptions import AgentsException
from openai import APITimeoutError
from openai.types.responses import ResponseCompletedEvent, ResponseIncompleteEvent
from openai.types.shared import Reasoning
from pydantic import BaseModel


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Mapping
    from contextvars import Token

    from agents.model_settings import ModelSettings
    from agents.models.interface import Model
    from openai.types.responses import Response

    Attempt = Callable[..., AsyncIterator[Any]]


logger = logging.getLogger(__name__)

MAX_RETRIES_PER_AGENT = 5
MAX_RETRIES_PER_RUN = 20

_LOW_EFFORTS = frozenset({"none", "minimal", "low"})
_LIMIT_REASONS = frozenset({"length", "max_tokens", "max_output_tokens"})


class TurnFailedError(AgentsException):
    """A model turn that gets no further retry; the message is the recorded reason."""


class RetryLedger:
    """Changed retries spent, per agent, across one run."""

    def __init__(self) -> None:
        self._used: dict[str, int] = {}

    def take(self, agent_id: str) -> bool:
        used = self._used.get(agent_id, 0)
        if used >= MAX_RETRIES_PER_AGENT or sum(self._used.values()) >= MAX_RETRIES_PER_RUN:
            return False
        self._used[agent_id] = used + 1
        return True

    def counts(self) -> dict[str, int]:
        return dict(self._used)

    def restore(self, counts: Mapping[str, Any]) -> None:
        self._used = {str(k): v for k, v in counts.items() if isinstance(v, int)}


@dataclass(frozen=True)
class Scope:
    """The agent a model call belongs to."""

    ledger: RetryLedger
    agent_id: str
    # Errors that already say why the run must end, and stay as they are.
    passthrough: Callable[[BaseException], bool]


_scope: ContextVar[Scope | None] = ContextVar("strix_turn_retry_scope", default=None)
# The SDK drops a chat completion's finish_reason, so it is noted on the way past.
_finish: ContextVar[list[str] | None] = ContextVar("strix_turn_finish_reason", default=None)


def bind(scope: Scope) -> Token[Scope | None]:
    return _scope.set(scope)


def reset(token: Token[Scope | None]) -> None:
    _scope.reset(token)


def current() -> Scope | None:
    return _scope.get()


def _note_finish(payload: object) -> None:
    reasons = _finish.get()
    choices = getattr(payload, "choices", None)
    if reasons is None or not choices:
        return
    reason = getattr(choices[0], "finish_reason", None)
    if isinstance(reason, str):
        reasons.append(reason)


class _NotedStream:
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[Any]:
        async for chunk in self._stream:
            _note_finish(chunk)
            yield chunk

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def watch_finish_reason(model: Model) -> None:
    """Note why each reply of a Chat Completions, LiteLLM or AnyLLM ``model`` ended."""
    for name in ("_fetch_response", "_fetch_chat_response"):
        fetch = getattr(model, name, None)
        if fetch is not None:
            setattr(model, name, _noting(fetch))


def _noting(fetch: Callable[..., Any]) -> Callable[..., Any]:
    async def noted(*args: Any, **kwargs: Any) -> Any:
        result = await fetch(*args, **kwargs)
        if isinstance(result, tuple):
            return result[0], _NotedStream(result[1])
        _note_finish(result)
        return result

    return noted


def _has_nothing(response: Response) -> bool:
    for item in response.output:
        if item.type == "reasoning":
            continue
        if item.type != "message":
            return False
        if any(
            (getattr(part, "text", None) or getattr(part, "refusal", None) or "").strip()
            for part in item.content
        ):
            return False
    return True


def _delivers_output(event: object) -> bool:
    """Whether a forwarded event leaves something a second reply would be mixed into."""
    kind = getattr(event, "type", "")
    if kind in ("response.created", "response.in_progress") or "reasoning" in kind:
        return False
    part = getattr(event, "item", None) or getattr(event, "part", None)
    return "reasoning" not in str(getattr(part, "type", ""))


def _empty_at_limit(event: object, reasons: list[str]) -> bool:
    # The Responses API ends a cut-off reply with its own terminal event.
    if not isinstance(event, ResponseCompletedEvent | ResponseIncompleteEvent):
        return False
    details = event.response.incomplete_details
    cut_off = bool(_LIMIT_REASONS.intersection(reasons)) or (
        details is not None and details.reason in _LIMIT_REASONS
    )
    return cut_off and _has_nothing(event.response)


def _is_timeout(exc: BaseException) -> bool:
    # A connect timeout never reached the model, so the usual replay is safe.
    return isinstance(exc, TimeoutError | APITimeoutError) and not isinstance(
        exc.__cause__, httpx.ConnectTimeout
    )


def _lower_effort(settings: ModelSettings, *, takes_effort: bool) -> ModelSettings | None:
    """``settings`` at low reasoning effort, or None when that changes nothing."""
    body = settings.extra_body
    if isinstance(body, dict) and "reasoning_effort" in body:
        if body["reasoning_effort"] in _LOW_EFFORTS:
            return None
        return replace(settings, extra_body={**body, "reasoning_effort": "low"})
    if settings.reasoning is None or settings.reasoning.effort is None:
        if not takes_effort:
            return None
    elif settings.reasoning.effort in _LOW_EFFORTS:
        return None
    return replace(settings, reasoning=Reasoning(effort="low"))


def _summed(first: Any, second: Any) -> Any:
    """Add every token counter of two usage objects, nested details included."""
    update = {}
    for name in type(second).model_fields:
        a, b = getattr(first, name, None), getattr(second, name, None)
        if isinstance(a, int) and isinstance(b, int):
            update[name] = a + b
        elif isinstance(a, BaseModel) and isinstance(b, BaseModel):
            update[name] = _summed(a, b)
    return second.model_copy(update=update)


def _with_usage_of(event: ResponseCompletedEvent, spent: Response) -> ResponseCompletedEvent:
    """Count the discarded reply's tokens with the one that replaces it."""
    first, second = spent.usage, event.response.usage
    if first is None:
        return event
    usage = first if second is None else _summed(first, second)
    response = event.response.model_copy(update={"usage": usage})
    return event.model_copy(update={"response": response})


async def stream_once_changed(  # noqa: PLR0912, PLR0915
    scope: Scope, settings: ModelSettings, attempt: Attempt, *, takes_effort: bool
) -> AsyncIterator[Any]:
    """Run ``attempt``; after an empty or timed-out turn, run it once more, changed.

    ``attempt(settings, allow_long_silence=...)`` streams one request.
    """
    reasons: list[str] = []
    _finish.set(reasons)
    empty: ResponseCompletedEvent | ResponseIncompleteEvent | None = None
    delivered = exhausted = False
    try:
        async for event in attempt(settings):
            if _empty_at_limit(event, reasons):
                empty = event
            else:
                delivered = delivered or _delivers_output(event)
                yield event
    except Exception as exc:
        if scope.passthrough(exc) or not _is_timeout(exc):
            raise
        why = f"model_timeout: {exc}"
        if delivered:
            # Left to the agent loop, which starts the turn over cleanly.
            if scope.ledger.take(scope.agent_id):
                raise
            changed = None
            exhausted = True
        else:
            changed = _lower_effort(settings, takes_effort=takes_effort)
    else:
        if empty is None:
            return
        usage = empty.response.usage
        spent = usage.output_tokens if usage else 0
        why = f"empty_reply_at_output_limit: no text and no tool call after {spent} output tokens"
        # Unchanged limit and effort would be the same request again.
        limit = settings.max_tokens or spent
        changed = None
        if limit:
            lowered = _lower_effort(settings, takes_effort=takes_effort) or settings
            changed = replace(lowered, max_tokens=2 * limit)

    if changed is None and not exhausted:
        raise TurnFailedError(f"{why}; not retried, nothing left to change")
    if changed is None or not scope.ledger.take(scope.agent_id):
        raise TurnFailedError(f"{why}; not retried, retry limit reached")
    change = "low reasoning effort"
    if empty is not None:
        change = f"max_tokens={changed.max_tokens}"
    logger.warning("agent %s: %s; retrying once with %s", scope.agent_id, why, change)

    reasons = []
    _finish.set(reasons)
    failed: str | None = None
    try:
        # A larger limit means longer before a buffering endpoint says anything.
        async for event in attempt(changed, allow_long_silence=empty is not None):
            if _empty_at_limit(event, reasons):
                failed = "was empty too"
            elif empty is not None and isinstance(event, ResponseCompletedEvent):
                yield _with_usage_of(event, empty.response)
            else:
                yield event
    except Exception as exc:
        if scope.passthrough(exc):
            raise
        failed = f"failed: {exc}"
    if failed:
        # Raised outside the handler: a retry policy that finds the timeout behind
        # this error would send the original request again.
        raise TurnFailedError(f"{why}; one retry with {change} {failed}")
