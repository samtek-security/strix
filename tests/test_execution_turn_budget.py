"""A cycle's retries share one turn allowance. Image-strip, overflow compaction, refusal
(replayed or parked) and transient retries each restart the SDK run, and each restart gets
only the turns earlier passes left, so no retry path extends a cycle past ``max_turns``."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import httpx
import pytest
from agents.exceptions import MaxTurnsExceeded
from agents.memory import SQLiteSession
from agents.models._response_terminal import response_terminal_failure_error
from litellm.exceptions import ContextWindowExceededError
from openai import APIError, APIStatusError
from openai.types.responses.response_error import ResponseError

from strix.core import execution
from strix.core.agents import AgentCoordinator


if TYPE_CHECKING:
    from pathlib import Path

_MAX_TURNS = 10
_REQUEST = httpx.Request("POST", "https://example.invalid/v1/responses")


class _Stream:
    """A pass that ran ``turns`` SDK turns and then ended with ``exc`` (or finished)."""

    def __init__(self, turns: int, exc: BaseException | None = None) -> None:
        self.current_turn = turns
        self.run_loop_exception = exc
        self.new_items: list[Any] = []
        self.interruptions: list[Any] = []

    async def stream_events(self) -> Any:
        for event in ():
            yield event

    def cancel(self, mode: str = "immediate") -> None:  # noqa: ARG002
        return

    def to_input_list(self) -> list[Any]:
        return []


def _streams(monkeypatch: pytest.MonkeyPatch, *streams: _Stream) -> list[int | None]:
    """Serve ``streams`` in turn; returns the max_turns each call was given."""
    queue = list(streams)
    allowances: list[int | None] = []

    def run_streamed(*_args: Any, **kwargs: Any) -> _Stream:
        allowances.append(kwargs.get("max_turns"))
        return queue.pop(0)

    monkeypatch.setattr("strix.core.execution.Runner.run_streamed", run_streamed)
    return allowances


async def _graph() -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "XSS Class Lead", parent_id="root")
    await coordinator.attach_runtime("root", resumable=False)
    await coordinator.attach_runtime("child", resumable=False)
    return coordinator


async def _cycle(
    coordinator: AgentCoordinator, session: Any, agent_id: str = "child", **context: Any
) -> Any:
    parent = None if agent_id == "root" else "root"
    return await execution._run_cycle(
        MagicMock(),
        coordinator,
        agent_id,
        input_data=[],
        run_config=MagicMock(),
        context={"parent_id": parent, **context},
        max_turns=_MAX_TURNS,
        session=session,
        interactive=False,
        event_sink=None,
        hooks=None,
    )


async def _session(tmp_path: Path, coordinator: AgentCoordinator) -> SQLiteSession:
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "Test the XSS class on the target."}])
    await coordinator.attach_runtime("child", session=session)
    return session


def _no_compaction(monkeypatch: pytest.MonkeyPatch, *, forced: bool = False) -> list[bool]:
    calls: list[bool] = []

    async def compact(*_args: Any, force: bool = False, **_kwargs: Any) -> bool:
        calls.append(force)
        return forced and force

    monkeypatch.setattr(execution, "_compact_session", compact)
    return calls


def _image_rejection() -> BaseException:
    return APIStatusError(
        "No endpoints found that support image input",
        response=httpx.Response(status_code=404, request=_REQUEST),
        body=None,
    )


def _overflow() -> BaseException:
    return ContextWindowExceededError(
        message="context length exceeded", model="m", llm_provider="openai"
    )


def _usage_policy() -> BaseException:
    response = SimpleNamespace(
        status="failed",
        error=ResponseError(
            code="invalid_prompt",
            message="Invalid prompt: your prompt was flagged as potentially violating our "
            "usage policy.",
        ),
        incomplete_details=None,
    )
    return response_terminal_failure_error("response.failed", response)  # type: ignore[arg-type]


async def test_an_image_strip_retry_gets_only_the_turns_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    _no_compaction(monkeypatch)

    async def strip(_session: Any) -> bool:
        return True

    monkeypatch.setattr(execution, "strip_all_images_from_session", strip)
    done = _Stream(2)
    allowances = _streams(monkeypatch, _Stream(4, _image_rejection()), done)

    assert await _cycle(coordinator, session) is done
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 4]
    session.close()


async def test_an_overflow_compaction_retry_gets_only_the_turns_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    forced = _no_compaction(monkeypatch, forced=True)
    done = _Stream(1)
    allowances = _streams(monkeypatch, _Stream(7, _overflow()), done)

    assert await _cycle(coordinator, session) is done
    assert True in forced
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 7]
    session.close()


async def test_a_replayed_refusal_gets_only_the_turns_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    _no_compaction(monkeypatch)
    done = _Stream(1)
    allowances = _streams(
        monkeypatch, _Stream(3, _usage_policy()), _Stream(2, _usage_policy()), done
    )

    assert await _cycle(coordinator, session) is done
    assert coordinator.provider_refusals == {"child": 2}
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 3, _MAX_TURNS - 5]
    session.close()


async def test_a_parked_refusal_resumed_by_its_parent_gets_only_the_turns_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    _no_compaction(monkeypatch)
    done = _Stream(1)
    allowances = _streams(
        monkeypatch, _Stream(6, execution.GatewayRefusalError("vertex refused the call")), done
    )

    cycle = asyncio.create_task(_cycle(coordinator, session))
    for _ in range(400):
        if coordinator.wait_kinds.get("child") == "provider_refusal":
            break
        await asyncio.sleep(0.005)
    else:
        raise AssertionError("the child never parked")
    await coordinator.send("child", {"from": "root", "content": "Carry on."})

    assert await asyncio.wait_for(cycle, 5) is done
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 6]
    session.close()


async def test_a_transient_retry_gets_only_the_turns_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_BASE_DELAY_S", 0.0)
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_MAX_DELAY_S", 0.0)
    coordinator = await _graph()
    done = _Stream(1)
    allowances = _streams(
        monkeypatch, _Stream(5, APIError("stream dropped", _REQUEST, body=None)), done
    )

    assert await _cycle(coordinator, None, agent_id="root") is done
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 5]


async def test_retries_across_paths_stop_the_cycle_once_the_allowance_is_spent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An SDK run that hits its own cap reports one turn past it; only the allowance counts."""
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    compactions = _no_compaction(monkeypatch, forced=True)

    async def strip(_session: Any) -> bool:
        return True

    monkeypatch.setattr(execution, "strip_all_images_from_session", strip)
    allowances = _streams(
        monkeypatch,
        _Stream(4, _image_rejection()),
        _Stream(_MAX_TURNS - 4 + 1, _overflow()),
        _Stream(1),
    )

    with pytest.raises(MaxTurnsExceeded, match="across this cycle's retries"):
        await _cycle(coordinator, session)
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 4]
    assert coordinator.statuses["child"] == "stopped"
    # The forced compaction ran for the overflow; no proactive one ran on the pass that
    # had no turns left, since its summary is a paid call.
    assert compactions.count(False) == 2
    session.close()


def test_a_pass_is_charged_its_own_turns_and_never_more_than_it_was_allowed() -> None:
    assert execution._turns_spent(None, 5) == 0
    assert execution._turns_spent(_Stream(3), 5) == 3
    assert execution._turns_spent(_Stream(6), 5) == 5
    assert execution._turns_spent(SimpleNamespace(current_turn="3"), 5) == 0
