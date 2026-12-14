"""A provider's usage-policy rejection is a refusal: retried, then a sub-agent restart, then a
tagged failure. Any other model failure keeps its old path."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import httpx
import pytest
from agents.memory import SQLiteSession
from agents.models._response_terminal import response_terminal_failure_error
from openai import BadRequestError
from openai.types.responses.response_error import ResponseError

from strix.core import execution
from strix.core.agents import AgentCoordinator


if TYPE_CHECKING:
    from pathlib import Path


def _failed_response(code: str, message: str) -> BaseException:
    response = SimpleNamespace(
        status="failed", error=ResponseError(code=code, message=message), incomplete_details=None
    )
    return response_terminal_failure_error("response.failed", response)  # type: ignore[arg-type]


def _usage_policy() -> BaseException:
    return _failed_response(
        "invalid_prompt",
        "Invalid prompt: your prompt was flagged as potentially violating our usage policy.",
    )


class _Stream:
    def __init__(self, exc: BaseException | None, on_done: Any = None) -> None:
        self.run_loop_exception = exc
        self.new_items: list[Any] = []
        self._on_done = on_done

    async def stream_events(self) -> Any:
        if self._on_done is not None:
            await self._on_done()
        for event in ():
            yield event

    def cancel(self, mode: str = "immediate") -> None:  # noqa: ARG002
        return


def _streams(monkeypatch: pytest.MonkeyPatch, *streams: _Stream) -> list[_Stream]:
    queue = list(streams)
    sent: list[_Stream] = []

    def run_streamed(*_args: Any, **_kwargs: Any) -> _Stream:
        stream = queue.pop(0) if len(queue) > 1 else queue[0]
        sent.append(stream)
        return stream

    monkeypatch.setattr("strix.core.execution.Runner.run_streamed", run_streamed)
    return sent


async def _graph() -> AgentCoordinator:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "XSS Class Lead", parent_id="root")
    await coordinator.attach_runtime("root", resumable=False)
    return coordinator


async def _cycle(
    coordinator: AgentCoordinator, agent_id: str, session: SQLiteSession | None
) -> Any:
    parent = None if agent_id == "root" else "root"
    return await execution._run_cycle(
        MagicMock(),
        coordinator,
        agent_id,
        input_data=[],
        run_config=MagicMock(),
        context={"parent_id": parent, "coverage_tools": True},
        max_turns=5,
        session=session,
        interactive=False,
        event_sink=None,
        hooks=None,
    )


_OPENING = [{"role": "user", "content": "Test the XSS class on the target."}]
_PROGRESS = [{"role": "user", "content": "progress the provider objected to"}]


async def _child_session(coordinator: AgentCoordinator, tmp_path: Path) -> SQLiteSession:
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items(_OPENING)
    coordinator.keep_refusal_opening("child", list(await session.get_items()))
    await session.add_items(_PROGRESS)
    return session


def test_a_usage_policy_rejection_is_a_refusal_and_not_transient() -> None:
    exc = _usage_policy()

    assert execution._provider_refusal(exc) is not None
    assert execution._is_transient_model_error(exc) is False
    assert execution._provider_refusal(_failed_response("server_error", "boom")) is None


async def test_a_refused_child_is_retried_then_restarted_from_its_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(coordinator, tmp_path)
    done = _Stream(None)
    sent = _streams(monkeypatch, _Stream(_usage_policy()), _Stream(_usage_policy()), done)

    result = await _cycle(coordinator, "child", session)

    assert result is done
    assert len(sent) == 3
    assert coordinator.statuses["child"] == "running"
    assert coordinator.provider_refusals == {"child": 2}
    items = await session.get_items()
    assert items[:-1] == _OPENING
    assert "[Restarted]" in str(items[-1]["content"])
    assert "list_coverage" in str(items[-1]["content"])
    session.close()


_SAVED_REFUSAL = {
    "role": "assistant",
    "type": "message",
    "content": [{"type": "refusal", "refusal": "I can't help with that."}],
}


async def test_a_retry_replays_the_turn_without_the_refusal_the_sdk_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(coordinator, tmp_path)

    async def save_refusal() -> None:
        await session.add_items([_SAVED_REFUSAL])

    refused = _Stream(None, on_done=save_refusal)
    refused.new_items = [
        SimpleNamespace(
            raw_item=SimpleNamespace(content=[SimpleNamespace(type="refusal", refusal="no")])
        )
    ]
    done = _Stream(None)
    sent = _streams(monkeypatch, refused, done)

    result = await _cycle(coordinator, "child", session)

    assert result is done
    assert len(sent) == 2
    assert coordinator.provider_refusals == {"child": 1}
    assert await session.get_items() == _OPENING + _PROGRESS
    session.close()


async def test_refusals_past_the_restart_fail_the_child_as_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(coordinator, tmp_path)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    assert await _cycle(coordinator, "child", session) is None

    assert len(sent) == 4
    assert coordinator.statuses["child"] == "failed"
    assert coordinator.errors["child"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert coordinator.provider_refusals == {"child": 4}
    assert coordinator.pending_counts.get("root", 0) > 0
    session.close()


async def test_the_root_is_retried_but_never_restarted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = SQLiteSession("root", tmp_path / "agents.db")
    await session.add_items(_OPENING + _PROGRESS)
    coordinator.keep_refusal_opening("root", _OPENING)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    assert await _cycle(coordinator, "root", session) is None

    assert len(sent) == 2
    assert coordinator.statuses["root"] == "failed"
    assert await session.get_items() == _OPENING + _PROGRESS
    session.close()


async def test_a_rejected_request_gets_no_transient_replays_after_the_refusal_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    request = httpx.Request("POST", "https://gateway.test/v1/chat/completions")
    rejected = BadRequestError(
        "Error code: 400 - invalid_prompt: flagged as potentially violating our usage policy",
        response=httpx.Response(400, request=request),
        body=None,
    )
    coordinator = await _graph()
    session = SQLiteSession("root", tmp_path / "agents.db")
    sent = _streams(monkeypatch, _Stream(rejected))

    assert await _cycle(coordinator, "root", session) is None

    assert len(sent) == 2
    assert coordinator.provider_refusals == {"root": 2}
    session.close()


async def test_a_failed_response_that_is_not_a_refusal_still_fails_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(coordinator, tmp_path)
    sent = _streams(monkeypatch, _Stream(_failed_response("server_error", "boom")))

    with pytest.raises(Exception, match=r"response\.failed"):
        await _cycle(coordinator, "child", session)

    assert len(sent) == 1
    assert coordinator.statuses["child"] == "failed"
    assert not coordinator.errors["child"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert coordinator.provider_refusals == {}
    session.close()


async def test_the_agent_loop_keeps_a_childs_seeded_opening_for_the_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = SQLiteSession("child", tmp_path / "agents.db")

    async def complete() -> None:
        await coordinator.set_status("child", "completed")

    _streams(
        monkeypatch,
        _Stream(_usage_policy()),
        _Stream(_usage_policy()),
        _Stream(None, on_done=complete),
    )

    await execution.run_agent_loop(
        agent=MagicMock(),
        initial_input="Test the XSS class on the target.",
        run_config=MagicMock(),
        context={"parent_id": "root", "coverage_tools": True},
        max_turns=5,
        coordinator=coordinator,
        agent_id="child",
        interactive=False,
        session=session,
    )

    assert coordinator.statuses["child"] == "completed"
    items = await session.get_items()
    assert items[0]["content"] == "Test the XSS class on the target."
    assert "[Restarted]" in str(items[-1]["content"])
    session.close()


async def test_a_resumed_child_has_no_opening_to_restart_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items(_OPENING + _PROGRESS)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    await execution.run_agent_loop(
        agent=MagicMock(),
        initial_input=[],
        run_config=MagicMock(),
        context={"parent_id": "root"},
        max_turns=5,
        coordinator=coordinator,
        agent_id="child",
        interactive=False,
        session=session,
    )

    assert len(sent) == 2
    assert coordinator.statuses["child"] == "failed"
    assert await session.get_items() == _OPENING + _PROGRESS
    session.close()


async def test_refusal_counts_survive_a_snapshot_round_trip() -> None:
    coordinator = await _graph()
    await coordinator.record_provider_refusal("child")
    await coordinator.record_provider_refusal("child")

    snap = await coordinator.snapshot()
    restored = AgentCoordinator()
    await restored.restore(snap)

    assert snap["provider_refusals"] == {"child": 2}
    assert restored.provider_refusals == {"child": 2}
