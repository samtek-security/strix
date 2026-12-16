"""A provider's usage-policy rejection is a refusal: replayed once, then a sub-agent parks
with its conversation intact for its parent to resume, under a lifetime cap, and stops for
good past it. Any other model failure keeps its old path."""

from __future__ import annotations

import asyncio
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
    await coordinator.attach_runtime("child", resumable=False)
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


async def _child_session(tmp_path: Path, coordinator: AgentCoordinator) -> SQLiteSession:
    session = SQLiteSession("child", tmp_path / "agents.db")
    await session.add_items(_OPENING + _PROGRESS)
    await coordinator.attach_runtime("child", session=session)
    return session


async def _parked(coordinator: AgentCoordinator) -> None:
    for _ in range(400):
        if coordinator.wait_kinds.get("child") == "provider_refusal":
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the child never parked")


def _notices(coordinator: AgentCoordinator) -> list[dict[str, Any]]:
    mailbox = coordinator.runtimes["root"].mailbox
    return [m for m in mailbox if m.get("type") == "provider_refusal"]


async def _resume(coordinator: AgentCoordinator) -> None:
    await coordinator.send("child", {"from": "root", "content": "Carry on with the pending todos."})


def test_a_usage_policy_rejection_is_a_refusal_and_not_transient() -> None:
    exc = _usage_policy()

    assert execution._provider_refusal(exc) is not None
    assert execution._is_transient_model_error(exc) is False
    assert execution._provider_refusal(_failed_response("server_error", "boom")) is None


async def test_a_refused_child_parks_intact_and_its_parent_resumes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(tmp_path, coordinator)
    done = _Stream(None)
    sent = _streams(monkeypatch, _Stream(_usage_policy()), _Stream(_usage_policy()), done)

    cycle = asyncio.create_task(_cycle(coordinator, "child", session))
    await _parked(coordinator)

    assert len(sent) == 2
    assert coordinator.statuses["child"] == "waiting"
    assert await session.get_items() == _OPENING + _PROGRESS
    [notice] = _notices(coordinator)
    assert notice["stop_reason"] == "provider_refusal"
    assert notice["parked"] is True
    assert "[Handoff from child]" in notice["content"]

    await _resume(coordinator)
    result = await asyncio.wait_for(cycle, 5)

    assert result is done
    assert len(sent) == 3
    assert coordinator.statuses["child"] == "running"
    items = await session.get_items()
    assert items[: len(_OPENING + _PROGRESS)] == _OPENING + _PROGRESS
    assert "Carry on with the pending todos." in str(items[-1]["content"])
    session.close()


async def test_refusals_count_across_resumes_and_stop_the_child_at_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    cycle = asyncio.create_task(_cycle(coordinator, "child", session))
    await _parked(coordinator)
    await _resume(coordinator)

    assert await asyncio.wait_for(cycle, 5) is None
    assert len(sent) == execution._MAX_PROVIDER_REFUSALS
    assert coordinator.provider_refusals == {"child": execution._MAX_PROVIDER_REFUSALS}
    assert coordinator.statuses["child"] == "stopped"
    assert coordinator.errors["child"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert [n["parked"] for n in _notices(coordinator)] == [True, False]
    assert (await session.get_items())[: len(_OPENING + _PROGRESS)] == _OPENING + _PROGRESS
    session.close()


async def test_a_child_already_at_the_cap_is_not_parked_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    for _ in range(execution._MAX_PROVIDER_REFUSALS - 1):
        await coordinator.record_provider_refusal("child")
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    assert await _cycle(coordinator, "child", session) is None

    assert len(sent) == 1
    assert coordinator.statuses["child"] == "stopped"
    assert [n["parked"] for n in _notices(coordinator)] == [False]
    session.close()


async def test_a_parked_child_nobody_resumes_stops_for_good(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(execution, "_REFUSAL_PARK_TIMEOUT_S", 0.05)
    coordinator = await _graph()
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    assert await asyncio.wait_for(_cycle(coordinator, "child", session), 5) is None

    assert len(sent) == 2
    assert coordinator.statuses["child"] == "stopped"
    assert coordinator.errors["child"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert [n["parked"] for n in _notices(coordinator)] == [True, False]
    assert await session.get_items() == _OPENING + _PROGRESS
    session.close()


@pytest.mark.parametrize("resumable", [False, True])
async def test_a_stop_while_parked_stands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resumable: bool
) -> None:
    monkeypatch.setattr(execution, "_REFUSAL_PARK_POLL_S", 0.02)
    coordinator = await _graph()
    await coordinator.attach_runtime("child", resumable=resumable)
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    cycle = asyncio.create_task(_cycle(coordinator, "child", session))
    await _parked(coordinator)
    await coordinator.request_stop("child")

    assert await asyncio.wait_for(cycle, 5) is None
    assert len(sent) == 2
    assert coordinator.statuses["child"] == "stopped"
    assert "child" not in coordinator.errors
    assert [n["parked"] for n in _notices(coordinator)] == [True]
    session.close()


async def test_a_child_stopped_during_its_refused_turn_is_not_reported_parked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(tmp_path, coordinator)

    async def stop() -> None:
        await coordinator.request_stop("child")

    sent = _streams(monkeypatch, _Stream(_usage_policy()), _Stream(_usage_policy(), on_done=stop))

    assert await asyncio.wait_for(_cycle(coordinator, "child", session), 5) is None

    assert len(sent) == 2
    assert coordinator.statuses["child"] == "stopped"
    assert _notices(coordinator) == []
    session.close()


async def test_an_interactive_child_stopped_at_the_cap_cannot_be_revived(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    await coordinator.attach_runtime("child", resumable=True)
    for _ in range(execution._MAX_PROVIDER_REFUSALS - 1):
        await coordinator.record_provider_refusal("child")
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    loop = asyncio.create_task(
        execution.run_agent_loop(
            agent=MagicMock(),
            initial_input=[],
            run_config=MagicMock(),
            context={"parent_id": "root"},
            max_turns=5,
            coordinator=coordinator,
            agent_id="child",
            interactive=True,
            session=session,
        )
    )
    # The loop swallows a cancel and returns, so it must end on its own, not on a timeout.
    done, _ = await asyncio.wait({loop}, timeout=2)
    if not done:
        loop.cancel()
        await asyncio.gather(loop, return_exceptions=True)

    assert loop in done
    assert len(sent) == 1
    assert coordinator.statuses["child"] == "stopped"
    session.close()


@pytest.mark.parametrize("interactive", [False, True])
async def test_a_child_restored_while_parked_on_a_refusal_stops_for_good(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interactive: bool
) -> None:
    coordinator = await _graph()
    await coordinator.park_waiting("child", wait_kind="provider_refusal")
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(None))

    loop = asyncio.create_task(
        execution.run_agent_loop(
            agent=MagicMock(),
            initial_input=[],
            run_config=MagicMock(),
            context={"parent_id": "root"},
            max_turns=5,
            coordinator=coordinator,
            agent_id="child",
            interactive=interactive,
            session=session,
            start_parked=interactive,
        )
    )
    done, _ = await asyncio.wait({loop}, timeout=2)
    if not done:
        loop.cancel()
        await asyncio.gather(loop, return_exceptions=True)

    assert loop in done
    assert sent == []
    assert coordinator.statuses["child"] == "stopped"
    assert coordinator.errors["child"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert [n["parked"] for n in _notices(coordinator)] == [False]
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
    session = await _child_session(tmp_path, coordinator)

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


async def test_the_root_is_retried_but_never_parked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = SQLiteSession("root", tmp_path / "agents.db")
    await session.add_items(_OPENING + _PROGRESS)
    sent = _streams(monkeypatch, _Stream(_usage_policy()))

    assert await _cycle(coordinator, "root", session) is None

    assert len(sent) == 2
    assert coordinator.statuses["root"] == "failed"
    assert coordinator.errors["root"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert "root" not in coordinator.wait_kinds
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
    session = await _child_session(tmp_path, coordinator)
    sent = _streams(monkeypatch, _Stream(_failed_response("server_error", "boom")))

    with pytest.raises(Exception, match=r"response\.failed"):
        await _cycle(coordinator, "child", session)

    assert len(sent) == 1
    assert coordinator.statuses["child"] == "failed"
    assert not coordinator.errors["child"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    assert coordinator.provider_refusals == {}
    assert _notices(coordinator) == []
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


async def test_a_gateway_refusal_is_not_replayed_at_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = SQLiteSession("root", tmp_path / "agents.db")
    await session.add_items(_OPENING + _PROGRESS)
    sent = _streams(monkeypatch, _Stream(execution.GatewayRefusalError("vertex refused the call")))

    assert await _cycle(coordinator, "root", session) is None

    assert len(sent) == 1
    assert coordinator.provider_refusals == {"root": 1}
    assert coordinator.errors["root"].startswith(execution.PROVIDER_REFUSAL_ERROR_PREFIX)
    session.close()


async def test_any_other_provider_refusal_is_still_replayed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = SQLiteSession("root", tmp_path / "agents.db")
    await session.add_items(_OPENING + _PROGRESS)
    sent = _streams(monkeypatch, _Stream(execution.ProviderRefusalError("refused")))

    assert await _cycle(coordinator, "root", session) is None

    assert len(sent) == 2
    session.close()


async def test_a_child_refused_by_a_gateway_parks_without_a_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _child_session(tmp_path, coordinator)
    done = _Stream(None)
    sent = _streams(
        monkeypatch, _Stream(execution.GatewayRefusalError("vertex refused the call")), done
    )

    cycle = asyncio.create_task(_cycle(coordinator, "child", session))
    await _parked(coordinator)

    assert len(sent) == 1
    assert coordinator.statuses["child"] == "waiting"
    assert await session.get_items() == _OPENING + _PROGRESS

    await _resume(coordinator)
    assert await asyncio.wait_for(cycle, 5) is done
    assert len(sent) == 2
    session.close()
