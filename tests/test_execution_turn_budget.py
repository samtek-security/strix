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
from agents.memory import SQLiteSession
from agents.models._response_terminal import response_terminal_failure_error
from litellm.exceptions import ContextWindowExceededError
from openai import APIError, APIStatusError
from openai.types.responses.response_error import ResponseError

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.hooks import CYCLE_TURNS_USED_KEY, TURN_LIMIT_KEY, ReportUsageHooks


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


def _streams(
    monkeypatch: pytest.MonkeyPatch, *streams: _Stream, offsets: list[Any] | None = None
) -> list[int | None]:
    """Serve ``streams`` in turn; returns the max_turns each call was given, and records the
    turns-used offset each call's context carried into ``offsets``."""
    queue = list(streams)
    allowances: list[int | None] = []

    def run_streamed(*_args: Any, **kwargs: Any) -> _Stream:
        allowances.append(kwargs.get("max_turns"))
        if offsets is not None:
            offsets.append(kwargs["context"].get(CYCLE_TURNS_USED_KEY))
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

    async def kept(*_args: Any, **_kwargs: Any) -> bool:
        return False  # the refused content is still in the session, so the child parks

    monkeypatch.setattr(execution, "_drop_persisted_refusal", kept)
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


def _recoveries(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    """Record every recovery the cycle starts: an image strip or a forced compaction."""
    seen: dict[str, list[Any]] = {"strip": [], "compact": []}

    async def strip(_session: Any) -> bool:
        seen["strip"].append(True)
        return True

    async def compact(*_args: Any, force: bool = False, **_kwargs: Any) -> bool:
        seen["compact"].append(force)
        return force

    monkeypatch.setattr(execution, "strip_all_images_from_session", strip)
    monkeypatch.setattr(execution, "_compact_session", compact)
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_BASE_DELAY_S", 0.0)
    monkeypatch.setattr(execution, "_TRANSIENT_MODEL_RETRY_MAX_DELAY_S", 0.0)
    return seen


async def test_retries_across_paths_stop_once_the_allowance_is_spent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An SDK run that hits its own cap reports one turn past it; only the allowance counts."""
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    seen = _recoveries(monkeypatch)
    allowances = _streams(
        monkeypatch,
        _Stream(4, _image_rejection()),
        _Stream(_MAX_TURNS - 4 + 1, _overflow()),
        _Stream(1),
    )

    with pytest.raises(ContextWindowExceededError):
        await _cycle(coordinator, session)
    assert allowances == [_MAX_TURNS, _MAX_TURNS - 4]
    assert seen["strip"] == [True]
    assert True not in seen["compact"]  # the overflow came on the last turn: no paid summary
    assert coordinator.statuses["child"] == "failed"
    session.close()


@pytest.mark.parametrize(
    ("error", "refused"),
    [
        (_image_rejection, False),
        (_overflow, False),
        (_usage_policy, True),
        (lambda: execution.GatewayRefusalError("vertex refused the call"), True),
        (lambda: APIError("stream dropped", _REQUEST, body=None), False),
    ],
    ids=["image", "overflow", "refusal", "gateway-refusal", "transient"],
)
async def test_a_failure_on_the_last_turn_starts_no_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Any, refused: bool
) -> None:
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    seen = _recoveries(monkeypatch)
    before = await session.get_items()
    exc = error()
    allowances = _streams(monkeypatch, _Stream(_MAX_TURNS, exc), _Stream(1))

    cycle = asyncio.create_task(_cycle(coordinator, session))
    done, _ = await asyncio.wait({cycle}, timeout=5)
    assert done, "the child parked or retried with no turns left"

    assert allowances == [_MAX_TURNS]
    assert seen["strip"] == []
    assert True not in seen["compact"]
    assert "child" not in coordinator.wait_kinds
    if refused:
        # Told it stopped, not invited to resume a child with no turns left.
        assert cycle.result() is None
        assert coordinator.statuses["child"] == "stopped"
        notices = [
            m for m in coordinator.runtimes["root"].mailbox if m.get("type") == "provider_refusal"
        ]
        assert len(notices) == 1
    else:
        # The error the last turn ended on is what the cycle raises, unchanged.
        assert cycle.exception() is exc
        assert coordinator.statuses["child"] == "failed"
    # No skip note for a turn that will never run.
    assert "[Step refused]" not in str(await session.get_items())
    assert len(await session.get_items()) <= len(before)
    session.close()


def test_a_pass_is_charged_its_own_turns_and_never_more_than_it_was_allowed() -> None:
    assert execution._turns_spent(None, 5) == 0
    assert execution._turns_spent(_Stream(3), 5) == 3
    assert execution._turns_spent(_Stream(6), 5) == 5
    assert execution._turns_spent(SimpleNamespace(current_turn="3"), 5) == 0


async def test_each_pass_tells_the_turn_warnings_what_earlier_passes_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = await _graph()
    session = await _session(tmp_path, coordinator)
    _recoveries(monkeypatch)
    offsets: list[Any] = []
    done = _Stream(1)
    _streams(
        monkeypatch,
        _Stream(3, _usage_policy()),
        _Stream(4, _image_rejection()),
        done,
        offsets=offsets,
    )

    # A context carried over from an earlier cycle starts this one back at zero.
    assert await _cycle(coordinator, session, **{CYCLE_TURNS_USED_KEY: 9}) is done
    assert offsets == [0, 3, 7]
    session.close()


def _warn_context(requests: int, **context: Any) -> MagicMock:
    ctx = MagicMock()
    ctx.context = {"agent_id": "child", "parent_id": "root", **context}
    ctx.usage = MagicMock()
    ctx.usage.requests = requests
    return ctx


async def test_the_turn_warning_counts_the_turns_earlier_passes_used() -> None:
    """60 of 100 turns spent before a retry: the retry's 10th turn is the cycle's 70th."""
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(
        _warn_context(9, **{CYCLE_TURNS_USED_KEY: 60}), MagicMock(), None, items
    )
    assert len(items) == 1
    assert "Turn budget: 70/100 used" in items[0]["content"]

    fresh: list[Any] = []
    await hooks.on_llm_start(_warn_context(9), MagicMock(), None, fresh)
    assert fresh == []


async def test_the_soft_turn_limit_counts_the_turns_earlier_passes_used() -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    context = {TURN_LIMIT_KEY: 30, CYCLE_TURNS_USED_KEY: 15}
    await hooks.on_llm_start(_warn_context(4, **context), MagicMock(), None, items)
    assert any("You have used 20 of your 30-turn limit" in item["content"] for item in items)


@pytest.mark.parametrize("earlier", [-5, "60", None, True])
async def test_an_unusable_offset_counts_as_none(earlier: Any) -> None:
    hooks = ReportUsageHooks(model="test-model", max_turns=100)
    items: list[Any] = []
    await hooks.on_llm_start(
        _warn_context(69, **{CYCLE_TURNS_USED_KEY: earlier}), MagicMock(), None, items
    )
    assert len(items) == 1
    assert "Turn budget: 70/100 used" in items[0]["content"]
