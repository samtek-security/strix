# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Tests for the ask/approve/reject-and-resume path in strix.core.execution."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any

import pytest
from agents.tool_context import ToolContext

from strix.core import execution as execution_module
from strix.core import interception
from strix.core.agents import AgentCoordinator
from strix.core.execution import (
    _dedup_key,
    _resolve_interruptions,
    _wait_for_human_decision,
)
from strix.core.interception import (
    APPROVAL_GATEWAY_KEY,
    ASK_DEADLINE_AT_KEY,
    ASK_TIMEOUT_SECONDS_KEY,
    INTERCEPTION_RULES_KEY,
    AuditUnavailableError,
    InterceptionDecision,
    InterceptionRule,
)
from strix.tools.proxy import tools as proxy_tools


@dataclass
class _FakeApprovalItem:
    tool_name: str
    raw_item: dict[str, Any]


@dataclass
class _FakeRunState:
    approved: list[Any] = field(default_factory=list)
    rejected: list[tuple[Any, str | None]] = field(default_factory=list)

    def approve(self, item: Any, always_approve: bool = False) -> None:  # noqa: ARG002
        self.approved.append(item)

    def reject(
        self,
        item: Any,
        always_reject: bool = False,  # noqa: ARG002
        *,
        rejection_message: str | None = None,
    ) -> None:
        self.rejected.append((item, rejection_message))


@dataclass
class _FakeInterruptedStream:
    interruptions: list[_FakeApprovalItem]
    _state: _FakeRunState = field(default_factory=_FakeRunState)

    def to_state(self) -> _FakeRunState:
        return self._state


class _ScriptedGateway:
    """An ApprovalGateway whose poll() answers from a fixed script of statuses."""

    def __init__(self, statuses: list[str]) -> None:
        self._statuses = list(statuses)
        self.requests: list[dict[str, Any]] = []
        self.polls = 0
        self.closed: list[str] = []
        self.expired: list[dict[str, Any]] = []

    async def record_expired_ask(self, **kwargs: Any) -> None:
        self.expired.append(kwargs)

    async def request(
        self,
        *,
        dedup_key: str,
        tool_name: str,
        tool_input_summary: str,
        rule_id: str,
        rule_description: str,
        ttl_seconds: float,
    ) -> str:
        self.requests.append(
            {
                "dedup_key": dedup_key,
                "tool_name": tool_name,
                "tool_input_summary": tool_input_summary,
                "rule_id": rule_id,
                "rule_description": rule_description,
                "ttl_seconds": ttl_seconds,
            }
        )
        return "approval-1"

    async def poll(self, approval_id: str) -> str:  # noqa: ARG002
        self.polls += 1
        if self._statuses:
            return self._statuses.pop(0)
        return "pending"

    async def close_timeout(self, approval_id: str) -> None:
        self.closed.append(approval_id)


class _StructuredGateway(_ScriptedGateway):
    def __init__(self, statuses: list[str]) -> None:
        super().__init__(statuses)
        self.calls: list[dict[str, Any]] = []

    async def request_for_call(
        self, *, agent_id: str, call_id: str, arguments: dict[str, Any], **kwargs: Any
    ) -> str:
        self.calls.append({"agent_id": agent_id, "call_id": call_id, "arguments": arguments})
        return await self.request(**kwargs)


@pytest.mark.asyncio
async def test_replay_deferral_binds_each_call_and_consumes_once() -> None:
    class Client:
        _is_gateway_capture = True

        async def replay_deferred(self, **_kwargs: Any) -> None:
            raise AssertionError("not invoked during preparation")

    class Gateway(_ScriptedGateway):
        async def prepare_deferred_replay(self, **kwargs: Any) -> str:
            return "ticket-" + kwargs["call_id"]

    client = Client()
    context = {
        "agent_id": "agent-a",
        "caido_client": client,
        INTERCEPTION_RULES_KEY: [_ask_rule("repeat_request")],
        APPROVAL_GATEWAY_KEY: Gateway([]),
    }
    items = [
        _FakeApprovalItem(
            tool_name="repeat_request",
            raw_item={
                "call_id": call_id,
                "arguments": '{"request_id":"cap-1"}',
            },
        )
        for call_id in ("one", "two")
    ]
    state = await _resolve_interruptions(
        _FakeInterruptedStream(items), context=context, report=None
    )
    assert len(state.approved) == 2
    args = {"request_id": "cap-1", "modifications": None}
    assert interception.consume_deferred_replay(context, "one", args, client) == "ticket-one"
    assert interception.consume_deferred_replay(context, "one", args, client) is None
    assert (
        interception.consume_deferred_replay(context, "two", {"request_id": "cap-2"}, client)
        is None
    )
    assert interception.consume_deferred_replay(context, "two", args, client) is None


@pytest.mark.asyncio
async def test_replay_deferral_refuses_failed_ticket_preparation() -> None:
    class Client:
        _is_gateway_capture = True

        async def replay_deferred(self, **_kwargs: Any) -> None:
            raise AssertionError("not invoked during preparation")

    class Gateway(_ScriptedGateway):
        async def prepare_deferred_replay(self, **_kwargs: Any) -> str:
            raise RuntimeError("unavailable")

    context = {
        "agent_id": "agent-a",
        "caido_client": Client(),
        INTERCEPTION_RULES_KEY: [_ask_rule("repeat_request")],
        APPROVAL_GATEWAY_KEY: Gateway([]),
    }
    item = _FakeApprovalItem(
        tool_name="repeat_request",
        raw_item={"call_id": "one", "arguments": '{"request_id":"cap-1"}'},
    )
    state = await _resolve_interruptions(
        _FakeInterruptedStream([item]), context=context, report=None
    )
    assert not state.approved and len(state.rejected) == 1


@pytest.mark.asyncio
async def test_expired_replay_deferral_records_timeout() -> None:
    class Client:
        _is_gateway_capture = True

        async def replay_deferred(self, **_kwargs: Any) -> None:
            raise AssertionError("must not invoke")

    class Gateway(_ScriptedGateway):
        async def prepare_deferred_replay(self, **_kwargs: Any) -> str:
            raise AssertionError("must not prepare")

    gateway = Gateway([])
    context = {
        "agent_id": "agent-a",
        "caido_client": Client(),
        INTERCEPTION_RULES_KEY: [_ask_rule("repeat_request")],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: 0,
    }
    item = _FakeApprovalItem(
        tool_name="repeat_request",
        raw_item={
            "call_id": "one",
            "arguments": '{"request_id":"cap-1"}',
        },
    )
    state = await _resolve_interruptions(
        _FakeInterruptedStream([item]), context=context, report=None
    )
    assert not state.approved and len(state.rejected) == 1
    assert len(gateway.expired) == 1 and gateway.expired[0]["tool_name"] == "repeat_request"


@pytest.mark.asyncio
async def test_expired_replay_audit_failure_stops_scan() -> None:
    class Client:
        _is_gateway_capture = True

        async def replay_deferred(self, **_kwargs: Any) -> None:
            raise AssertionError("must not invoke")

    class Gateway(_ScriptedGateway):
        async def prepare_deferred_replay(self, **_kwargs: Any) -> str:
            raise AssertionError("must not prepare")

        async def record_expired_ask(self, **_kwargs: Any) -> None:
            raise RuntimeError("audit unavailable")

    coordinator = AgentCoordinator()
    context = {
        "agent_id": "agent-a",
        "coordinator": coordinator,
        "caido_client": Client(),
        INTERCEPTION_RULES_KEY: [_ask_rule("repeat_request")],
        APPROVAL_GATEWAY_KEY: Gateway([]),
        ASK_TIMEOUT_SECONDS_KEY: 0,
    }
    item = _FakeApprovalItem(
        tool_name="repeat_request",
        raw_item={"call_id": "one", "arguments": '{"request_id":"cap-1"}'},
    )
    with pytest.raises(AuditUnavailableError, match="timeout audit unavailable"):
        await _resolve_interruptions(_FakeInterruptedStream([item]), context=context, report=None)
    assert isinstance(coordinator.fatal_error, AuditUnavailableError)


@pytest.mark.asyncio
async def test_gateway_tool_uses_only_its_bound_one_shot_ticket() -> None:
    class Client:
        _is_gateway_capture = True

        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        async def replay_deferred(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(kwargs)
            return {
                "status": "DONE",
                "session_id": "s1",
                "elapsed_ms": 1,
                "response_raw": b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                "capture_id": "gw-replayed",
            }

    client = Client()
    context = {"agent_id": "agent-a", "caido_client": client}
    arguments = {"request_id": "cap-1"}
    assert interception.remember_deferred_replay(
        context, "agent-a", "one", arguments, client, "ticket-one", time.monotonic() + 30
    )
    ctx = ToolContext(
        context=context, tool_name="repeat_request", tool_call_id="one", tool_arguments="{}"
    )
    result = json.loads(await proxy_tools.repeat_request.on_invoke_tool(ctx, json.dumps(arguments)))
    assert result["success"] is True and result["capture_id"] == "gw-replayed"
    assert client.calls[0]["ticket"] == "ticket-one"
    second = json.loads(await proxy_tools.repeat_request.on_invoke_tool(ctx, json.dumps(arguments)))
    assert second["success"] is False and len(client.calls) == 1


def test_replay_result_names_the_replayed_capture_only_when_the_gateway_did() -> None:
    replay = {
        "status": "DONE",
        "session_id": "s1",
        "elapsed_ms": 1,
        "response_raw": b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    }
    without = json.loads(proxy_tools._format_replay_tool_result(replay))
    assert without["success"] is True and "capture_id" not in without
    replayed = "gw-" + "a" * 12 + "-" + "b" * 32
    named = json.loads(proxy_tools._format_replay_tool_result({**replay, "capture_id": replayed}))
    assert named["capture_id"] == replayed
    for absent in (None, "", 7, ["x"]):
        out = json.loads(proxy_tools._format_replay_tool_result({**replay, "capture_id": absent}))
        assert "capture_id" not in out


@pytest.mark.asyncio
async def test_structured_gateway_receives_each_call_with_its_agent_and_arguments() -> None:
    gateway = _StructuredGateway(["approved", "approved"])
    context = {
        "agent_id": "agent-a",
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
    }
    items = [
        _FakeApprovalItem(
            tool_name="exec_command", raw_item={"call_id": call_id, "arguments": '{"cmd":"same"}'}
        )
        for call_id in ("call-1", "call-2")
    ]
    state = await _resolve_interruptions(
        _FakeInterruptedStream(items), context=context, report=None
    )
    assert len(state.approved) == 2
    assert gateway.calls == [
        {"agent_id": "agent-a", "call_id": "call-1", "arguments": {"cmd": "same"}},
        {"agent_id": "agent-a", "call_id": "call-2", "arguments": {"cmd": "same"}},
    ]


@pytest.mark.asyncio
async def test_missing_call_identity_falls_back_to_an_ordinary_ask() -> None:
    gateway = _StructuredGateway(["denied"])
    context = {INTERCEPTION_RULES_KEY: [_ask_rule()], APPROVAL_GATEWAY_KEY: gateway}
    await _resolve_interruptions(_FakeInterruptedStream([_item()]), context=context, report=None)
    assert not gateway.calls
    assert len(gateway.requests) == 1


def _ask_rule(pattern: str = "exec_command") -> InterceptionRule:
    return InterceptionRule(
        id="ask-1", field="tool_name", pattern=pattern, action="ask", description="risky"
    )


def _item(
    tool_name: str = "exec_command", arguments: str = '{"cmd":"rm -rf /"}'
) -> _FakeApprovalItem:
    return _FakeApprovalItem(tool_name=tool_name, raw_item={"arguments": arguments})


def test_dedup_key_is_deterministic_and_input_sensitive() -> None:
    a = _dedup_key("exec_command", '{"cmd":"ls"}')
    b = _dedup_key("exec_command", '{"cmd":"ls"}')
    c = _dedup_key("exec_command", '{"cmd":"pwd"}')
    assert a == b
    assert a != c


@pytest.mark.asyncio
async def test_approved_decision_resumes_with_approve() -> None:
    gateway = _ScriptedGateway(["approved"])
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: 5.0,
    }
    item = _item()
    stream = _FakeInterruptedStream(interruptions=[item])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert state.approved == [item]
    assert state.rejected == []
    assert gateway.requests[0]["rule_id"] == "ask-1"
    assert gateway.requests[0]["tool_name"] == "exec_command"


@pytest.mark.asyncio
async def test_denied_decision_resumes_with_reject() -> None:
    gateway = _ScriptedGateway(["denied"])
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
    }
    item = _item()
    stream = _FakeInterruptedStream(interruptions=[item])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert state.approved == []
    assert len(state.rejected) == 1
    rejected_item, message = state.rejected[0]
    assert rejected_item is item
    assert "ask-1" in (message or "")


class _HintingGateway(_ScriptedGateway):
    """A channel that knows why nobody could approve a request."""

    def refusal_hint(self, key: str) -> str:
        known = [*(request["dedup_key"] for request in self.requests), "call-1"]
        return "Ask again with a shorter one." if key in known else ""


@pytest.mark.asyncio
async def test_the_agent_reads_why_a_denied_call_could_not_be_approved() -> None:
    for statuses, count in ((["denied"], 1), (["approved"], 0)):
        gateway = _HintingGateway(statuses)
        context = {INTERCEPTION_RULES_KEY: [_ask_rule()], APPROVAL_GATEWAY_KEY: gateway}
        state = await _resolve_interruptions(
            _FakeInterruptedStream([_item()]), context=context, report=None
        )
        messages = [message or "" for _, message in state.rejected]
        assert len(messages) == count
        assert all("ask-1" in m and m.endswith(" Ask again with a shorter one.") for m in messages)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [RuntimeError("canary"), None, b"canary", object()])
async def test_a_channel_that_gives_no_hint_leaves_the_call_refused(
    answer: object, caplog: pytest.LogCaptureFixture
) -> None:
    class Gateway(_ScriptedGateway):
        def refusal_hint(self, _key: str) -> object:
            if isinstance(answer, Exception):
                raise answer
            return answer

    context = {INTERCEPTION_RULES_KEY: [_ask_rule()], APPROVAL_GATEWAY_KEY: Gateway(["denied"])}
    state = await _resolve_interruptions(
        _FakeInterruptedStream([_item()]), context=context, report=None
    )
    [(_, message)] = state.rejected
    assert message == "Denied by interception rule 'ask-1' (denied). risky"
    assert "canary" not in caplog.text
    assert ("RuntimeError" in caplog.text) is isinstance(answer, Exception)


@pytest.mark.asyncio
async def test_the_agent_reads_why_a_deferred_replay_could_not_be_approved() -> None:
    class Client:
        _is_gateway_capture = True

        async def replay_deferred(self, **_kwargs: Any) -> None:
            raise ValueError("gateway replay refused")

    client, arguments = Client(), {"request_id": "cap-1"}
    for gateway, end in (
        (_HintingGateway([]), " Ask again with a shorter one."),
        (None, "refused"),
    ):
        context = {"agent_id": "agent-a", "caido_client": client, APPROVAL_GATEWAY_KEY: gateway}
        assert interception.remember_deferred_replay(
            context, "agent-a", "call-1", arguments, client, "ticket", time.monotonic() + 30
        )
        ctx = ToolContext(
            context=context,
            tool_name="repeat_request",
            tool_call_id="call-1",
            tool_arguments="{}",
        )
        result = json.loads(
            await proxy_tools.repeat_request.on_invoke_tool(ctx, json.dumps(arguments))
        )
        assert result["success"] is False
        assert "gateway replay refused" in result["error"] and result["error"].endswith(end)


@pytest.mark.asyncio
async def test_unexplained_pause_defaults_to_deny() -> None:
    """No rule matches and/or no gateway configured: reject, never guess allow."""
    context: dict[str, Any] = {}
    item = _item()
    stream = _FakeInterruptedStream(interruptions=[item])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert state.approved == []
    assert len(state.rejected) == 1
    assert state.rejected[0][0] is item


@pytest.mark.asyncio
async def test_empty_interruptions_is_a_no_op() -> None:
    context = {INTERCEPTION_RULES_KEY: [_ask_rule()], APPROVAL_GATEWAY_KEY: _ScriptedGateway([])}
    stream = _FakeInterruptedStream(interruptions=[])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert state.approved == []
    assert state.rejected == []


@pytest.mark.asyncio
async def test_wait_for_human_decision_times_out_and_pings_report() -> None:
    """A tiny, real timeout: the deadline check runs before any sleep, so this
    settles in well under a second with no need to fake the clock."""
    gateway = _ScriptedGateway([])  # never answers
    decision = InterceptionDecision(rule=_ask_rule(), action="ask")
    pings: list[str] = []

    outcome = await asyncio.wait_for(
        _wait_for_human_decision(
            gateway,
            decision=decision,
            tool_name="exec_command",
            input_text='{"cmd":"rm -rf /"}',
            timeout=0.01,
            report=pings.append,
        ),
        timeout=5,
    )

    assert outcome == "denied"
    assert gateway.polls >= 1
    assert gateway.closed == ["approval-1"]
    assert any("exec_command" in p for p in pings)


@pytest.mark.asyncio
@pytest.mark.parametrize("budget", [0, 0.0, -5])
async def test_no_budget_left_denies_at_once_without_opening_an_approval(budget: float) -> None:
    gateway = _ScriptedGateway(["approved"])  # would approve, if it were ever asked
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: budget,
    }
    item = _item()
    stream = _FakeInterruptedStream(interruptions=[item])

    state = await asyncio.wait_for(
        _resolve_interruptions(stream, context=context, report=None), timeout=2
    )

    assert state.approved == []
    assert [rejected for rejected, _ in state.rejected] == [item]
    assert gateway.requests == []
    assert gateway.polls == 0
    assert gateway.expired == [
        {
            "dedup_key": _dedup_key("exec_command", '{"cmd": "rm -rf /"}'),
            "tool_name": "exec_command",
            "tool_input_summary": '{"cmd": "rm -rf /"}',
            "rule_id": "ask-1",
            "rule_description": "risky",
        }
    ]


@pytest.mark.asyncio
async def test_expired_ask_stops_when_recording_fails() -> None:
    class FailingGateway(_ScriptedGateway):
        async def record_expired_ask(self, **kwargs: Any) -> None:  # noqa: ARG002
            raise OSError("broker unavailable")

    gateway = FailingGateway([])
    with pytest.raises(AuditUnavailableError, match="timeout audit unavailable") as caught:
        await _wait_for_human_decision(
            gateway,
            decision=InterceptionDecision(rule=_ask_rule(), action="ask"),
            tool_name="exec_command",
            input_text="{}",
            timeout=0,
            report=None,
        )

    assert isinstance(caught.value.__cause__, OSError)
    assert gateway.requests == []
    assert gateway.polls == 0


@pytest.mark.asyncio
async def test_expired_ask_waits_for_durable_handoff_before_rejecting() -> None:
    entered, persisted = asyncio.Event(), asyncio.Event()

    class WaitingGateway(_ScriptedGateway):
        async def record_expired_ask(self, **kwargs: Any) -> None:
            entered.set()
            await persisted.wait()
            await super().record_expired_ask(**kwargs)

    gateway = WaitingGateway([])
    item = _item()
    stream = _FakeInterruptedStream(interruptions=[item])
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: 0,
    }
    task = asyncio.create_task(_resolve_interruptions(stream, context=context, report=None))
    await asyncio.wait_for(entered.wait(), timeout=2)
    assert not task.done()
    assert stream._state.rejected == []
    persisted.set()
    state = await asyncio.wait_for(task, timeout=2)
    assert [rejected for rejected, _ in state.rejected] == [item]
    assert len(gateway.expired) == 1


@pytest.mark.asyncio
async def test_expired_ask_stops_if_gateway_cannot_record() -> None:
    gateway = _ScriptedGateway([])
    gateway.record_expired_ask = None  # type: ignore[method-assign, assignment]
    with pytest.raises(AuditUnavailableError, match="cannot durably record"):
        await _wait_for_human_decision(
            gateway,
            decision=InterceptionDecision(rule=_ask_rule(), action="ask"),
            tool_name="exec_command",
            input_text="{}",
            timeout=0,
            report=None,
        )


@pytest.mark.asyncio
async def test_expired_ask_stops_if_handoff_stalls(monkeypatch: pytest.MonkeyPatch) -> None:
    class StalledGateway(_ScriptedGateway):
        async def record_expired_ask(self, **kwargs: Any) -> None:  # noqa: ARG002
            await asyncio.Event().wait()

    monkeypatch.setattr(execution_module, "_AUDIT_HANDOFF_TIMEOUT_S", 0.01)
    with pytest.raises(AuditUnavailableError, match="timeout audit unavailable") as caught:
        await _wait_for_human_decision(
            StalledGateway([]),
            decision=InterceptionDecision(rule=_ask_rule(), action="ask"),
            tool_name="exec_command",
            input_text="{}",
            timeout=0,
            report=None,
        )
    assert isinstance(caught.value.__cause__, TimeoutError)


@pytest.mark.asyncio
async def test_resume_matches_the_same_rule_the_wrapper_matched() -> None:
    """The wrapper pauses on the parsed arguments; the resume path sees the raw
    string. A differently spaced/ordered encoding must still reach the gateway."""
    gateway = _ScriptedGateway(["approved"])
    rule = InterceptionRule(
        id="ask-rm", field="tool_input", pattern='"cmd": "rm -rf', action="ask", description="risky"
    )
    context = {
        INTERCEPTION_RULES_KEY: [rule],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: 5.0,
    }
    item = _item(arguments='{ "b": 1,\n "cmd": "rm -rf /x" }')
    stream = _FakeInterruptedStream(interruptions=[item])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert state.approved == [item]
    assert gateway.requests and gateway.requests[0]["rule_id"] == "ask-rm"


@pytest.mark.asyncio
async def test_native_custom_tool_input_is_read_from_the_input_field() -> None:
    gateway = _ScriptedGateway(["denied"])
    rule = InterceptionRule(id="ask-patch", field="tool_input", pattern="/etc/", action="ask")
    context = {INTERCEPTION_RULES_KEY: [rule], APPROVAL_GATEWAY_KEY: gateway}
    item = _FakeApprovalItem(
        tool_name="apply_patch", raw_item={"input": "*** Update File: /etc/hosts"}
    )
    stream = _FakeInterruptedStream(interruptions=[item])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert len(state.rejected) == 1
    assert "ask-patch" in (state.rejected[0][1] or "")
    assert gateway.requests[0]["rule_id"] == "ask-patch"


@pytest.mark.asyncio
async def test_each_ask_measures_the_deadline_when_it_asks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two interruptions in one stream: the clock moves past the deadline between
    them, so the first may wait and the second must deny at once, with no request."""
    clock = {"now": 1_000.0}
    monkeypatch.setattr("strix.core.execution.time.time", lambda: clock["now"])
    gateway = _ScriptedGateway(["approved"])
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: 300.0,
        ASK_DEADLINE_AT_KEY: 1_100.0,  # 100 s left for the first ask
    }
    first, second = _item(arguments='{"cmd":"a"}'), _item(arguments='{"cmd":"b"}')

    real_poll = gateway.poll

    async def poll_then_move_clock(approval_id: str) -> str:
        status = await real_poll(approval_id)
        clock["now"] = 1_200.0  # the engagement's budget is now spent
        return status

    gateway.poll = poll_then_move_clock  # type: ignore[method-assign]
    stream = _FakeInterruptedStream(interruptions=[first, second])

    state = await _resolve_interruptions(stream, context=context, report=None)

    assert state.approved == [first]
    assert [item for item, _ in state.rejected] == [second]
    assert len(gateway.requests) == 1, "the second ask must not open an approval"
    assert gateway.requests[0]["ttl_seconds"] == pytest.approx(100.0)


@pytest.mark.asyncio
async def test_a_deadline_already_passed_denies_without_asking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("strix.core.execution.time.time", lambda: 5_000.0)
    gateway = _ScriptedGateway(["approved"])
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_DEADLINE_AT_KEY: 4_000.0,
    }
    item = _item()
    state = await _resolve_interruptions(
        _FakeInterruptedStream(interruptions=[item]), context=context, report=None
    )
    assert state.approved == [] and [i for i, _ in state.rejected] == [item]
    assert gateway.requests == []


class _StalledGateway(_ScriptedGateway):
    """request() or poll() never returns: the I/O itself outlasts the deadline."""

    def __init__(self, *, stall: str) -> None:
        super().__init__(["approved"])
        self._stall = stall

    async def request(self, **kwargs: Any) -> str:
        if self._stall == "request":
            await asyncio.sleep(3600)
        return await super().request(**kwargs)

    async def poll(self, approval_id: str) -> str:
        if self._stall == "poll":
            await asyncio.sleep(3600)
        return await super().poll(approval_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("stall", ["request", "poll"])
async def test_a_stalled_gateway_call_cannot_hold_the_run_past_the_deadline(stall: str) -> None:
    gateway = _StalledGateway(stall=stall)
    decision = InterceptionDecision(rule=_ask_rule(), action="ask")
    outcome = await asyncio.wait_for(
        _wait_for_human_decision(
            gateway,
            decision=decision,
            tool_name="exec_command",
            input_text="{}",
            timeout=0.2,
            report=None,
        ),
        timeout=5,  # the stall is an hour: only the ask's own deadline can end this
    )
    assert outcome == "denied"


@pytest.mark.asyncio
async def test_an_approval_read_after_the_deadline_is_denied_not_honored() -> None:
    """The poll itself returns late, with "approved": the deadline is rechecked
    immediately before honoring it."""

    class LateApproval(_ScriptedGateway):
        async def poll(self, approval_id: str) -> str:  # noqa: ARG002
            await asyncio.sleep(0.15)  # still inside wait_for's window, past the deadline below
            return "approved"

    gateway = LateApproval([])
    decision = InterceptionDecision(rule=_ask_rule(), action="ask")
    outcome = await _wait_for_human_decision(
        gateway,
        decision=decision,
        tool_name="exec_command",
        input_text="{}",
        timeout=0.1,
        report=None,
    )
    assert outcome == "denied"


@pytest.mark.asyncio
async def test_a_json_looking_custom_tool_payload_is_matched_verbatim() -> None:
    """A native custom tool's input is opaque text. A rule written against that
    exact text must match it even though it parses as JSON and would canonicalize
    differently."""
    payload = '{"action":"delete",  "id": 1}'  # two spaces: canonical form would change it
    gateway = _ScriptedGateway(["denied"])
    rule = InterceptionRule(
        id="deny-delete", field="tool_input", pattern='"action":"delete",  "id"', action="ask"
    )
    context = {INTERCEPTION_RULES_KEY: [rule], APPROVAL_GATEWAY_KEY: gateway}
    item = _FakeApprovalItem(tool_name="custom_tool", raw_item={"input": payload})

    state = await _resolve_interruptions(
        _FakeInterruptedStream(interruptions=[item]), context=context, report=None
    )

    assert gateway.requests and gateway.requests[0]["rule_id"] == "deny-delete"
    assert [rejected for rejected, _ in state.rejected] == [item]


@pytest.mark.asyncio
async def test_identical_parallel_calls_are_asked_once() -> None:
    gateway = _ScriptedGateway(["approved", "denied"])
    context = {
        INTERCEPTION_RULES_KEY: [_ask_rule()],
        APPROVAL_GATEWAY_KEY: gateway,
        ASK_TIMEOUT_SECONDS_KEY: 5.0,
    }
    # Same call, formatted differently: still one ask, one decision for both.
    first = _item(arguments='{"cmd":"rm -rf /x"}')
    second = _item(arguments='{ "cmd": "rm -rf /x" }')
    other = _item(arguments='{"cmd":"ls"}')

    state = await _resolve_interruptions(
        _FakeInterruptedStream(interruptions=[first, second, other]), context=context, report=None
    )

    assert len(gateway.requests) == 2, "one ask per distinct call, not per call"
    assert first in state.approved and second in state.approved
    assert [item for item, _ in state.rejected] == [other]


@pytest.mark.asyncio
async def test_a_gateway_timeout_before_the_deadline_is_retried_not_treated_as_expiry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The gateway's own TimeoutError (an HTTP client timeout) is a transient poll
    failure: the ask goes on to the next poll and can still be approved."""

    monkeypatch.setattr("strix.core.execution._ASK_POLL_INTERVAL_S", 0.01)

    class FlakyThenApproved(_ScriptedGateway):
        async def poll(self, approval_id: str) -> str:  # noqa: ARG002
            self.polls += 1
            if self.polls == 1:
                raise TimeoutError("client timed out")
            return "approved"

    gateway = FlakyThenApproved([])
    decision = InterceptionDecision(rule=_ask_rule(), action="ask")
    outcome = await _wait_for_human_decision(
        gateway,
        decision=decision,
        tool_name="exec_command",
        input_text="{}",
        timeout=30,
        report=None,
    )
    assert outcome == "approved"
    assert gateway.polls == 2


@pytest.mark.asyncio
async def test_resume_uses_the_text_the_rules_matched_when_the_call_paused() -> None:
    """The approval is built from what the rules saw at the pause (here a converted
    tool's unwrapped payload), not from the model's raw arguments."""
    gateway = _ScriptedGateway(["denied"])
    payload = "*** Begin Patch\n*** Update File: /etc/hosts"
    rule = InterceptionRule(
        id="ask-etc", field="tool_input", pattern=r"\A\*\*\* Begin Patch", action="ask", regex=True
    )
    context = {INTERCEPTION_RULES_KEY: [rule], APPROVAL_GATEWAY_KEY: gateway}
    interception.remember_evaluated(context, "call-1", payload, verbatim=True)
    arguments = json.dumps({"patch": payload, "note": "extra"})
    item = _FakeApprovalItem(
        tool_name="apply_patch", raw_item={"arguments": arguments, "call_id": "call-1"}
    )
    state = await _resolve_interruptions(
        _FakeInterruptedStream(interruptions=[item]), context=context, report=None
    )
    assert gateway.requests and gateway.requests[0]["rule_id"] == "ask-etc"
    assert [rejected for rejected, _ in state.rejected] == [item]


@pytest.mark.asyncio
async def test_resume_without_a_record_matches_the_full_arguments() -> None:
    gateway = _ScriptedGateway(["denied"])
    rule = InterceptionRule(id="ask-etc", field="tool_input", pattern="/etc/hosts", action="ask")
    context = {INTERCEPTION_RULES_KEY: [rule], APPROVAL_GATEWAY_KEY: gateway}
    arguments = json.dumps({"patch": "harmless", "path": "/etc/hosts"})
    item = _FakeApprovalItem(tool_name="apply_patch", raw_item={"arguments": arguments})
    await _resolve_interruptions(
        _FakeInterruptedStream(interruptions=[item]), context=context, report=None
    )
    assert gateway.requests and gateway.requests[0]["rule_id"] == "ask-etc"


@pytest.mark.asyncio
async def test_an_opaque_input_with_a_lone_surrogate_does_not_abort_the_scan() -> None:
    gateway = _ScriptedGateway(["denied"])
    rule = InterceptionRule(id="ask-all", field="tool_name", pattern="custom", action="ask")
    context = {INTERCEPTION_RULES_KEY: [rule], APPROVAL_GATEWAY_KEY: gateway}
    item = _FakeApprovalItem(tool_name="custom_tool", raw_item={"input": "bad \ud800 text"})

    state = await _resolve_interruptions(
        _FakeInterruptedStream(interruptions=[item]), context=context, report=None
    )

    assert [rejected for rejected, _ in state.rejected] == [item]
    assert gateway.requests
    gateway.requests[0]["tool_input_summary"].encode("utf-8")  # transport-safe
