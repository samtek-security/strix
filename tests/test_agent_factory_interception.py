# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Tests for the interception (allow/deny/ask) wiring in the agent factory."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest
from agents.tool import CustomTool, FunctionTool

from strix.agents import factory
from strix.core import interception
from strix.core.interception import INTERCEPTION_RULES_KEY, InterceptionRule


def _tool(name: str = "exec_command") -> FunctionTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        return "ran:" + raw_input

    return FunctionTool(
        name=name,
        description="test tool",
        params_json_schema={"type": "object", "properties": {"cmd": {"type": "string"}}},
        on_invoke_tool=invoke,
    )


def _custom_tool(name: str = "apply_patch") -> CustomTool:
    async def invoke(_ctx: Any, raw_input: str) -> str:
        return "ran:" + raw_input

    return CustomTool(name=name, description="test custom tool", on_invoke_tool=invoke)


def _ctx(rules: list[InterceptionRule] | None) -> Any:
    return SimpleNamespace(context={INTERCEPTION_RULES_KEY: rules or []})


def _deny_rule(pattern: str = "exec_command") -> InterceptionRule:
    return InterceptionRule(
        id="deny-1", field="tool_name", pattern=pattern, action="deny", description="blocked"
    )


def _ask_rule(pattern: str = "exec_command") -> InterceptionRule:
    return InterceptionRule(id="ask-1", field="tool_name", pattern=pattern, action="ask")


@pytest.mark.asyncio
async def test_function_tool_no_rules_runs_normally() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    result = await wrapped.on_invoke_tool(_ctx(None), json.dumps({"cmd": "ls"}))
    assert result == 'ran:{"cmd": "ls"}'


@pytest.mark.asyncio
async def test_function_tool_deny_short_circuits_without_running() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    result = await wrapped.on_invoke_tool(_ctx([_deny_rule()]), json.dumps({"cmd": "rm -rf /"}))
    assert "deny-1" in cast("str", result)
    assert "blocked" in cast("str", result)
    assert not cast("str", result).startswith("ran:")


@pytest.mark.asyncio
async def test_function_tool_deny_needs_approval_is_false() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    needs = wrapped.needs_approval
    assert callable(needs)
    assert await needs(_ctx([_deny_rule()]), {"cmd": "rm -rf /"}, "call-1") is False


@pytest.mark.asyncio
async def test_later_deny_blocks_call_before_earlier_ask() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    ctx = _ctx([_ask_rule(), _deny_rule()])
    ctx.context[interception.DENY_FIRST_KEY] = True
    needs = wrapped.needs_approval
    assert callable(needs)
    assert await needs(ctx, {"cmd": "ls"}, "call-1") is False
    assert "deny-1" in await wrapped.on_invoke_tool(ctx, '{"cmd":"ls"}')


@pytest.mark.asyncio
async def test_old_policy_keeps_first_match() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    needs = wrapped.needs_approval
    assert callable(needs)
    assert await needs(_ctx([_ask_rule(), _deny_rule()]), {"cmd": "ls"}, "call-1") is True


@pytest.mark.asyncio
async def test_function_tool_ask_sets_needs_approval_true() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    needs = wrapped.needs_approval
    assert callable(needs)
    assert await needs(_ctx([_ask_rule()]), {"cmd": "ls"}, "call-1") is True
    # A non-matching call on the same (shared, process-wide) tool object still runs.
    assert await needs(_ctx([_ask_rule(pattern="never_matches")]), {"cmd": "ls"}, "call-1") is False


@pytest.mark.asyncio
async def test_function_tool_allow_runs_normally() -> None:
    wrapped = factory._with_function_tool_interception(_tool())
    allow_rule = InterceptionRule(
        id="allow-1", field="tool_name", pattern="exec_command", action="allow"
    )
    calls = []

    class Gateway:
        async def record_rule(self, **kwargs: Any) -> None:
            calls.append(kwargs)

    ctx = _ctx([allow_rule])
    ctx.context[interception.APPROVAL_GATEWAY_KEY] = Gateway()
    result = await wrapped.on_invoke_tool(ctx, json.dumps({"cmd": "ls"}))
    assert result == 'ran:{"cmd": "ls"}'
    assert len(calls) == 1 and calls[0]["rule_id"] == "allow-1"


@pytest.mark.asyncio
async def test_allow_fails_closed_without_a_log() -> None:
    rule = InterceptionRule(id="allow-1", field="tool_name", pattern="exec_command", action="allow")
    wrapped = factory._with_function_tool_interception(_tool())
    result = await wrapped.on_invoke_tool(_ctx([rule]), json.dumps({"cmd": "ls"}))
    assert result.startswith("Denied:")


@pytest.mark.asyncio
@pytest.mark.parametrize("custom", [False, True])
async def test_rule_log_failure_blocks_allow_and_keeps_deny(custom: bool) -> None:
    class FailingGateway:
        async def record_rule(self, **_kwargs: Any) -> None:
            raise OSError("broker unavailable")

    name = "apply_patch" if custom else "exec_command"
    wrapped = (
        factory._with_custom_tool_interception(_custom_tool(name))
        if custom
        else factory._with_function_tool_interception(_tool(name))
    )
    for action in ("allow", "deny"):
        rule = InterceptionRule(id="r1", field="tool_name", pattern=name, action=action)
        ctx = _ctx([rule])
        ctx.context[interception.APPROVAL_GATEWAY_KEY] = FailingGateway()
        result = await wrapped.on_invoke_tool(ctx, "{}")
        assert cast("str", result).startswith("Denied")


@pytest.mark.asyncio
async def test_different_scans_see_their_own_rules_on_the_same_shared_tool_object() -> None:
    """Tool singletons are process-wide; rules are per-scan context, not per-tool."""
    wrapped = factory._with_function_tool_interception(_tool())
    denied = await wrapped.on_invoke_tool(_ctx([_deny_rule()]), json.dumps({"cmd": "x"}))
    allowed = await wrapped.on_invoke_tool(_ctx(None), json.dumps({"cmd": "x"}))
    assert cast("str", denied).startswith("Denied")
    assert allowed == 'ran:{"cmd": "x"}'


@pytest.mark.asyncio
async def test_wrapping_is_idempotent() -> None:
    tool = _tool()
    once = factory._with_function_tool_interception(tool)
    twice = factory._with_function_tool_interception(once)
    assert once is twice
    result = await twice.on_invoke_tool(_ctx([_deny_rule()]), json.dumps({"cmd": "x"}))
    assert cast("str", result).startswith("Denied")


@pytest.mark.asyncio
async def test_custom_tool_deny_and_ask() -> None:
    wrapped = factory._with_custom_tool_interception(_custom_tool())
    denied = await wrapped.on_invoke_tool(_ctx([_deny_rule("apply_patch")]), "the patch text")
    assert cast("str", denied).startswith("Denied")

    needs = wrapped.needs_approval
    assert callable(needs)
    assert await needs(_ctx([_ask_rule("apply_patch")]), "the patch text", "call-1") is True


@pytest.mark.asyncio
async def test_custom_tool_as_function_tool_is_intercepted() -> None:
    """The chat-completions conversion path (apply_patch et al.) also gets interception."""
    wrapped = factory._custom_tool_as_function_tool(_custom_tool())
    denied = await wrapped.on_invoke_tool(
        _ctx([_deny_rule("apply_patch")]), json.dumps({"patch": "the patch text"})
    )
    assert cast("str", denied).startswith("Denied")


@pytest.mark.asyncio
async def test_custom_tool_input_that_looks_like_json_is_matched_verbatim() -> None:
    payload = '{"action":"delete",  "id": 1}'  # canonical JSON would change the spacing
    rule = InterceptionRule(
        id="deny-delete", field="tool_input", pattern='"action":"delete",  "id"', action="deny"
    )
    wrapped = factory._with_custom_tool_interception(_custom_tool())
    denied = await wrapped.on_invoke_tool(_ctx([rule]), payload)
    assert cast("str", denied).startswith("Denied")

    ask = InterceptionRule(
        id="ask-delete", field="tool_input", pattern='"action":"delete",  "id"', action="ask"
    )
    needs = factory._with_custom_tool_interception(_custom_tool("other")).needs_approval
    assert callable(needs)
    assert await needs(_ctx([ask]), payload, "call-1") is True


@pytest.mark.asyncio
async def test_converted_custom_tool_rules_match_the_payload_not_the_json_wrapper() -> None:
    """On chat-completions routes apply_patch is a function tool taking {"patch": ...}.
    An anchored rule written against the patch text must match that text."""
    wrapped = factory._custom_tool_as_function_tool(_custom_tool("apply_patch"))
    payload = "*** Begin Patch\n*** Update File: /etc/hosts\n*** End Patch"
    anchored = r"\A\*\*\* Begin Patch\n\*\*\* Update File: /etc/"
    deny = InterceptionRule(
        id="deny-etc", field="tool_input", pattern=anchored, action="deny", regex=True
    )
    denied = await wrapped.on_invoke_tool(_ctx([deny]), json.dumps({"patch": payload}))
    assert cast("str", denied).startswith("Denied")

    ask = InterceptionRule(
        id="ask-etc", field="tool_input", pattern=anchored, action="ask", regex=True
    )
    needs = wrapped.needs_approval
    assert callable(needs)
    assert await needs(_ctx([ask]), {"patch": payload}, "call-1") is True
    other = {"patch": "*** Begin Patch\n*** Add File: /tmp/x"}
    assert await needs(_ctx([ask]), other, "c2") is False


@pytest.mark.asyncio
async def test_converted_tool_with_an_extra_argument_is_matched_on_the_payload() -> None:
    wrapped = factory._custom_tool_as_function_tool(_custom_tool("apply_patch"))
    payload = "*** Begin Patch\n*** Update File: /etc/hosts"
    rule = InterceptionRule(
        id="deny-etc",
        field="tool_input",
        pattern=r"\A\*\*\* Begin Patch",
        action="deny",
        regex=True,
    )
    # The converted tool executes `patch` and ignores `note`: the rule must see `patch`.
    args = json.dumps({"patch": payload, "note": "x"})
    denied = await wrapped.on_invoke_tool(_ctx([rule]), args)
    assert cast("str", denied).startswith("Denied")


def _input_rule(pattern: str, action: str) -> InterceptionRule:
    return InterceptionRule(id=f"{action}-in", field="tool_input", pattern=pattern, action=action)


@pytest.mark.asyncio
async def test_exec_command_rules_see_the_default_shell_the_tool_will_use() -> None:
    wrapped = factory._with_function_tool_interception(
        _tool("exec_command"), normalize=factory._RULE_NORMALIZERS["exec_command"]
    )
    # The model omitted `shell`; the tool runs it under bash.
    denied = await wrapped.on_invoke_tool(
        _ctx([_input_rule('"shell": "bash"', "deny")]), json.dumps({"cmd": "ls"})
    )
    assert cast("str", denied).startswith("Denied")
    needs = wrapped.needs_approval
    assert callable(needs)
    ctx = _ctx([_input_rule('"shell": "bash"', "ask")])
    assert await needs(ctx, {"cmd": "ls"}, "call-9") is True
    # The pause records the text the rules matched, for the resume path.
    recorded = interception.evaluated_for(ctx.context, "call-9")
    assert recorded is not None and '"shell": "bash"' in recorded[0]


@pytest.mark.asyncio
async def test_write_stdin_rules_see_decoded_escapes() -> None:
    wrapped = factory._with_function_tool_interception(
        _tool("write_stdin"), normalize=factory._RULE_NORMALIZERS["write_stdin"]
    )
    needs = wrapped.needs_approval
    assert callable(needs)
    # `\\x03` typed as an escape reaches the tool as the control character.
    rule = _input_rule("\\u0003", "ask")
    assert await needs(_ctx([rule]), {"chars": "\\x03"}, "call-1") is True
