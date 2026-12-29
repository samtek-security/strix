# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Build SandboxAgents for root + child Strix runs."""

from __future__ import annotations

import contextlib
import dataclasses
import inspect
import json
import logging
import re
from typing import TYPE_CHECKING, Any, cast

from agents.agent import ToolsToFinalOutputResult
from agents.exceptions import ModelBehaviorError
from agents.sandbox import SandboxAgent
from agents.sandbox.capabilities import Filesystem, Shell
from agents.sandbox.errors import InvalidManifestPathError
from agents.sandbox.session.pty_types import PTY_YIELD_TIME_MS_MAX
from agents.tool import CustomTool, FunctionTool, Tool, default_tool_error_function
from pydantic import ValidationError

from strix.agents.prompt import BASE_INSTRUCTIONS, render_system_prompt
from strix.config import load_settings
from strix.config.tool_call_arguments import describe_malformed_arguments, describe_schema_faults
from strix.core import interception
from strix.core.run_rules import with_rules
from strix.tools.agents_graph.tools import (
    agent_finish,
    create_agent,
    send_message_to_agent,
    stop_agent,
    view_agent_graph,
    wait_for_agents,
)
from strix.tools.coverage.tools import (
    list_coverage,
    record_coverage,
    record_discovery,
    update_coverage,
)
from strix.tools.finish.tool import finish_scan
from strix.tools.load_skill.tool import load_skill
from strix.tools.mcp import (
    call_mcp,
    describe_mcp,
    get_mcp_tool_schema,
    list_mcps,
    search_mcp_tools,
)
from strix.tools.notes.tools import (
    create_note,
    delete_note,
    get_note,
    list_notes,
    update_note,
)
from strix.tools.nullish import is_nullish
from strix.tools.output_store import bound_and_store, bound_text
from strix.tools.proxy.tools import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
    websocket_probe,
)
from strix.tools.reporting.tool import (
    create_dependency_report,
    create_vulnerability_report,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)
from strix.tools.test_objects.tools import register_test_object, with_registration_reminder
from strix.tools.thinking.tool import think
from strix.tools.threat_model.tools import (
    amend_threat_model,
    get_threat_model,
    save_threat_model,
)
from strix.tools.todo.tools import (
    create_todo,
    delete_todo,
    list_todos,
    mark_todo_done,
    mark_todo_pending,
    update_todo,
)
from strix.tools.wait_for_user.tool import wait_for_user
from strix.tools.web_search.tool import web_get_contents, web_search


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping, Sequence

    from agents import RunContextWrapper
    from agents.model_settings import ModelSettings
    from agents.tool import FunctionToolResult

    from strix.core.tiers import TierRun


logger = logging.getLogger(__name__)


_CUSTOM_TOOL_INPUT_FIELD_BY_NAME = {
    "apply_patch": "patch",
}
_DEFAULT_CUSTOM_TOOL_INPUT_FIELD = "input"


def _custom_tool_input_field(tool: CustomTool) -> str:
    return _CUSTOM_TOOL_INPUT_FIELD_BY_NAME.get(tool.name, _DEFAULT_CUSTOM_TOOL_INPUT_FIELD)


def _raw_input_schema(tool: CustomTool) -> dict[str, Any]:
    input_field = _custom_tool_input_field(tool)
    return {
        "type": "object",
        "properties": {
            input_field: {
                "type": "string",
                "description": (
                    f"Complete `{tool.name}` payload. Follow the tool description exactly."
                ),
            },
        },
        "required": [input_field],
        "additionalProperties": False,
    }


def _extract_custom_input(tool: CustomTool, raw_input: str | dict[str, Any]) -> str:
    if isinstance(raw_input, str):
        try:
            parsed = json.loads(raw_input)
        except json.JSONDecodeError:
            return ""
    else:
        parsed = raw_input
    value = parsed.get(_custom_tool_input_field(tool))
    return value if isinstance(value, str) else ""


def _tool_output_limits() -> tuple[int, int]:
    context = load_settings().context
    return context.tool_output_max_lines, context.tool_output_max_bytes


async def _bound_result(result: Any) -> Any:
    if not isinstance(result, str):
        return result
    max_lines, max_bytes = _tool_output_limits()
    return await bound_and_store(result, max_lines=max_lines, max_bytes=max_bytes)


def _format_tool_error(exc: Exception) -> str:
    message = str(exc) or exc.__class__.__name__
    max_lines, max_bytes = _tool_output_limits()
    return bound_text(message, max_lines=max_lines, max_bytes=max_bytes)


def _with_bounded_result(tool: FunctionTool) -> FunctionTool:
    """Cap a tool's result size before it enters history (idempotent)."""
    if getattr(tool, "_strix_bounded", False):
        return tool
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        return await _bound_result(await invoke_tool(ctx, raw_input))

    tool.on_invoke_tool = invoke
    tool._strix_bounded = True  # type: ignore[attr-defined]
    return tool


def _schema_types(spec: dict[str, Any]) -> set[str]:
    types: set[str] = set()
    raw = spec.get("type")
    if isinstance(raw, str):
        types.add(raw)
    elif isinstance(raw, list):
        types.update(t for t in raw if isinstance(t, str))
    for variant in spec.get("anyOf") or ():
        if isinstance(variant, dict):
            types |= _schema_types(variant)
    types.discard("null")
    return types


def _allows_null(spec: dict[str, Any]) -> bool:
    raw = spec.get("type")
    if raw == "null" or (isinstance(raw, list) and "null" in raw):
        return True
    return any(
        isinstance(variant, dict) and _allows_null(variant) for variant in spec.get("anyOf") or ()
    )


def _is_nullable(key: str, spec: dict[str, Any], schema: dict[str, Any]) -> bool:
    """Whether ``key`` may be ``None``.

    Strict schemas list every property as required, so nullability shows up as a
    ``null`` type variant; without a declared one, fall back to the property
    being absent from a declared ``required`` list.
    """
    if _allows_null(spec):
        return True
    required = schema.get("required")
    return isinstance(required, list) and key not in required


def _decode_structured(value: str, types: set[str]) -> Any:
    stripped = value.strip()
    if not stripped:
        # An empty string is the model's "no value" for a list/dict param; give it
        # the empty container so it validates instead of failing the type check.
        return [] if "array" in types else {}
    try:
        decoded = json.loads(stripped)
    except json.JSONDecodeError:
        return value
    wanted = list if "array" in types else dict
    return decoded if isinstance(decoded, wanted) else value


def _coerce_argument(value: Any, spec: dict[str, Any], *, nullable: bool = False) -> Any:
    if value is None:
        return value
    if nullable and is_nullish(value):
        # The model's stand-in for "no value"; as a filter it matches nothing.
        return None
    types = _schema_types(spec)
    if not types:
        return value
    if isinstance(value, list | dict) and "string" in types and not types & {"array", "object"}:
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and types & {"array", "object"} and "string" not in types:
        return _decode_structured(value, types)
    return value


# Only query tools get nullish coercion: there a literal "null" is a filter that
# matches nothing, while a tool that writes may well be given it as real content.
_QUERY_TOOL_PREFIXES = ("list_", "search_", "view_", "get_")


def _coerce_arguments(raw_input: str, schema: dict[str, Any], *, nullish: bool = False) -> str:
    properties = schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        return raw_input
    try:
        payload = json.loads(raw_input) if raw_input else None
    except json.JSONDecodeError:
        return raw_input
    if not isinstance(payload, dict):
        return raw_input

    changed = False
    for key, value in payload.items():
        spec = properties.get(key)
        if not isinstance(spec, dict):
            continue
        coerced = _coerce_argument(
            value, spec, nullable=nullish and _is_nullable(key, spec, schema)
        )
        if coerced is not value:
            payload[key] = coerced
            changed = True

    if not changed:
        return raw_input
    return json.dumps(payload, ensure_ascii=False)


def _with_coerced_arguments(tool: FunctionTool) -> FunctionTool:
    if getattr(tool, "_strix_coerced", False):
        return tool
    invoke_tool = tool.on_invoke_tool
    schema = tool.params_json_schema
    nullish = tool.name.startswith(_QUERY_TOOL_PREFIXES)
    refusal = default_tool_error_function(
        cast("Any", None), ModelBehaviorError(f"Invalid JSON input for tool {tool.name}")
    )

    async def invoke(ctx: Any, raw_input: str) -> Any:
        malformed = describe_malformed_arguments(tool.name, raw_input)
        if malformed is not None:
            logger.debug("Tool %s got malformed arguments; asking the model to re-issue", tool.name)
            return malformed
        arguments = _coerce_arguments(raw_input, schema, nullish=nullish)
        result = await invoke_tool(ctx, arguments)
        if isinstance(result, str) and result.startswith(refusal):
            # The SDK keeps the reason to itself, because its own text would quote the arguments.
            return describe_schema_faults(tool.name, arguments, schema) or result
        return result

    tool.on_invoke_tool = invoke
    tool._strix_coerced = True  # type: ignore[attr-defined]
    return tool


def _with_strictness(tool: FunctionTool, strict_schemas: bool) -> FunctionTool:
    """Drop strict JSON-schema mode when the route can't take it (see
    ``supports_strict_tool_schemas``); the tool stays functionally identical.

    Returns a copy so the shared tool singletons keep their declared mode.
    """
    if strict_schemas or not tool.strict_json_schema:
        return tool
    return dataclasses.replace(tool, strict_json_schema=False)


def _function_tool_with_error_result(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            return await _bound_result(await invoke_tool(ctx, raw_input))
        except Exception as exc:  # noqa: BLE001 - tool errors should be model-visible results.
            logger.debug("Tool %s failed; returning error as result", tool.name, exc_info=True)
            return _format_tool_error(exc)

    tool.on_invoke_tool = invoke
    return tool


def _interception_decision(
    ctx: Any, tool_name: str, input_text: str, *, verbatim: bool = False
) -> interception.InterceptionDecision | None:
    context = getattr(ctx, "context", None)
    rules = interception.rules_from_context(context if isinstance(context, dict) else None)
    deny_first = isinstance(context, dict) and context.get(interception.DENY_FIRST_KEY) is True
    return interception.evaluate(
        rules, tool_name, input_text, verbatim=verbatim, deny_first=deny_first
    )


def _interception_denied_message(decision: interception.InterceptionDecision) -> str:
    message = f"Denied by interception rule {decision.rule.id!r}."
    if decision.rule.description:
        return f"{message} {decision.rule.description}".strip()
    return message


async def _record_rule(ctx: Any, tool_name: str, text: str, decision: Any) -> bool:
    context = getattr(ctx, "context", None)
    gateway = interception.gateway_from_context(context if isinstance(context, dict) else None)
    if gateway is None:
        return False
    try:
        await gateway.record_rule(
            dedup_key=interception.dedup_key(tool_name, text),
            tool_name=tool_name,
            tool_input_summary=text.encode("utf-8", "replace").decode("utf-8")[:3500],
            rule_id=decision.rule.id,
            rule_description=decision.rule.description,
            action=decision.action,
        )
    except Exception:
        logger.exception("could not record interception rule decision for %s", tool_name)
        return False
    return True


def _with_function_tool_interception(
    tool: FunctionTool,
    *,
    payload_field: str | None = None,
    normalize: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> FunctionTool:
    """Gate a ``FunctionTool`` on the run's configured allow/deny/ask rules.

    A rule evaluates against the tool's name and its JSON-encoded arguments,
    read fresh from ``ctx.context`` on every call (never baked into the closure):
    tool objects are shared singletons across every concurrent scan in this
    process, while rules are per-scan. A run with no rules configured (``strix``'s
    plain CLI path, and every scan before this existed) matches nothing and
    behaves exactly as before.

    "Deny" never reaches the SDK's approval machinery: ``needs_approval`` answers
    ``False`` for it, so the SDK runs the tool normally, and ``on_invoke_tool``
    answers with the denial instead of running it — one model-visible tool
    result, not a pause/resume round trip. "Ask" answers ``needs_approval`` with
    ``True``, which is the real SDK pause; nothing here resumes it — that is
    ``strix.core.execution``'s job once the run returns the interruption.

    A tool's own approval requirement still applies. Rule decisions are
    recorded when invocation reaches the tool boundary.
    """
    if getattr(tool, "_strix_intercepted", False):
        return tool
    invoke_tool = tool.on_invoke_tool
    own_needs_approval = tool.needs_approval

    def rule_text(arguments: Any) -> tuple[str, bool]:
        # Match what the tool will run, not what the model typed: a default the tool
        # fills in or an escape it decodes must not let a call slip past a rule.
        if normalize is not None:
            if isinstance(arguments, str):
                with contextlib.suppress(ValueError):
                    arguments = json.loads(arguments)
            if isinstance(arguments, dict):
                arguments = normalize(dict(arguments))
        return interception.call_input(tool.name, arguments, payload_field=payload_field)

    async def invoke(ctx: Any, raw_input: str) -> Any:
        text, verbatim = rule_text(raw_input)
        decision = _interception_decision(ctx, tool.name, text, verbatim=verbatim)
        if decision is not None and decision.action in ("allow", "deny"):
            recorded = await _record_rule(ctx, tool.name, text, decision)
            if decision.action == "deny":
                return _interception_denied_message(decision)
            if not recorded:
                return "Denied: interception decision could not be recorded."
        return await invoke_tool(ctx, raw_input)

    async def rule_needs_approval(ctx: Any, args: dict[str, Any], call_id: str) -> bool:
        text, verbatim = rule_text(args)
        decision = _interception_decision(ctx, tool.name, text, verbatim=verbatim)
        if decision is not None and decision.action == "ask":
            interception.remember_evaluated(
                getattr(ctx, "context", None), call_id, text, verbatim=verbatim
            )
            return True
        return False

    combined_needs_approval: bool | Callable[[Any, dict[str, Any], str], Awaitable[bool]]
    if own_needs_approval is False:
        combined_needs_approval = rule_needs_approval
    elif own_needs_approval is True:
        combined_needs_approval = True
    else:

        async def combined_rule_approval(ctx: Any, args: dict[str, Any], call_id: str) -> bool:
            result = own_needs_approval(ctx, args, call_id)
            resolved = await result if inspect.isawaitable(result) else result
            if resolved:
                return True
            return await rule_needs_approval(ctx, args, call_id)

        combined_needs_approval = combined_rule_approval

    tool.on_invoke_tool = invoke
    tool.needs_approval = combined_needs_approval
    tool._strix_intercepted = True  # type: ignore[attr-defined]
    return tool


def _with_custom_tool_interception(tool: CustomTool) -> CustomTool:
    """``CustomTool`` counterpart of :func:`_with_function_tool_interception`.

    Used only for the native Responses tool path; the chat-completions path
    converts every ``CustomTool`` to a ``FunctionTool`` first (see
    ``_custom_tool_as_function_tool``), which gets the function-tool version.
    """
    if getattr(tool, "_strix_intercepted", False):
        return tool
    invoke_tool = tool.on_invoke_tool
    own_needs_approval = tool.needs_approval

    async def invoke(ctx: Any, raw_input: str) -> Any:
        decision = _interception_decision(ctx, tool.name, raw_input, verbatim=True)
        if decision is not None and decision.action in ("allow", "deny"):
            recorded = await _record_rule(ctx, tool.name, raw_input, decision)
            if decision.action == "deny":
                return _interception_denied_message(decision)
            if not recorded:
                return "Denied: interception decision could not be recorded."
        return await invoke_tool(ctx, raw_input)

    async def rule_needs_approval(ctx: Any, raw_input: str, call_id: str) -> bool:  # noqa: ARG001
        decision = _interception_decision(ctx, tool.name, raw_input, verbatim=True)
        return decision is not None and decision.action == "ask"

    combined_needs_approval: bool | Callable[[Any, str, str], Awaitable[bool]]
    if own_needs_approval is False:
        combined_needs_approval = rule_needs_approval
    elif own_needs_approval is True:
        combined_needs_approval = True
    else:

        async def combined_rule_approval(ctx: Any, raw_input: str, call_id: str) -> bool:
            result = own_needs_approval(ctx, raw_input, call_id)
            resolved = await result if inspect.isawaitable(result) else result
            if resolved:
                return True
            return await rule_needs_approval(ctx, raw_input, call_id)

        combined_needs_approval = combined_rule_approval

    tool.on_invoke_tool = invoke
    tool.needs_approval = combined_needs_approval
    tool._strix_intercepted = True  # type: ignore[attr-defined]
    return tool


def _custom_tool_as_function_tool(tool: CustomTool) -> FunctionTool:
    async def invoke(ctx: Any, raw_input: str) -> Any:
        custom_input = _extract_custom_input(tool, raw_input)
        if not custom_input:
            return f"`{_custom_tool_input_field(tool)}` must be a non-empty string."
        try:
            return await _bound_result(await tool.on_invoke_tool(ctx, custom_input))
        except Exception as exc:  # noqa: BLE001 - matches SDK CustomTool error-as-result behavior.
            logger.debug("Tool %s failed; returning error as result", tool.name, exc_info=True)
            return _format_tool_error(exc)

    needs_approval = tool.runtime_needs_approval()
    function_needs_approval: bool | Callable[[Any, dict[str, Any], str], Awaitable[bool]]
    if callable(needs_approval):

        async def approve(ctx: Any, args: dict[str, Any], call_id: str) -> bool:
            result = needs_approval(ctx, _extract_custom_input(tool, args), call_id)
            if inspect.isawaitable(result):
                result = await result
            return bool(result)

        function_needs_approval = approve
    else:
        function_needs_approval = needs_approval

    payload_field = _custom_tool_input_field(tool)
    return _with_function_tool_interception(
        payload_field=payload_field,
        tool=FunctionTool(
            name=tool.name,
            description=(
                f"{tool.description}\n\n"
                f"Pass the complete `{tool.name}` payload in `{_custom_tool_input_field(tool)}`."
            ),
            params_json_schema=_raw_input_schema(tool),
            on_invoke_tool=invoke,
            strict_json_schema=False,
            needs_approval=function_needs_approval,
        ),
    )


def _bound_custom_tool(tool: CustomTool) -> CustomTool:
    """Bound a native ``CustomTool`` result in place (Responses path)."""
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        return await _bound_result(await invoke_tool(ctx, raw_input))

    tool.on_invoke_tool = invoke
    return _with_custom_tool_interception(tool)


def _configure_filesystem_tools(
    toolset: Any, *, chat_completions: bool, strict_schemas: bool = True
) -> None:
    for name, tool in vars(toolset).items():
        if chat_completions:
            if isinstance(tool, CustomTool):
                setattr(toolset, name, _custom_tool_as_function_tool(tool))
            elif isinstance(tool, FunctionTool):
                setattr(
                    toolset,
                    name,
                    _with_function_tool_interception(
                        _function_tool_with_error_result(
                            _with_strictness(_with_coerced_arguments(tool), strict_schemas)
                        )
                    ),
                )
        elif isinstance(tool, CustomTool):
            setattr(toolset, name, _bound_custom_tool(tool))
        elif isinstance(tool, FunctionTool):
            setattr(
                toolset,
                name,
                _with_function_tool_interception(
                    _with_bounded_result(
                        _with_strictness(_with_coerced_arguments(tool), strict_schemas)
                    )
                ),
            )


def _make_filesystem_configurator(
    *, chat_completions: bool, strict_schemas: bool, supports_images: bool = True
) -> Any:
    def configure(toolset: Any) -> None:
        _configure_filesystem_tools(
            toolset, chat_completions=chat_completions, strict_schemas=strict_schemas
        )
        if not supports_images:
            toolset.view_image.is_enabled = False

    return configure


_CHARS_ESCAPE_RE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0abtnvfr\\])")
_CHARS_ESCAPE_MAP = {
    "\\\\": "\\",
    "\\n": "\n",
    "\\t": "\t",
    "\\r": "\r",
    "\\0": "\x00",
    "\\a": "\x07",
    "\\b": "\x08",
    "\\v": "\x0b",
    "\\f": "\x0c",
}


def _decode_chars_escape(s: str) -> str:
    if "\\" not in s:
        return s

    def sub(match: re.Match[str]) -> str:
        token = match.group(0)
        if token in _CHARS_ESCAPE_MAP:
            return _CHARS_ESCAPE_MAP[token]
        if token.startswith(("\\u", "\\x")):
            return chr(int(token[2:], 16))
        return token

    return _CHARS_ESCAPE_RE.sub(sub, s)


def _format_validation_error(tool_name: str, exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = err.get("msg", "invalid")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return f"{tool_name}: invalid arguments — " + "; ".join(parts)


def _apply_shell_output_cap(parsed: dict[str, Any]) -> None:
    """Clamp the SDK shell tools' ``max_output_tokens`` to the configured
    ceiling; a smaller explicit value is respected."""
    ceiling = load_settings().context.tool_output_max_tokens
    requested = parsed.get("max_output_tokens")
    parsed["max_output_tokens"] = (
        ceiling if not isinstance(requested, int) or requested > ceiling else requested
    )


_EXEC_YIELD_CAP_S = PTY_YIELD_TIME_MS_MAX // 1000

_EXEC_COMMAND_DESCRIPTION_NOTE = (
    f"The wait for output is capped at {_EXEC_YIELD_CAP_S} s whatever yield_time_ms says. "
    "A non-TTY command still running at the yield cannot be read later (write_stdin fails "
    "on it and its output is lost): run anything longer in the background with its output "
    "redirected to a file (`cmd > /tmp/out.log 2>&1 &`, then read the log), or start it with "
    'tty=true and poll with write_stdin(session_id=<id>, chars="").'
)

_RUNNING_NON_TTY_NOTICE = (
    "Note: this non-TTY process cannot be polled and its later output is lost. Rerun it in "
    "the background (`cmd > /tmp/out.log 2>&1 &`, then read the log) or with tty=true."
)

_PROCESS_RUNNING_RE = re.compile(r"^Process running with session ID \d+$", re.MULTILINE)
_OUTPUT_HEADER_RE = re.compile(r"^Output:\n", re.MULTILINE)


def _annotate_running_non_tty(parsed: dict[str, Any], result: Any) -> Any:
    if parsed.get("tty") or not isinstance(result, str):
        return result
    header = _OUTPUT_HEADER_RE.search(result)
    head_end = len(result) if header is None else header.start()
    if _PROCESS_RUNNING_RE.search(result, 0, head_end) is None:
        return result
    notice = _RUNNING_NON_TTY_NOTICE
    requested = parsed.get("yield_time_ms")
    if isinstance(requested, int | float) and requested > PTY_YIELD_TIME_MS_MAX:
        notice = (
            f"Note: yield_time_ms={int(requested)} was capped at {PTY_YIELD_TIME_MS_MAX} "
            f"({_EXEC_YIELD_CAP_S} s). " + notice.removeprefix("Note: ")
        )
    if header is None:
        return f"{result}\n{notice}"
    return f"{result[: header.end()]}{notice}\n{result[header.end() :]}"


_HTTP_CLIENTS = frozenset(
    [
        "curl",
        "wget",
        "httpx",
        "http",
        "https",
        "nc",
        "ncat",
        "sqlmap",
        "ffuf",
        "nmap",
        "nikto",
        "websocat",
        "agent-browser",
        "recon-browser",
    ]
)
_INTERPRETERS = frozenset(["python", "python3", "node", "bash", "sh", "ruby", "perl"])
_PREFIXES = frozenset(["sudo", "env", "timeout", "nohup", "time", "xargs", "stdbuf"])


def _sends_requests(command: str) -> bool:
    """Whether a part of the command runs a client, or an interpreter given an address. A name or
    an address another command only reads does not count; a script that hides its target passes."""
    for part in re.split(r"[;|&\n]|\$\(|`", command):
        words = part.split()
        while words and (
            words[0] in _PREFIXES or "=" in words[0] or words[0].lstrip("-").isdigit()
        ):
            words = words[1:]
        if not words:
            continue
        program = words[0].rsplit("/", 1)[-1]
        if program in _HTTP_CLIENTS or (program in _INTERPRETERS and "://" in part):
            return True
    return False


def _filing_hold(tool_name: str, ctx: Any, raw_input: str) -> str | None:
    """The refusal of a call that would test elsewhere while something seen is unfiled."""
    from strix.tools.exploitation.tool import test_refusal  # noqa: PLC0415

    try:
        args = json.loads(raw_input)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(args, dict):
        return None
    if tool_name == "repeat_request":
        # Where a recorded request goes is not read here, so the call has to say: a control
        # carries the held place's own address.
        changes = args.get("modifications")
        url = changes.get("url") if isinstance(changes, dict) else None
        return test_refusal(ctx, str(url or ""))
    if tool_name == "websocket_probe":
        return test_refusal(ctx, str(args.get("url") or ""))
    sent = str(args.get("cmd") or args.get("chars") or "")
    return test_refusal(ctx, sent) if _sends_requests(sent) else None


_FILING_TOOLS = (
    "queue_finding",
    "promote_finding",
    "create_vulnerability_report",
    "create_agent",
    "agent_finish",
    "finish_scan",
)


def _name_unfiled(ctx: Any, result: Any, *, run_wide: bool = False) -> Any:
    """A filing tool's answer, naming what still holds the caller and what was kept as a lead
    instead. Every other field passes as is."""
    from strix.tools.exploitation.tool import kept_unfiled, unfiled_seen  # noqa: PLC0415

    inner = getattr(ctx, "context", None)
    agent_id = inner.get("agent_id") if isinstance(inner, dict) else None
    if not isinstance(agent_id, str):
        return result
    whose = None if run_wide else agent_id
    kept = kept_unfiled(whose)
    held = sorted(set(unfiled_seen(whose)) - set(kept))
    if not held and not kept:
        return result
    try:
        answer = json.loads(result)
    except (json.JSONDecodeError, TypeError):
        return result
    if not isinstance(answer, dict):
        return result
    named = {"unfiled_seen": held, "kept_as_leads": kept}
    return json.dumps({**answer, **{key: ids for key, ids in named.items() if ids}})


def _with_filing_hold(tool: FunctionTool) -> FunctionTool:
    if tool.name in _FILING_TOOLS:
        filing = tool.on_invoke_tool

        async def filed(ctx: Any, raw_input: str) -> Any:
            answer = await filing(ctx, raw_input)
            return _name_unfiled(ctx, answer, run_wide=tool.name == "finish_scan")

        return dataclasses.replace(tool, on_invoke_tool=filed)
    if tool.name not in ("repeat_request", "websocket_probe"):
        return tool
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        if refusal := _filing_hold(tool.name, ctx, raw_input):
            return json.dumps({"success": False, "error": refusal})
        return await invoke_tool(ctx, raw_input)

    return dataclasses.replace(tool, on_invoke_tool=invoke)


def _wrap_exec_command(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool
    tool.description = f"{tool.description.rstrip()} {_EXEC_COMMAND_DESCRIPTION_NOTE}"

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            parsed = json.loads(raw_input)
        except (json.JSONDecodeError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            if "shell" not in parsed:
                parsed["shell"] = "bash"
            _apply_shell_output_cap(parsed)
            raw_input = json.dumps(parsed)
        if refusal := _filing_hold("exec_command", ctx, raw_input):
            return refusal
        try:
            result = await invoke_tool(ctx, raw_input)
        except ValidationError as exc:
            return _format_validation_error(tool.name, exc)
        except InvalidManifestPathError as exc:
            rel = exc.context.get("rel", "?")
            return (
                "exec_command: workdir must be a path inside /workspace "
                "(or omitted to use the turn's cwd). "
                f"Got: {rel!r}."
            )
        if isinstance(parsed, dict):
            result = _annotate_running_non_tty(parsed, result)
        return with_registration_reminder(result)

    tool.on_invoke_tool = invoke
    return tool


def _wrap_write_stdin(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            parsed = json.loads(raw_input)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if isinstance(parsed.get("chars"), str):
                parsed["chars"] = _decode_chars_escape(parsed["chars"])
            _apply_shell_output_cap(parsed)
            raw_input = json.dumps(parsed)
        if refusal := _filing_hold("write_stdin", ctx, raw_input):
            return refusal
        try:
            return with_registration_reminder(await invoke_tool(ctx, raw_input))
        except ValidationError as exc:
            return _format_validation_error(tool.name, exc)

    tool.on_invoke_tool = invoke
    return tool


def _normalize_exec_for_rules(args: dict[str, Any]) -> dict[str, Any]:
    args.setdefault("shell", "bash")
    return args


def _normalize_stdin_for_rules(args: dict[str, Any]) -> dict[str, Any]:
    if isinstance(args.get("chars"), str):
        args["chars"] = _decode_chars_escape(args["chars"])
    return args


_RULE_NORMALIZERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "exec_command": _normalize_exec_for_rules,
    "write_stdin": _normalize_stdin_for_rules,
}


def _configure_shell_tools(
    toolset: Any, *, chat_completions: bool, strict_schemas: bool = True
) -> None:
    for name, tool in vars(toolset).items():
        if not isinstance(tool, FunctionTool):
            continue
        wrapped = _with_strictness(_with_coerced_arguments(tool), strict_schemas)
        if tool.name == "exec_command":
            wrapped = _wrap_exec_command(wrapped)
        elif tool.name == "write_stdin":
            wrapped = _wrap_write_stdin(wrapped)
        if chat_completions:
            wrapped = _function_tool_with_error_result(wrapped)
        setattr(
            toolset,
            name,
            _with_function_tool_interception(wrapped, normalize=_RULE_NORMALIZERS.get(tool.name)),
        )


def _make_shell_configurator(*, chat_completions: bool, strict_schemas: bool) -> Any:
    def configure(toolset: Any) -> None:
        _configure_shell_tools(
            toolset, chat_completions=chat_completions, strict_schemas=strict_schemas
        )

    return configure


# Tools that hand control away by parking the agent rather than ending the scan.
_PARKING_TOOLS: frozenset[str] = frozenset({"wait_for_user", "wait_for_agents"})


def _lifecycle_tool_completed(tool_name: str, output: Any) -> bool:
    if tool_name == "agent_finish":
        completion_key = "agent_completed"
    elif tool_name == "finish_scan":
        completion_key = "scan_completed"
    elif tool_name == "finish_phase":  # registered by Recon as a non-final phase's root finish tool
        completion_key = "phase_completed"
    elif tool_name == "finish_pr_review":  # registered by strix-pro
        completion_key = "review_completed"
    else:
        return False

    if not isinstance(output, str):
        return False
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return False
    return bool(isinstance(parsed, dict) and parsed.get("success") and parsed.get(completion_key))


def _wait_tool_parked(tool_name: str, output: Any) -> bool:
    if tool_name not in _PARKING_TOOLS or not isinstance(output, str):
        return False
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return False
    return bool(
        isinstance(parsed, dict)
        and parsed.get("success")
        and parsed.get("wait_outcome") == "waiting"
    )


def _finish_tool_use_behavior(
    ctx: RunContextWrapper[Any],
    tool_results: list[FunctionToolResult],
) -> ToolsToFinalOutputResult:
    """Stop only after a lifecycle tool reports successful completion."""
    interactive = (
        bool(ctx.context.get("interactive", False)) if isinstance(ctx.context, dict) else False
    )
    for tool_result in tool_results:
        if _lifecycle_tool_completed(tool_result.tool.name, tool_result.output):
            return ToolsToFinalOutputResult(
                is_final_output=True,
                final_output=tool_result.output,
            )
        if interactive and _wait_tool_parked(tool_result.tool.name, tool_result.output):
            return ToolsToFinalOutputResult(
                is_final_output=True,
                final_output=tool_result.output,
            )
    return ToolsToFinalOutputResult(is_final_output=False, final_output=None)


_COVERAGE_TOOLS: tuple[Tool, ...] = (
    record_coverage,
    record_discovery,
    update_coverage,
    list_coverage,
)
_FINISH_SCAN_COVERAGE_STEP = re.compile(
    r"\n5\. \*\*Discovery and coverage reconciliation\.\*\*.*?(?=\n\n)", re.DOTALL
)


def _without_coverage_step(tool: FunctionTool) -> FunctionTool:
    description = _FINISH_SCAN_COVERAGE_STEP.sub("", tool.description)
    return dataclasses.replace(tool, description=description)


_BASE_TOOLS: tuple[Tool, ...] = (
    think,
    load_skill,
    create_todo,
    list_todos,
    update_todo,
    mark_todo_done,
    mark_todo_pending,
    delete_todo,
    create_note,
    list_notes,
    get_note,
    update_note,
    delete_note,
    register_test_object,
    record_coverage,
    record_discovery,
    update_coverage,
    list_coverage,
    get_threat_model,
    save_threat_model,
    amend_threat_model,
    web_search,
    web_get_contents,
    create_vulnerability_report,
    create_dependency_report,
    update_vulnerability_report,
    delete_vulnerability_report,
    list_reports,
    get_report,
    list_requests,
    view_request,
    repeat_request,
    websocket_probe,
    list_sitemap,
    view_sitemap_entry,
    scope_rules,
    list_mcps,
    search_mcp_tools,
    get_mcp_tool_schema,
    describe_mcp,
    call_mcp,
    view_agent_graph,
    send_message_to_agent,
    wait_for_agents,
    create_agent,
    stop_agent,
)


# Extra tools registered for scan agents. Mirrors
# ``strix.runtime.backends.register_backend``: register before the first
# ``build_strix_agent`` call and every agent (root + children) gets them.
_EXTRA_TOOLS: list[Tool] = []


def _ensure_unique_tool_names(tools: Sequence[Tool]) -> None:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for tool in tools:
        if tool.name in seen:
            duplicates.add(tool.name)
        seen.add(tool.name)
    if duplicates:
        msg = f"Agent tools must have unique names: {sorted(duplicates)}"
        raise ValueError(msg)


def register_agent_tools(*tools: Tool) -> None:
    """Register tools for every scan agent built afterwards.

    Tools are added to both root and child agents, after the base set and
    before the lifecycle tool (``finish_scan`` / ``agent_finish``). Duplicate
    tool objects are ignored so repeated imports don't double-register.
    """
    new_tools: list[Tool] = []
    for tool in tools:
        if tool not in _EXTRA_TOOLS and tool not in new_tools:
            new_tools.append(tool)

    _ensure_unique_tool_names([*_BASE_TOOLS, *_EXTRA_TOOLS, *new_tools, finish_scan, agent_finish])

    for tool in new_tools:
        _EXTRA_TOOLS.append(tool)
        logger.info("Registered extra agent tool: %s", getattr(tool, "name", tool))


def registered_agent_tools() -> tuple[Tool, ...]:
    """Return the currently registered scan-agent tools."""
    return tuple(_EXTRA_TOOLS)


def build_strix_agent(
    *,
    name: str = "agent",
    skills: list[str] | None = None,
    is_root: bool,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    chat_completions_tools: bool = False,
    strict_tool_schemas: bool = True,
    system_prompt_context: dict[str, Any] | None = None,
    extra_tools: Sequence[Tool] | None = None,
    instructions_override: str | None = None,
    supports_images: bool = True,
    finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    model: str | None = None,
    model_settings: ModelSettings | None = None,
    run_rules: str | None = None,
    barred_skills: dict[str, str] | None = None,
) -> SandboxAgent[Any]:
    """Build a SandboxAgent for either root or child use.

    Args:
        chat_completions_tools: Wrap SDK custom tools as function tools
            when the selected backend cannot accept Responses custom tools.
        strict_tool_schemas: Send function tools as strict-schema tools. Off
            for routes that reject a toolset this size as strict.
        extra_tools: Additional tools for this scan agent only, on top of any
            registered via ``register_agent_tools``.
        instructions_override: Use this verbatim as the system prompt instead
            of rendering the built-in scan prompt.
        finish_tool: The tool that ends the run, given to the root agent.
        report_tool: The tool every agent files findings with, in place of
            ``create_vulnerability_report``.
        coverage_tools: Give the agent the coverage ledger tools and the
            prompt rules for them.
        model: The model this agent runs on when it is not the run-wide
            one (a tiered child). None leaves the run config's model.
        model_settings: That model's settings, set with ``model``.
        run_rules: The run's signed rules, added to the system prompt word for word.
        barred_skills: Skills those rules bar, left out of what is loaded and listed.
    """
    if instructions_override is not None:
        instructions = instructions_override
    else:
        instructions = render_system_prompt(
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_root=is_root,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            system_prompt_context=system_prompt_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            root_finish_tool=finish_tool.name,
            barred_skills=barred_skills,
        )
    if not instructions.strip():
        raise RuntimeError(f"Agent {name!r} has an empty system prompt, so it was not started.")
    instructions = with_rules(instructions, run_rules)

    agent_tools = [*_EXTRA_TOOLS, *(extra_tools or [])]
    if interactive:
        # Yielding to the user is only meaningful when one is attached.
        agent_tools.append(wait_for_user)
    base_tools = [report_tool if t is create_vulnerability_report else t for t in _BASE_TOOLS]
    if not coverage_tools:
        base_tools = [t for t in base_tools if t not in _COVERAGE_TOOLS]
        if finish_tool is finish_scan:
            finish_tool = _without_coverage_step(finish_scan)
    if is_root:
        tools: list[Tool] = [*base_tools, *agent_tools, finish_tool]
    else:
        tools = [*base_tools, *agent_tools, agent_finish]
    _ensure_unique_tool_names(tools)
    tools = [
        _with_function_tool_interception(
            _with_bounded_result(
                _with_strictness(
                    _with_coerced_arguments(_with_filing_hold(tool)), strict_tool_schemas
                )
            )
        )
        if isinstance(tool, FunctionTool)
        else tool
        for tool in tools
    ]

    logger.info(
        "Built %s agent (skills=%d, tools=%d, scan_mode=%s, whitebox=%s)",
        "root" if is_root else "child",
        len(skills or []),
        len(tools),
        scan_mode,
        is_whitebox,
    )

    agent = SandboxAgent(
        name=name,
        base_instructions=BASE_INSTRUCTIONS,
        instructions=instructions,
        tools=tools,
        tool_use_behavior=_finish_tool_use_behavior,
        model=model,
        capabilities=[
            Filesystem(
                configure_tools=_make_filesystem_configurator(
                    chat_completions=chat_completions_tools,
                    strict_schemas=strict_tool_schemas,
                    supports_images=supports_images,
                ),
            ),
            Shell(
                configure_tools=_make_shell_configurator(
                    chat_completions=chat_completions_tools,
                    strict_schemas=strict_tool_schemas,
                ),
            ),
        ],
    )
    if model_settings is not None:
        agent.model_settings = model_settings
    return agent


def make_child_factory(
    *,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    chat_completions_tools: bool = False,
    strict_tool_schemas: bool = True,
    system_prompt_context: dict[str, Any] | None = None,
    supports_images: bool = True,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    tier_runs: Mapping[str, TierRun | None] | None = None,
    run_rules: str | None = None,
    barred_skills: dict[str, str] | None = None,
) -> Any:
    """Return the runner-owned builder used by ``spawn_child_agent``.

    Run-level arguments (``scan_mode``, ``is_whitebox``, etc.) are
    captured in a closure so each child inherits scan-level configuration
    without the graph tool knowing about runner internals. ``tier_runs``
    maps a granted tier to the model a child on it is built for; a tier
    it maps to None, or does not list, builds the run-wide child.
    """
    runs = dict(tier_runs or {})

    def _factory(*, name: str, skills: list[str], tier: str | None = None) -> SandboxAgent[Any]:
        run = runs.get(tier) if tier is not None else None
        return build_strix_agent(
            name=name,
            skills=skills,
            is_root=False,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            chat_completions_tools=(
                run.chat_completions_tools if run is not None else chat_completions_tools
            ),
            strict_tool_schemas=run.strict_tool_schemas if run is not None else strict_tool_schemas,
            system_prompt_context=system_prompt_context,
            supports_images=run.supports_images if run is not None else supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            model=run.model if run is not None else None,
            model_settings=run.model_settings if run is not None else None,
            run_rules=run_rules,
            barred_skills=barred_skills,
        )

    return _factory
