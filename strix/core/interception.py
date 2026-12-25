# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Tool-call interception: allow/deny/ask rules evaluated at the tool boundary.

Generic and vendor-neutral, like the rest of ``strix.core``: a caller that never
supplies rules (``run_strix_scan``'s default) gets today's behaviour unchanged.
Recon supplies rules compiled from an engagement's signed RoE and an
:class:`ApprovalGateway` that talks to its control plane; this module knows
nothing about either.

Rules are evaluated in list order unless the caller selects deny-first policy.
No match is an implicit allow.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Literal, Protocol, cast


if TYPE_CHECKING:
    from collections.abc import Sequence


logger = logging.getLogger(__name__)

InterceptionField = Literal["tool_name", "tool_input"]
InterceptionAction = Literal["allow", "deny", "ask"]


@dataclass(frozen=True)
class InterceptionRule:
    """One allow/deny/ask rule, matched against a tool's name or its JSON arguments."""

    id: str
    field: InterceptionField
    pattern: str
    action: InterceptionAction
    regex: bool = False
    description: str = ""


@dataclass(frozen=True)
class InterceptionDecision:
    """The rule that matched a tool call, and the action it carries."""

    rule: InterceptionRule
    action: InterceptionAction


@lru_cache(maxsize=256)
def _compiled(pattern: str) -> re.Pattern[str] | None:
    try:
        # re.ASCII: \d \s \w \b mean the ASCII classes, as in Go's RE2, which is what
        # the control plane validated the pattern against.
        return re.compile(pattern, re.ASCII)
    except re.error:
        logger.warning("interception rule pattern does not compile as regex: %r", pattern)
        return None


_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def canonical_tool_input(value: object) -> str:
    """One text form of a tool call's input, whichever path produced it.

    The deny check sees the raw argument string, the ask check sees the parsed
    arguments, and the resume path sees the raw string again. Matching each of
    those directly lets whitespace, key order or unicode escapes make a rule fire
    in one place and not another, so every path goes through this first. JSON is
    re-encoded with sorted keys; anything that is not JSON (a custom tool's
    free-text payload) is returned unchanged.
    """
    parsed = value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return value
        if not isinstance(parsed, (dict, list)):
            return value
    elif not isinstance(value, (dict, list)):
        return str(value)
    # Sorted keys, default separators: the form the tool wrapper always matched
    # against, so a pattern written for it (`"command": "rm -rf`) keeps matching.
    text = json.dumps(parsed, ensure_ascii=False, sort_keys=True)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # A JSON-escaped lone surrogate decodes to text that cannot be encoded
        # (the dedup key and the broker body both encode it). Escape only those,
        # so non-ASCII text a rule matches stays as written.
        text = _LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
    return text


# Native custom tools (apply_patch, ...) are offered to chat-completions routes as
# function tools taking one JSON field that wraps the real payload. A rule written
# against the tool's input means the payload, not the wrapper. The converted tool
# carries that field's name on itself, so the identity travels with the tool object
# and never with a process-wide name table that another scan's same-named tool could
# share.
EVALUATED_CALLS_KEY = "strix_interception_evaluated_calls"
DEFERRED_REPLAYS_KEY = "strix_interception_deferred_replays"


def replay_arguments(arguments: object) -> str | None:
    if not isinstance(arguments, dict) or set(arguments) - {"request_id", "modifications"}:
        return None
    request_id = arguments.get("request_id")
    modifications = arguments.get("modifications")
    if (
        not isinstance(request_id, str)
        or not request_id
        or (modifications is not None and not isinstance(modifications, dict))
    ):
        return None
    return canonical_tool_input({"request_id": request_id, "modifications": modifications or {}})


def remember_deferred_replay(
    context: dict[str, Any],
    agent_id: str,
    call_id: str,
    arguments: object,
    client: object,
    ticket: str,
    deadline: float,
) -> bool:
    normalized = replay_arguments(arguments)
    if (
        normalized is None
        or not isinstance(ticket, str)
        or not ticket
        or len(ticket) > 8192
        or deadline <= time.monotonic()
    ):
        return False
    context.setdefault(DEFERRED_REPLAYS_KEY, {})[(agent_id, call_id)] = (
        normalized,
        client,
        ticket,
        deadline,
    )
    return True


def consume_deferred_replay(
    context: object, call_id: object, arguments: object, client: object
) -> str | None:
    if not isinstance(context, dict) or not isinstance(call_id, str) or not call_id:
        return None
    agent_id = context.get("agent_id")
    if not isinstance(agent_id, str) or not agent_id:
        return None
    entry = (context.get(DEFERRED_REPLAYS_KEY) or {}).pop((agent_id, call_id), None)
    if not isinstance(entry, tuple) or len(entry) != 4:
        return None
    normalized, recorded_client, ticket, deadline = entry
    if (
        recorded_client is not client
        or normalized != replay_arguments(arguments)
        or not isinstance(ticket, str)
        or not isinstance(deadline, float)
        or deadline <= time.monotonic()
    ):
        return None
    return ticket


def _evaluated_key(context: dict[str, Any], call_id: str) -> tuple[str, str]:
    # Child contexts are shallow copies that share this map, and tool-call ids are
    # only unique within one agent's responses, so the agent is part of the key.
    return (str(context.get("agent_id") or ""), call_id)


def remember_evaluated(context: object, call_id: str, text: str, *, verbatim: bool) -> None:
    """Record the exact text a rule matched for a call that is about to pause.

    The pause is resolved later from the SDK's interruption item, which holds the model's
    raw arguments and an agent that may not be the one that ran the tool. Reusing the
    text the rules saw keeps the approval, its dedup key and its summary on what was
    evaluated, however the tool normalised or unwrapped its arguments first.
    """
    if isinstance(context, dict) and call_id:
        context.setdefault(EVALUATED_CALLS_KEY, {})[_evaluated_key(context, call_id)] = (
            text,
            verbatim,
        )


def evaluated_for(context: object, call_id: object) -> tuple[str, bool] | None:
    if not isinstance(context, dict) or not isinstance(call_id, str) or not call_id:
        return None
    found = (context.get(EVALUATED_CALLS_KEY) or {}).get(_evaluated_key(context, call_id))
    return found if isinstance(found, tuple) else None


def call_input(
    tool_name: str,  # noqa: ARG001 - kept so callers read as (tool, arguments)
    arguments: object,
    *,
    payload_field: str | None = None,
) -> tuple[str, bool]:
    """The text a rule should match for one call, and whether it is opaque.

    ``arguments`` is a function call's JSON string or parsed dict. For a custom
    tool converted to a function tool (``payload_field`` names its wrapper field)
    it is that field's text, verbatim, which is exactly what the converted tool
    executes (it ignores any other argument); for every other function tool it is
    the canonical JSON arguments.
    """
    if payload_field is not None:
        parsed = arguments
        if isinstance(arguments, str):
            try:
                parsed = json.loads(arguments)
            except ValueError:
                parsed = None
        if isinstance(parsed, dict) and isinstance(parsed.get(payload_field), str):
            return parsed[payload_field], True
    return canonical_tool_input(arguments), False


def _rule_matches(rule: InterceptionRule, tool_name: str, tool_input_text: str) -> bool:
    haystack = tool_name if rule.field == "tool_name" else tool_input_text
    if not rule.regex:
        return rule.pattern in haystack
    compiled = _compiled(rule.pattern)
    return compiled is not None and compiled.search(haystack) is not None


def evaluate(
    rules: Sequence[InterceptionRule] | None,
    tool_name: str,
    tool_input_text: str,
    *,
    verbatim: bool = False,
    deny_first: bool = False,
) -> InterceptionDecision | None:
    """Apply the caller's precedence, or return ``None`` for an implicit allow.

    Function-tool arguments are JSON and are matched in their canonical form.
    ``verbatim=True`` is for a native custom tool's payload, which is opaque text
    even when it happens to parse as JSON: a rule written against that exact text
    must see that exact text.
    """
    if not rules:
        return None
    if not verbatim:
        tool_input_text = canonical_tool_input(tool_input_text)
    first = None
    for rule in rules:
        if first is not None and rule.action != "deny":
            continue
        if _rule_matches(rule, tool_name, tool_input_text):
            decision = InterceptionDecision(rule=rule, action=rule.action)
            if not deny_first or rule.action == "deny":
                return decision
            if first is None:
                first = decision
    return first


ApprovalStatus = Literal["pending", "approved", "denied"]


class AuditUnavailableError(BaseException):
    """An interception decision could not be durably handed off for audit."""


class ApprovalGateway(Protocol):
    """Recon-specific transport for an "ask" rule's human round trip.

    ``request`` creates or joins a pending approval for ``dedup_key`` (concurrent
    calls to the same target collapse into the request that is already open) and
    returns its id. ``poll`` reads the current status; the caller is responsible
    for the wait loop, its own timeout, and keeping the host's keepalive mechanism
    (a Temporal heartbeat, for Recon) alive across it.
    """

    async def request(
        self,
        *,
        dedup_key: str,
        tool_name: str,
        tool_input_summary: str,
        rule_id: str,
        rule_description: str,
        ttl_seconds: float,
    ) -> str: ...

    async def poll(self, approval_id: str) -> ApprovalStatus: ...

    async def record_rule(
        self,
        *,
        dedup_key: str,
        tool_name: str,
        tool_input_summary: str,
        rule_id: str,
        rule_description: str,
        action: Literal["allow", "deny"],
    ) -> None: ...

    async def close_timeout(self, approval_id: str) -> None: ...

    async def record_expired_ask(
        self,
        *,
        dedup_key: str,
        tool_name: str,
        tool_input_summary: str,
        rule_id: str,
        rule_description: str,
    ) -> None:
        """Durably hand off a system timeout, or raise if the handoff fails."""
        ...


class StructuredApprovalGateway(ApprovalGateway, Protocol):
    async def request_for_call(
        self,
        *,
        agent_id: str,
        call_id: str,
        arguments: dict[str, Any],
        dedup_key: str,
        tool_name: str,
        tool_input_summary: str,
        rule_id: str,
        rule_description: str,
        ttl_seconds: float,
    ) -> str: ...


def dedup_key(tool_name: str, input_text: str) -> str:
    return hashlib.sha256(f"{tool_name}:{input_text}".encode("utf-8", "surrogatepass")).hexdigest()


# Context keys a caller populates on the ``context: dict`` passed to
# ``Runner.run_streamed`` (and therefore ``run_strix_scan``/``run_recon_scan``) to
# opt into interception. Absent keys mean "no rules configured": every tool call
# allows, exactly like before this module existed.
INTERCEPTION_RULES_KEY = "interception_rules"
DENY_FIRST_KEY = "interception_deny_first"
APPROVAL_GATEWAY_KEY = "approval_gateway"
ASK_TIMEOUT_SECONDS_KEY = "ask_timeout_seconds"
# Absolute epoch second past which no ask may still be waiting (the engagement's
# elapsed-budget deadline less a closeout margin). Read per ask, not once per run:
# an ask late in a run, or several concurrent ones, must each see what is left now.
ASK_DEADLINE_AT_KEY = "ask_deadline_at"

DEFAULT_ASK_TIMEOUT_SECONDS = 300.0


def rules_from_context(context: dict[str, object] | None) -> Sequence[InterceptionRule] | None:
    if not context:
        return None
    rules = context.get(INTERCEPTION_RULES_KEY)
    return rules if isinstance(rules, (list, tuple)) else None


def gateway_from_context(context: dict[str, object] | None) -> ApprovalGateway | None:
    if not context:
        return None
    return cast("ApprovalGateway | None", context.get(APPROVAL_GATEWAY_KEY))


def refusal_hint(context: object, key: object) -> str:
    """What the approval channel tells the agent about a refused call besides that it was
    refused, such as that it was too long to be shown. ``key`` is the call's dedup key, or its
    call id for a deferred replay. A channel without hints has none, and one that fails or
    answers anything but text gives none: the call stays refused and the turn goes on."""
    if not isinstance(context, dict):
        return ""
    hint = getattr(context.get(APPROVAL_GATEWAY_KEY), "refusal_hint", None)
    if not callable(hint):
        return ""
    try:
        text = hint(key)
    except Exception as exc:  # noqa: BLE001
        logger.warning("the approval channel gave no refusal hint (%s)", type(exc).__name__)
        return ""
    return text if isinstance(text, str) else ""


def ask_timeout_from_context(context: dict[str, object] | None) -> float:
    """Seconds an "ask" may wait. Absent or non-numeric means the default; a
    number is taken as given, floored at 0, because 0 is meaningful: the caller
    has no budget left, so the ask must deny at once instead of waiting."""
    if not context:
        return DEFAULT_ASK_TIMEOUT_SECONDS
    value = context.get(ASK_TIMEOUT_SECONDS_KEY)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return DEFAULT_ASK_TIMEOUT_SECONDS
    return max(0.0, float(value))


def ask_deadline_at_from_context(context: dict[str, object] | None) -> float | None:
    if not context:
        return None
    value = context.get(ASK_DEADLINE_AT_KEY)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)
