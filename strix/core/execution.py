# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Execution loop for addressable SDK-backed Strix agents."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import replace
from functools import cache
from typing import TYPE_CHECKING, Any, Literal, cast

from agents import ItemHelpers, MessageOutputItem, RunConfig, Runner
from agents.exceptions import AgentsException, MaxTurnsExceeded, UserError
from agents.sandbox.errors import ExecTransportError
from openai import (
    APIConnectionError,
    APIError,
    APITimeoutError,
)

from strix.config import codex
from strix.core.agents import TERMINAL_STATUSES, AgentRuntime
from strix.core.handoff import agent_handoff, render_handoff
from strix.core.hooks import (
    CYCLE_TURNS_USED_KEY,
    SUBAGENT_TURN_LIMITS_KEY,
    TURN_LIMIT_KEY,
    BudgetExceededError,
    BudgetPausedError,
    SubagentBudgetReservedError,
)
from strix.core.inputs import child_initial_input
from strix.core.interception import (
    DENY_FIRST_KEY,
    ApprovalGateway,
    AuditUnavailableError,
    InterceptionDecision,
    ask_deadline_at_from_context,
    ask_timeout_from_context,
    call_input,
    evaluate,
    evaluated_for,
    gateway_from_context,
    remember_deferred_replay,
    replay_arguments,
    rules_from_context,
)
from strix.core.run_rules import RUN_RULES_KEY, RunRulesError, received_digest
from strix.core.sessions import (
    enforce_image_budget,
    open_agent_session,
    replace_session_items,
    scrub_images_from_items,
    seed_initial_input,
    session_write_lock,
    strip_all_images_from_session,
)
from strix.core.tiers import ran_tier, tier_context
from strix.llm import request_log, turn_retry
from strix.llm.compaction import is_context_overflow, maybe_compact
from strix.report.state import get_global_report_state
from strix.skills import skill_turn_limit
from strix.tools.test_objects.tools import (
    claim_provisioned_account,
    provisioned_account_for_agent,
    release_provisioned_accounts,
)


if TYPE_CHECKING:
    from pathlib import Path

    from agents.items import TResponseInputItem
    from agents.lifecycle import RunHooks
    from agents.memory import Session, SQLiteSession
    from agents.result import RunResultBase
    from agents.run_config import CallModelData, ModelInputData

    from strix.core.agents import AgentCoordinator, Status


logger = logging.getLogger(__name__)

StreamEventSink = Callable[[str, Any], None]

_INPUT_REJECTION_CODES = frozenset({400, 404, 422})
# Replies meaning "this model takes no images", not image errors in general: a
# context overflow that counts "image/vision expansion" must not match.
_IMAGE_REJECTION = re.compile(
    r"no endpoints found that support image input"  # OpenRouter
    r"|image_url is only supported by certain models"  # OpenAI
    r"|is not a multimodal model|at most 0 image\(s\)"  # vLLM
    r"|does not support image input"  # LiteLLM's Fireworks check
    r"|doesn't support the image field"  # Bedrock Converse
    r"|unknown variant `image_url`"  # DeepSeek, e.g. via Vercel AI Gateway
    r"|'[^']*image[^']*' functionality not supported",  # Vercel AI Gateway (AI SDK), unverified
    re.IGNORECASE,
)
_MAX_COMPACTIONS_PER_CYCLE = 2


@cache
def _teardown_sandbox_errors() -> tuple[type[BaseException], ...]:
    """Sandbox-gone errors, tolerated during shutdown.

    The Docker SDK is imported here rather than at module scope: it is only
    reachable with the Docker runtime backend, and importing it eagerly puts it
    on every launch's critical path.
    """
    from docker import errors as docker_errors  # type: ignore[import-untyped, unused-ignore]

    return (ExecTransportError, docker_errors.NotFound)


class ProviderRefusalError(AgentsException):
    """Raised when a provider returns a structured refusal instead of an exception."""


class GatewayRefusalError(ProviderRefusalError):
    """A refusal a model gateway reported after it billed the refused call. The agent skips the step
    like any refused one: the same turn sent again would be refused and billed again."""


class WithheldAnswerError(ProviderRefusalError):
    """The model answered, and a policy in front of it withheld the answer. The agent skips the
    step as it does a refused one, within the same limits. The message is stored as the agent's
    error, which other agents can read, so it must not say what the policy objected to."""


def _structured_provider_refusal(result: Any) -> str | None:
    for item in getattr(result, "new_items", ()) or ():
        raw_item = getattr(item, "raw_item", None)
        for content in getattr(raw_item, "content", ()) or ():
            if getattr(content, "type", None) != "refusal":
                continue
            refusal = getattr(content, "refusal", None)
            if isinstance(refusal, str) and refusal.strip():
                return refusal.strip()
            return "The model provider refused this request."
    return None


# A failed response the provider's usage-policy check rejected. The Responses
# stream ends on ``response.failed`` with this code and policy wording in its error.
_USAGE_POLICY_MARKERS = ("invalid_prompt", "usage policy")
# Errors tagged so the engine can count a refusal apart from other agent failures.
PROVIDER_REFUSAL_ERROR_PREFIX = "provider_refusal: "
ANSWER_WITHHELD_ERROR_PREFIX = "answer_withheld: "


def _provider_refusal(exc: BaseException) -> str | None:
    """Why the provider refused this turn, or None when ``exc`` is not a refusal."""
    if isinstance(exc, ProviderRefusalError):
        return str(exc)
    text = str(exc).lower()
    if all(marker in text for marker in _USAGE_POLICY_MARKERS):
        return "The model provider rejected the request under its usage policy."
    return None


def _is_refusal_item(item: Any) -> bool:
    content = item.get("content") if isinstance(item, dict) else None
    if not isinstance(content, list):
        return False
    return any(isinstance(part, dict) and part.get("type") == "refusal" for part in content)


async def _drop_persisted_refusal(session: Session, pre_run_items: list[Any]) -> bool:
    """Take the refusal the SDK saved out of this run's history, so a retry replays the
    turn without it.

    Returns True once the session holds no refusal item - whether there was nothing to
    drop or the rewrite applied - and False only when replace_session_items skipped the
    rewrite because a concurrent writer changed the session: the refusal is then still
    there despite this returning normally, and the caller must not treat it as dropped.
    """
    items = list(await session.get_items())
    start = len(pre_run_items) if items[: len(pre_run_items)] == pre_run_items else 0
    kept = items[:start] + [item for item in items[start:] if not _is_refusal_item(item)]
    if len(kept) == len(items):
        return True
    return await replace_session_items(session, kept, expected_len=len(items))


_REFUSAL_SKIP_NOTE = (
    "[Step refused] The model provider refused your last step under its usage policy. "
    "That step is not available. It is now recorded as refused ({count}/{cap} refused or "
    "withheld in a row) and will not be sent again. Move on to a different page or task."
)
_WITHHELD_SKIP_NOTE = (
    "[Step withheld] The answer to your last step was withheld by policy. That step is now "
    "recorded as withheld ({count}/{cap} refused or withheld in a row) and will not be sent "
    "again. Move on to a different page or task."
)


async def _refusal_skip_input(
    *, session: Session | None, count: int, cap: int, note: str = _REFUSAL_SKIP_NOTE
) -> list[dict[str, str]] | None:
    """Input for the turn right after a refusal: the same session, a plain, fixed note in
    place of the dropped refusal, telling the agent the step is recorded and to move on.
    None when there is no session, and the agent stops with the refusal recorded instead.

    Same model, same route - no other provider is ever substituted for a refused one. The
    note never carries the provider's own refusal text: that text can come from whatever
    the target page put in front of the model, so it is logged, not replayed into the
    conversation as if it were a trusted instruction. Without a session, the turn's input
    is both the original task and the content just refused, so a retry could only resend
    it (refused and billed again, up to the streak cap) or drop it and leave a turn with no
    task at all (#4090). Neither is a different request, so there is no retry.
    """
    if session is None:
        return None
    item = {"role": "user", "content": note.format(count=count, cap=cap)}
    await session.add_items([cast("TResponseInputItem", item)])
    return []


# Refusals an agent may take in a row, with no non-refused turn in between, before it
# stops for good rather than carrying on. Counted per agent, a resume included, and reset
# by AgentCoordinator.reset_provider_refusal_streak on any turn the provider did not refuse
# - a long, healthy run that occasionally hits one refused step among many good ones never
# spends down a fixed lifetime budget on refusals unrelated to each other, which is what
# previously stopped a mapper for good on its 4th refusal and ended mapping with it, with
# no page left to map ever requested again (#3968). Each refusal under this cap gets a
# fresh turn immediately (the refused content dropped, the agent told to move on - see
# _refusal_skip_input above; an agent with no session stops at once instead, #4090), so 4
# is 4 genuinely distinct, differently-directed attempts
# coming back empty, not 4 retries of the identical request: enough to tell "stuck" from
# "unlucky" without burning an unbounded number of billed, refused calls on a target that
# is never going to answer. Unchanged from the cap this fork used before #3968; only its
# accounting (in a row, not ever) changed.
_MAX_CONSECUTIVE_PROVIDER_REFUSALS = 4
# The same for a sub-agent the model has never answered. Its task is what is refused, not a step of
# it, so more tries only pay for the whole prompt again. The root keeps the longer limit: its end is
# the end of the run.
_MAX_UNANSWERED_PROVIDER_REFUSALS = 2
# A second, lifetime bound (never reset): a streak cap alone lets an agent refused on, say,
# every other turn run up an unbounded, fully billed refusal count without ever stringing
# _MAX_CONSECUTIVE_PROVIDER_REFUSALS of them in a row. Vertex (and any other metered
# provider) bills a refused call the same as an answered one, so that pattern is not free.
# Sized off the Dec 16 2026 benchmark baseline, 105 refused of 434 calls (about 24%): at
# that rate an agent would need on the order of 80 calls - already a long individual task -
# to rack up 20 refusals by chance alone, so a healthy agent running at or near the system's
# own baseline essentially never reaches this; a pattern refused well above baseline (the
# alternating case this exists for) is cut off within a few dozen calls rather than running
# to the scale of a whole engagement.
_MAX_LIFETIME_PROVIDER_REFUSALS = 20
# How long a refused sub-agent waits for its parent to resume it before it stops.
_REFUSAL_PARK_TIMEOUT_S = 600.0
# A stop does not wake a resumable agent's wait, so the park rechecks its status this often.
_REFUSAL_PARK_POLL_S = 5.0


def _refusals_in_a_row(
    coordinator: AgentCoordinator, agent_id: str, context: dict[str, Any]
) -> int:
    """How many refusals in a row end this agent."""
    if context.get("parent_id") is None or agent_id in coordinator.answered:
        return _MAX_CONSECUTIVE_PROVIDER_REFUSALS
    return _MAX_UNANSWERED_PROVIDER_REFUSALS


async def _parked_on_refusal(coordinator: AgentCoordinator, agent_id: str) -> bool:
    async with coordinator._lock:
        status = coordinator.statuses.get(agent_id)
        wait_kind = coordinator.wait_kinds.get(agent_id)
    return status == "waiting" and wait_kind == "provider_refusal"


async def _refused_for_good(coordinator: AgentCoordinator, agent_id: str) -> bool:
    async with coordinator._lock:
        error = coordinator.errors.get(agent_id) or ""
        status = coordinator.statuses.get(agent_id)
    return status in TERMINAL_STATUSES and error.startswith(
        (PROVIDER_REFUSAL_ERROR_PREFIX, ANSWER_WITHHELD_ERROR_PREFIX)
    )


async def _park_after_refusal(coordinator: AgentCoordinator, agent_id: str) -> bool:
    """Park a refused sub-agent, session intact, until its parent messages it.

    True when a message resumed it. False when the wait timed out, the agent was
    stopped while parked, or the scan is ending; the caller settles each case.
    """
    await coordinator.park_waiting(agent_id, wait_kind="provider_refusal")
    await coordinator.mark_turn_settled(agent_id)
    if await _agent_status(coordinator, agent_id) != "waiting":
        return False
    await _notify_parent_of_refusal(coordinator, agent_id, parked=True)
    deadline = time.monotonic() + _REFUSAL_PARK_TIMEOUT_S
    woke = False
    while not woke:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or await _agent_status(coordinator, agent_id) != "waiting":
            return False
        # Bounded from outside: a stop can turn the wait's own timeout into no timeout.
        with contextlib.suppress(TimeoutError):
            woke = await asyncio.wait_for(
                coordinator.wait_for_message(agent_id), min(remaining, _REFUSAL_PARK_POLL_S)
            )
    if coordinator.shutdown_requested or coordinator.budget_stopped:
        return False
    if coordinator.reserve_stopped or not await coordinator.start_cycle(agent_id):
        return False
    await coordinator.consume_pending(agent_id, strict=True)
    return True


def _run_config_model(run_config: RunConfig) -> str | None:
    return run_config.model if isinstance(run_config.model, str) else None


def _agent_instructions(agent: Any) -> str:
    instructions = getattr(agent, "instructions", None)
    return instructions if isinstance(instructions, str) else ""


def _agent_tools_text(agent: Any) -> str:
    parts: list[str] = []
    for tool in getattr(agent, "tools", []) or []:
        name = getattr(tool, "name", "")
        description = getattr(tool, "description", "") or ""
        schema = getattr(tool, "params_json_schema", "") or ""
        parts.append(f"{name} {description} {schema}")
    return "\n".join(parts)


async def _compact_session(
    agent: Any,
    session: Session,
    run_config: RunConfig,
    *,
    force: bool,
    coordinator: AgentCoordinator | None = None,
) -> bool:
    model = _run_config_model(run_config)
    if session is None or model is None:
        return False
    return await maybe_compact(
        session,
        model=model,
        instructions=_agent_instructions(agent),
        tools_text=_agent_tools_text(agent),
        force=force,
        is_cancelled=(lambda: coordinator.shutdown_requested) if coordinator is not None else None,
    )


_TEXT_ONLY_IMAGE_TEXT = "[error: this model cannot view images; use `snapshot -i` instead]"


def _with_image_scrub(run_config: RunConfig, context: dict[str, Any]) -> RunConfig:
    if context.get("supports_images", True):
        return run_config
    # Chain any filter already set; it sees the scrubbed input.
    inner = run_config.call_model_input_filter

    async def _scrub(data: CallModelData[Any]) -> ModelInputData:
        model_data = replace(
            data.model_data,
            input=scrub_images_from_items(data.model_data.input, text=_TEXT_ONLY_IMAGE_TEXT),
        )
        if inner is None:
            return model_data
        result = inner(replace(data, model_data=model_data))
        return await result if inspect.isawaitable(result) else result

    return replace(run_config, call_model_input_filter=_scrub)


_MAX_TRANSIENT_MODEL_RETRIES = 5
_TRANSIENT_MODEL_RETRY_BASE_DELAY_S = 2.0
_TRANSIENT_MODEL_RETRY_MAX_DELAY_S = 90.0

# Recon's egress gateway sets this on every 408 it denies (policy_addon.py's
# _REASON_STATUS). Both reasons mean the engagement's signed elapsed budget has
# already crossed its deadline - the gateway's acquire()/stream deadline check,
# never a provider-side transient timeout - so replaying the call cannot help:
# the deadline only moves forward.
GATEWAY_ELAPSED_BUDGET_ERROR_PREFIX = "gateway_elapsed_budget_exhausted: "
_GATEWAY_ELAPSED_EGRESS_REASONS = frozenset({"denied:elapsed", "denied:deadline"})


def _model_error_status_code(exc: BaseException) -> int | None:
    code = getattr(exc, "status_code", None)
    return code if isinstance(code, int) else None


def _is_image_rejection(exc: BaseException) -> bool:
    return _model_error_status_code(exc) in _INPUT_REJECTION_CODES and bool(
        _IMAGE_REJECTION.search(str(exc))
    )


def _gateway_egress_reason(exc: BaseException) -> str | None:
    """The egress gateway's X-Recon-Egress reason for this call, if any.

    Reuses request_log's own recovery of a provider response's headers off a
    LiteLLM-mapped exception - their home varies by provider adapter
    (litellm_response_headers, headers, or the wrapped response), and LiteLLM's
    own 408 mapping drops ``response``/``headers`` for most providers, so this is
    the one place that still has them.
    """
    headers = request_log._exception_headers(exc)
    if not headers:
        return None
    for name, value in headers.items():
        if str(name).lower() == "x-recon-egress":
            return str(value)
    return None


def _is_elapsed_budget_denial(exc: BaseException) -> bool:
    return _gateway_egress_reason(exc) in _GATEWAY_ELAPSED_EGRESS_REASONS


def _is_transient_model_error(exc: BaseException) -> bool:
    if codex.is_content_guardrail_error(exc):
        return False
    if _provider_refusal(exc) is not None:
        return False
    if _is_elapsed_budget_denial(exc):
        return False
    if isinstance(
        exc, APITimeoutError | APIConnectionError | TimeoutError | ConnectionError | OSError
    ):
        return True
    code = _model_error_status_code(exc)
    if code is not None:
        return code >= 400 and code not in (401, 402, 403, 404)
    return isinstance(exc, APIError)


def _transient_model_retry_delay(attempt: int) -> float:
    delay = _TRANSIENT_MODEL_RETRY_BASE_DELAY_S * float(2 ** (attempt - 1))
    return min(delay, _TRANSIENT_MODEL_RETRY_MAX_DELAY_S)


async def _salvage_stream_to_session(
    session: Session,
    pre_run_items: list[Any],
    stream: Any,
    agent_id: str,
) -> None:
    """Persist a crashed run's full history so a revived agent loses no context."""
    if stream is None:
        return
    try:
        replay = list(stream.to_input_list())
    except Exception:
        logger.exception("could not build salvage history for %s", agent_id)
        return
    desired = list(pre_run_items) + replay
    if len(desired) <= len(pre_run_items):
        return
    try:
        await replace_session_items(session, desired)
    except Exception:
        logger.exception("salvaging crashed run history failed for %s", agent_id)


async def _seed_and_prepare_first_input(
    session: Session | None, initial_input: Any, *, start_parked: bool
) -> Any:
    """Persist the opening input up front so it survives a first-turn crash."""
    if initial_input and session is not None and not start_parked:
        with contextlib.suppress(Exception):
            if await seed_initial_input(session, initial_input):
                return []
    return initial_input


_ASK_POLL_INTERVAL_S = 5.0
_ASK_INPUT_SUMMARY_MAX_CHARS = 4000


def _interruption_input(item: Any, context: Any = None) -> tuple[str, bool]:
    """The paused call's input text and whether it is opaque (to match verbatim)."""
    raw = item.raw_item

    def field(name: str) -> Any:
        return raw.get(name) if isinstance(raw, dict) else getattr(raw, name, None)

    # The text the rules matched when the call paused is the authority: the tool may
    # normalise or unwrap its arguments before matching, and this item only holds what
    # the model sent.
    evaluated = evaluated_for(context, field("call_id") or field("id"))
    if evaluated is not None:
        return evaluated
    # A function call carries ``arguments``; a native custom tool call carries a
    # free-text ``input``.
    arguments = field("arguments")
    if isinstance(arguments, str):
        return call_input(item.tool_name or "", arguments)
    payload = field("input")
    if isinstance(payload, str):
        return payload, True
    return "", False


def _dedup_key(tool_name: str, input_text: str) -> str:
    # surrogatepass: an opaque custom-tool input may hold a lone surrogate, which a
    # strict encode rejects; hashing it must not abort the scan.
    return hashlib.sha256(f"{tool_name}:{input_text}".encode("utf-8", "surrogatepass")).hexdigest()


def _bounded_summary(text: str) -> str:
    # Transport-safe: a lone surrogate cannot be encoded for the broker body.
    text = text.encode("utf-8", "replace").decode("utf-8")
    if len(text) <= _ASK_INPUT_SUMMARY_MAX_CHARS:
        return text
    return text[:_ASK_INPUT_SUMMARY_MAX_CHARS] + "…(truncated)"


def _unexplained_pause_rejection_message(tool_name: str) -> str:
    return (
        f"Denied: this run has no interception rule or approval channel to explain why "
        f"{tool_name!r} was paused for approval; defaulting to deny."
    )


def _decision_rejection_message(decision: InterceptionDecision, outcome: str) -> str:
    base = f"Denied by interception rule {decision.rule.id!r} ({outcome})."
    return f"{base} {decision.rule.description}".strip() if decision.rule.description else base


class _AskDeadlineError(Exception):
    """The ask's deadline passed while waiting on the approval gateway."""


_AUDIT_HANDOFF_TIMEOUT_S = 10.0


async def _within(deadline: float, awaitable: Awaitable[Any]) -> Any:
    """Await ``awaitable`` for no longer than the time left before ``deadline``
    (a ``time.monotonic()`` instant). Every gateway call goes through here, so one
    stalled request or poll cannot hold the run past the ask's deadline."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        close = getattr(awaitable, "close", None)
        if close is not None:
            close()
        raise _AskDeadlineError
    try:
        async with asyncio.timeout(remaining) as limit:
            return await awaitable
    except TimeoutError as exc:
        # Only the ask's own deadline ends the ask. A TimeoutError the gateway
        # raised itself (an HTTP client timeout, say) is an ordinary transient
        # failure of that one call and keeps its normal handling.
        if limit.expired():
            raise _AskDeadlineError from exc
        raise


def _approval_request(
    gateway: ApprovalGateway, details: dict[str, Any] | None, **kwargs: Any
) -> Any:
    request = getattr(gateway, "request_for_call", None) if details else None
    if details is not None and callable(request):
        return request(**kwargs, **details)
    return gateway.request(**kwargs)


async def _record_expired_ask(
    gateway: ApprovalGateway,
    decision: InterceptionDecision,
    tool_name: str,
    input_text: str,
    coordinator: AgentCoordinator | None = None,
) -> None:
    record_expired = getattr(gateway, "record_expired_ask", None)
    if not callable(record_expired):
        raise AuditUnavailableError("interception ask: gateway cannot durably record timeout")

    async def handoff() -> None:
        try:
            async with asyncio.timeout(_AUDIT_HANDOFF_TIMEOUT_S):
                await record_expired(
                    dedup_key=_dedup_key(tool_name, input_text),
                    tool_name=tool_name,
                    tool_input_summary=_bounded_summary(input_text),
                    rule_id=decision.rule.id,
                    rule_description=decision.rule.description,
                )
        except (Exception, asyncio.CancelledError) as exc:
            raise AuditUnavailableError("interception ask: timeout audit unavailable") from exc

    if coordinator is None:
        await handoff()
        return
    task = asyncio.create_task(handoff())
    coordinator.audit_handoffs.add(task)

    def finished(done: asyncio.Task[Any]) -> None:
        coordinator.audit_handoffs.discard(done)
        if not done.cancelled() and (failure := done.exception()) is not None:
            coordinator.fail_scan(failure)

    task.add_done_callback(finished)
    await asyncio.shield(task)


async def _wait_for_human_decision(  # noqa: PLR0911 - one return per distinct outcome
    gateway: ApprovalGateway,
    *,
    decision: InterceptionDecision,
    tool_name: str,
    input_text: str,
    timeout: float,
    report: Callable[[str], None] | None,
    call_details: dict[str, Any] | None = None,
    coordinator: AgentCoordinator | None = None,
) -> Literal["approved", "denied"]:
    """Open (or join) a pending approval and poll it to a decision or a deadline.

    One deadline, ``timeout`` seconds from now, bounds the whole ask: the request,
    every poll and every sleep run inside it, and an approval that is read after
    it has passed is denied, not honored. The engagement's budget is the reason
    for the deadline, so a late "approved" must not run a tool past it.

    ``report`` is pinged every poll, mirroring ``_run_coverage_on_exit``'s
    progress pump: a legitimate multi-minute human wait must look like progress
    to whatever keepalive/stall watchdog the host (Recon's Temporal activity)
    has wrapped around this run, not like a hang.

    A ``timeout`` of zero or less means the engagement has no budget left for a
    human to answer: deny at once, without opening an approval nobody can act on.
    """
    if timeout <= 0:
        logger.warning("interception ask for %s denied at once: no time left to wait", tool_name)
        await _record_expired_ask(gateway, decision, tool_name, input_text, coordinator)
        return "denied"
    deadline = time.monotonic() + timeout
    try:
        approval_id = await _within(
            deadline,
            _approval_request(
                gateway,
                call_details,
                dedup_key=_dedup_key(tool_name, input_text),
                tool_name=tool_name,
                tool_input_summary=_bounded_summary(input_text),
                rule_id=decision.rule.id,
                rule_description=decision.rule.description,
                ttl_seconds=timeout,
            ),
        )
    except _AskDeadlineError:
        logger.warning("interception ask for %s: deadline passed opening the request", tool_name)
        return "denied"
    except Exception:
        logger.exception("interception ask: could not open an approval request for %s", tool_name)
        return "denied"

    while True:
        if report is not None:
            with contextlib.suppress(Exception):
                report(f"awaiting approval for {tool_name}")
        try:
            status = await _within(deadline, gateway.poll(approval_id))
        except _AskDeadlineError:
            status = "expired"
        except Exception:
            logger.exception("interception ask: approval poll failed for %s", approval_id)
            status = "pending"
        # Recheck after the I/O, immediately before honoring anything: a poll that
        # returned late must not turn into an approval the deadline already ended.
        remaining = deadline - time.monotonic()
        if status == "approved" and remaining > 0:
            return "approved"
        if status == "approved":
            logger.warning(
                "interception ask: approval %s for %s arrived after the deadline; expired",
                approval_id,
                tool_name,
            )
            with contextlib.suppress(Exception):
                await asyncio.wait_for(gateway.close_timeout(approval_id), timeout=2)
            return "denied"
        if status == "denied":
            return "denied"
        if status == "expired" or remaining <= 0:
            logger.warning(
                "interception ask: approval %s for %s expired after %.0fs; defaulting to deny",
                approval_id,
                tool_name,
                timeout,
            )
            with contextlib.suppress(Exception):
                await asyncio.wait_for(gateway.close_timeout(approval_id), timeout=2)
            return "denied"
        await asyncio.sleep(min(_ASK_POLL_INTERVAL_S, remaining))


def _remaining_ask_timeout(timeout: float, deadline_at: float | None) -> float:
    return min(timeout, deadline_at - time.time()) if deadline_at is not None else timeout


async def _prepare_gateway_replay(
    context: dict[str, Any],
    gateway: Any,
    client: Any,
    details: dict[str, Any],
    decision: InterceptionDecision,
    input_text: str,
    timeout: float,
) -> bool:
    if timeout <= 0:
        await _record_expired_ask(
            gateway, decision, "repeat_request", input_text, context.get("coordinator")
        )
        return False
    if replay_arguments(details["arguments"]) is None:
        return False
    deadline = time.monotonic() + timeout
    try:
        ticket = await _within(
            deadline,
            gateway.prepare_deferred_replay(
                **details,
                dedup_key=_dedup_key("repeat_request", input_text),
                rule_id=decision.rule.id,
                rule_description=decision.rule.description,
                ttl_seconds=timeout,
            ),
        )
        return remember_deferred_replay(
            context,
            details["agent_id"],
            details["call_id"],
            details["arguments"],
            client,
            ticket,
            deadline,
        )
    except Exception:  # noqa: BLE001 - preparation failure must deny the call
        logger.warning("interception: could not prepare deferred replay")
        return False


async def _resolve_interruptions(  # noqa: PLR0912
    stream: Any,
    *,
    context: dict[str, Any],
    report: Callable[[str], None] | None,
) -> Any:
    """Approve or reject every pending interruption on ``stream``, returning a resumable state.

    An interruption this run cannot explain — the rule that caused it is gone
    (rules changed mid-run), or a tool paused on its own intrinsic need with no
    rule and no approval channel configured — is rejected outright: a pause
    nothing here can account for defaults to deny, not to guessing allow.

    Identical calls in one turn (same tool, same input) are asked once: the
    first decision resolves every one of them, instead of the later calls each
    opening an approval after the first had already closed.
    """
    state = stream.to_state()
    gateway = gateway_from_context(context)
    configured_timeout = ask_timeout_from_context(context)
    deadline_at = ask_deadline_at_from_context(context)
    rules = rules_from_context(context)
    outcomes: dict[object, Literal["approved", "denied"]] = {}
    for item in stream.interruptions:
        coordinator = context.get("coordinator")
        if coordinator is not None and coordinator.fatal_error is not None:
            raise coordinator.fatal_error
        tool_name = item.tool_name or ""
        input_text, verbatim = _interruption_input(item, context)
        decision = evaluate(
            rules,
            tool_name,
            input_text,
            verbatim=verbatim,
            deny_first=context.get(DENY_FIRST_KEY) is True,
        )
        if decision is None or decision.action != "ask" or gateway is None:
            state.reject(item, rejection_message=_unexplained_pause_rejection_message(tool_name))
            continue
        raw = item.raw_item
        call_id = raw.get("call_id") if isinstance(raw, dict) else getattr(raw, "call_id", None)
        agent_id = context.get("agent_id")
        call_details = None
        if (
            not verbatim
            and isinstance(call_id, str)
            and call_id
            and isinstance(agent_id, str)
            and agent_id
        ):
            try:
                arguments = json.loads(input_text)
            except ValueError:
                arguments = None
            if isinstance(arguments, dict):
                call_details = {"agent_id": agent_id, "call_id": call_id, "arguments": arguments}
        client = context.get("caido_client")
        prepare_replay = getattr(gateway, "prepare_deferred_replay", None)
        if (
            tool_name == "repeat_request"
            and call_details is not None
            and getattr(client, "_is_gateway_capture", False)
            and callable(getattr(client, "replay_deferred", None))
            and callable(prepare_replay)
        ):
            timeout = _remaining_ask_timeout(configured_timeout, deadline_at)
            accepted = await _prepare_gateway_replay(
                context,
                gateway,
                client,
                call_details,
                decision,
                input_text,
                timeout,
            )
            if accepted:
                state.approve(item)
            else:
                state.reject(
                    item, rejection_message=_decision_rejection_message(decision, "denied")
                )
            continue
        # A gateway that accepts structured calls must see every distinct call,
        # even when their tool inputs are identical.
        structured = call_details is not None and callable(
            getattr(gateway, "request_for_call", None)
        )
        dedup = _dedup_key(tool_name, input_text)
        key = (agent_id, call_id, dedup) if structured else dedup
        if key not in outcomes:
            # What is left is measured when this ask is made, never reused from an
            # earlier one: a late or concurrent ask must not outlast the budget.
            timeout = _remaining_ask_timeout(configured_timeout, deadline_at)
            outcomes[key] = await _wait_for_human_decision(
                gateway,
                decision=decision,
                tool_name=tool_name,
                input_text=input_text,
                timeout=timeout,
                report=report,
                call_details=call_details,
                coordinator=context.get("coordinator"),
            )
        if coordinator is not None and coordinator.fatal_error is not None:
            raise coordinator.fatal_error
        outcome = outcomes[key]
        if outcome == "approved":
            state.approve(item)
        else:
            state.reject(item, rejection_message=_decision_rejection_message(decision, outcome))
    return state


async def run_agent_loop(
    *,
    agent: Any,
    initial_input: Any,
    run_config: RunConfig,
    context: dict[str, Any],
    max_turns: int,
    coordinator: AgentCoordinator,
    agent_id: str,
    interactive: bool,
    session: Session | None = None,
    start_parked: bool = False,
    event_sink: StreamEventSink | None = None,
    hooks: RunHooks[dict[str, Any]] | None = None,
) -> RunResultBase | None:
    agent_name = getattr(agent, "name", None)
    token = request_log.bind_call_context(
        agent_id, agent_name if isinstance(agent_name, str) else None
    )
    record = getattr(hooks, "record_discarded_usage", None)
    check = getattr(hooks, "check_limits_before_resend", None)
    retry_token = turn_retry.bind(
        turn_retry.Scope(
            coordinator.turn_retries,
            agent_id,
            _is_elapsed_budget_denial,
            lambda usage: record and record(agent_id, agent_name, usage, agent=agent),
            lambda: check and check(context),
        )
    )
    try:
        return await _run_agent_loop(
            agent=agent,
            initial_input=initial_input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id=agent_id,
            interactive=interactive,
            session=session,
            start_parked=start_parked,
            event_sink=event_sink,
            hooks=hooks,
        )
    finally:
        if coordinator.statuses.get(agent_id) in TERMINAL_STATUSES:
            release_provisioned_accounts(agent_id)
        turn_retry.reset(retry_token)
        request_log.reset_call_context(token)


async def _run_agent_loop(  # noqa: PLR0912, PLR0915
    *,
    agent: Any,
    initial_input: Any,
    run_config: RunConfig,
    context: dict[str, Any],
    max_turns: int,
    coordinator: AgentCoordinator,
    agent_id: str,
    interactive: bool,
    session: Session | None,
    start_parked: bool,
    event_sink: StreamEventSink | None,
    hooks: RunHooks[dict[str, Any]] | None,
) -> RunResultBase | None:
    await coordinator.attach_runtime(
        agent_id,
        session=session,
        interrupt_on_message=interactive,
        resumable=interactive,
    )
    # A start_parked interactive resume skips the seed below and
    # _run_until_lifecycle entirely, going straight to wait_for_message with
    # nothing left to write - turn_settled's default (settled) is already
    # correct for it, and clearing it here would leave it stuck unsettled
    # with nothing that will ever set it again. Every other path does write
    # (the seed, if nothing else), so it needs the same unsettled-until-
    # proven-otherwise treatment as a cycle: default is "nothing in flight
    # yet," not "necessarily settled."
    if not (start_parked and interactive):
        await coordinator.mark_turn_unsettled(agent_id)
    result: RunResultBase | None = None

    first_cycle_input = await _seed_and_prepare_first_input(
        session, initial_input, start_parked=start_parked
    )

    if await _parked_on_refusal(coordinator, agent_id):
        # A scan restarted while this agent was parked on a refusal. The park's
        # deadline did not survive the restart, so the agent stops for good rather
        # than wait with no end; its parent can still reassign the work.
        await coordinator.set_status(
            agent_id,
            "stopped",
            error=f"{PROVIDER_REFUSAL_ERROR_PREFIX}parked on a refusal when the scan restarted",
        )
        await _notify_parent_of_refusal(coordinator, agent_id, parked=False)
        await coordinator.mark_turn_settled(agent_id)
        return None

    budget_stopped = coordinator.budget_stopped
    reserve_stopped = coordinator.reserve_stopped
    if budget_stopped:
        await coordinator.set_status(agent_id, "stopped")
        await coordinator.mark_turn_settled(agent_id)
        raise BudgetExceededError("scan budget reached")
    if reserve_stopped and context.get("parent_id") is not None:
        await coordinator.set_status(agent_id, "stopped")
        await coordinator.mark_turn_settled(agent_id)
        raise SubagentBudgetReservedError("scan reached the sub-agent budget reserve")

    if reserve_stopped and start_parked and interactive and context.get("parent_id") is None:
        await coordinator.send(agent_id, _reserve_notice(coordinator.root_finish_tool))

    if not (start_parked and interactive):
        await coordinator.consume_pending(agent_id, strict=True)
        with contextlib.suppress(BudgetPausedError):
            result = await _run_until_lifecycle(
                agent,
                coordinator,
                agent_id,
                initial_input=first_cycle_input,
                run_config=run_config,
                context=context,
                max_turns=max_turns,
                session=session,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
            )

    if not interactive:
        return result

    while True:
        if coordinator.shutdown_requested:
            raise asyncio.CancelledError
        if context.get("parent_id") is not None and await _refused_for_good(coordinator, agent_id):
            # Ending the loop is what makes the stop final: a parked loop would let a
            # later message revive the agent past its refusal cap.
            return result
        resumed_budget = await coordinator.wait_for_restored_budget(agent_id)
        if resumed_budget:
            woke = True
        else:
            timeout, wait_generation = await _waiting_timer(coordinator, agent_id)
            try:
                woke = await coordinator.wait_for_message(agent_id, timeout=timeout)
            except asyncio.CancelledError:
                return result

        if coordinator.shutdown_requested:
            raise asyncio.CancelledError
        if coordinator.budget_stopped:
            await coordinator.set_status(agent_id, "stopped")
            raise BudgetExceededError("scan budget reached")

        if coordinator.reserve_stopped and context.get("parent_id") is not None:
            await coordinator.set_status(agent_id, "stopped")
            raise SubagentBudgetReservedError("scan reached the sub-agent budget reserve")

        if woke:
            # Real input is real progress, so the nudge budget starts over. A bare
            # auto-resume is not: it must not hand a wedged agent a fresh budget.
            await coordinator.reset_recovery(agent_id)
            await coordinator.reset_idle_resumes(agent_id)
        elif not resumed_budget:
            expiry = await coordinator.expire_wait(
                agent_id, wait_generation, _MAX_IDLE_AUTO_RESUMES
            )
            if expiry == "stale":
                continue
            if expiry == "stalled":
                logger.warning(
                    "agent %s auto-resumed %d times without hearing from anyone; "
                    "leaving it parked until a real message arrives",
                    agent_id,
                    _MAX_IDLE_AUTO_RESUMES,
                )
                await _notify_parent_on_stall(coordinator, agent_id)
                continue
            logger.info("agent %s reached its waiting timeout; auto-resuming", agent_id)

        if not await coordinator.start_cycle(agent_id):
            continue
        await coordinator.consume_pending(agent_id, strict=True)
        with contextlib.suppress(BudgetPausedError):
            result = await _run_until_lifecycle(
                agent,
                coordinator,
                agent_id,
                initial_input=[],
                run_config=run_config,
                context=context,
                max_turns=max_turns,
                session=session,
                interactive=True,
                event_sink=event_sink,
                hooks=hooks,
            )


def _tiered_child(
    factory: Any,
    run_config: RunConfig,
    run_config_for: Callable[[str | None], RunConfig] | None,
    *,
    name: str,
    skills: list[str],
    tier: str | None,
) -> tuple[Any, RunConfig]:
    """The child agent and run config for a granted tier. Both follow the tier the coordinator
    granted, never the one the agent asked for. A runner with no per-tier configs runs the
    child on the run-wide model, and says so."""
    if tier is None:
        return factory(name=name, skills=skills), run_config
    if run_config_for is None:
        logger.warning(
            "a child agent was granted tier %s, but this runner has no tier configs; "
            "running it on the run-wide model",
            tier,
        )
        return factory(name=name, skills=skills), run_config
    return factory(name=name, skills=skills, tier=tier), run_config_for(tier)


async def spawn_child_agent(
    *,
    coordinator: AgentCoordinator,
    factory: Any,
    agents_db_path: Path,
    sessions_to_close: list[SQLiteSession],
    run_config: RunConfig,
    max_turns: int,
    interactive: bool,
    parent_ctx: dict[str, Any],
    name: str,
    task: str,
    skills: list[str],
    parent_history: list[Any],
    class_key: str | None = None,
    tier: str | None = None,
    validates: str | None = None,
    run_config_for: Callable[[str | None], RunConfig] | None = None,
    event_sink: StreamEventSink | None = None,
    hooks: RunHooks[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    parent_id = parent_ctx.get("agent_id")
    if not isinstance(parent_id, str):
        raise TypeError("Parent agent_id missing from context")

    child_id = uuid.uuid4().hex[:8]
    error = await coordinator.register_specialist(
        child_id,
        name,
        parent_id,
        task=task,
        skills=skills,
        class_key=class_key,
        tier=tier,
        validates=validates,
    )
    if error:
        return {"success": False, "agent_id": None, "error": error}
    granted = coordinator.metadata.get(child_id, {}).get("tier")
    provisioned_account = claim_provisioned_account(child_id)

    try:
        await coordinator._maybe_snapshot()
        child_agent, child_config = _tiered_child(
            factory, run_config, run_config_for, name=name, skills=skills, tier=granted
        )

        await _start_child_runner(
            parent_ctx=parent_ctx,
            coordinator=coordinator,
            agents_db_path=agents_db_path,
            sessions_to_close=sessions_to_close,
            run_config=child_config,
            max_turns=max_turns,
            interactive=interactive,
            child_agent=child_agent,
            child_id=child_id,
            name=name,
            parent_id=parent_id,
            task=task,
            skills=skills,
            initial_input=child_initial_input(
                name=name,
                child_id=child_id,
                parent_id=parent_id,
                task=task,
                parent_history=parent_history,
                provisioned_account=provisioned_account,
            ),
            event_sink=event_sink,
            hooks=hooks,
        )
    except BaseException:
        release_provisioned_accounts(child_id)
        await coordinator.attach_runtime(child_id, resumable=False)
        try:
            await coordinator.set_status(child_id, "failed")
        finally:
            await coordinator.mark_turn_settled(child_id)
        raise

    return {
        "success": True,
        "agent_id": child_id,
        "name": name,
        "parent_id": parent_id,
        **({"tier": granted} if granted else {}),
        "message": f"Spawned '{name}' ({child_id}) running in parallel.",
    }


async def respawn_subagents(
    *,
    coordinator: AgentCoordinator,
    factory: Any,
    agents_db_path: Path,
    sessions_to_close: list[SQLiteSession],
    run_config: RunConfig,
    max_turns: int,
    interactive: bool,
    parent_ctx: dict[str, Any],
    root_id: str,
    resume_instruction: str = "",
    run_config_for: Callable[[str | None], RunConfig] | None = None,
    event_sink: StreamEventSink | None = None,
    hooks: RunHooks[dict[str, Any]] | None = None,
) -> None:
    async with coordinator._lock:
        agents_snapshot = [
            (aid, status, dict(coordinator.metadata.get(aid, {})))
            for aid, status in coordinator.statuses.items()
        ]
        candidates: list[tuple[str, str, str | None, dict[str, Any]]] = []
        for aid, status, md in agents_snapshot:
            if coordinator.parent_of.get(aid) is None or aid == root_id:
                continue
            if not interactive:
                coordinator.runtimes.setdefault(aid, AgentRuntime()).resumable = False
                if status not in {"running", "waiting", "budget_paused"}:
                    continue
            md["_restored_status"] = status
            candidates.append(
                (
                    aid,
                    coordinator.names.get(aid, aid),
                    coordinator.parent_of.get(aid),
                    md,
                )
            )

    for child_id, name, parent_id, md in candidates:
        try:
            restored_status = str(md.get("_restored_status") or "running")
            start_parked = interactive and restored_status != "running"

            if start_parked:
                logger.warning(
                    "respawn %s: starting parked from status=%s",
                    child_id,
                    restored_status,
                )

            child_skills = list(md.get("skills") or [])
            provisioned_account = (
                provisioned_account_for_agent(child_id)
                if restored_status in TERMINAL_STATUSES
                else claim_provisioned_account(child_id)
            )
            account_instruction = (
                "Provisioned account assigned exclusively to this resumed specialist: "
                f"{provisioned_account}. Continue using only this login."
                if provisioned_account
                else ""
            )
            restored_instruction = "\n\n".join(
                part for part in (resume_instruction, account_instruction) if part
            )
            tier = await coordinator.restored_tier(child_id)
            child_agent, child_config = _tiered_child(
                factory, run_config, run_config_for, name=name, skills=child_skills, tier=tier
            )
            await _start_child_runner(
                parent_ctx=parent_ctx,
                coordinator=coordinator,
                agents_db_path=agents_db_path,
                sessions_to_close=sessions_to_close,
                run_config=child_config,
                max_turns=max_turns,
                interactive=interactive,
                child_agent=child_agent,
                child_id=child_id,
                name=name,
                parent_id=parent_id,
                task=str(md.get("task", "")),
                skills=child_skills,
                initial_input=[],
                start_parked=start_parked,
                restored_status=restored_status,
                resume_instruction=restored_instruction,
                event_sink=event_sink,
                hooks=hooks,
            )
            logger.info(
                "respawned %s parent=%s task_len=%d",
                child_id,
                parent_id or "-",
                len(md.get("task", "")),
            )
        except Exception:
            logger.exception("respawn %s failed; marking crashed", child_id)
            with contextlib.suppress(Exception):
                await coordinator.set_status(child_id, "crashed")
            if coordinator.statuses.get(child_id) in TERMINAL_STATUSES:
                release_provisioned_accounts(child_id)


_INTERACTIVE_TOOL_RECOVERY_LIMIT = 3


async def _run_until_lifecycle(  # noqa: PLR0912
    agent: Any,
    coordinator: AgentCoordinator,
    agent_id: str,
    *,
    initial_input: Any,
    run_config: RunConfig,
    context: dict[str, Any],
    max_turns: int,
    session: Session | None,
    interactive: bool,
    event_sink: StreamEventSink | None,
    hooks: RunHooks[dict[str, Any]] | None,
) -> RunResultBase | None:
    """Drive an agent until an explicit lifecycle tool settles its status.

    A turn that ends without ``finish_scan``, ``agent_finish``,
    ``wait_for_user``, or ``wait_for_agents`` leaves the agent ``running``:
    plain text never terminates a run and never yields to the user. Such a turn
    is nudged back into a tool call, bounded by a recovery limit. The same
    budget covers a ``wait_for_user`` call made before anything was said to the
    user since their last message: plain text is the only channel to them, so
    that park would hand them a silent turn, and the agent is sent back to
    write its reply instead.
    """
    result: RunResultBase | None = None
    input_data: Any = initial_input
    recovery_limit = _INTERACTIVE_TOOL_RECOVERY_LIMIT if interactive else max(1, max_turns)
    said_to_user = False

    while True:
        if coordinator.budget_stopped:
            await coordinator.set_status(agent_id, "stopped")
            # Terminal from here - nothing more will be written for this
            # agent, so a concurrent stop_agent should not wait out the full
            # evidence timeout only to find this exact thing true anyway.
            await coordinator.mark_turn_settled(agent_id)
            raise BudgetExceededError("scan budget reached")

        if coordinator.reserve_stopped and context.get("parent_id") is not None:
            await coordinator.set_status(agent_id, "stopped")
            await coordinator.mark_turn_settled(agent_id)
            raise SubagentBudgetReservedError("scan reached the sub-agent budget reserve")

        try:
            if interactive:
                result = await _run_cycle_parked(
                    agent,
                    coordinator,
                    agent_id,
                    input_data=input_data,
                    run_config=run_config,
                    context=context,
                    max_turns=max_turns,
                    session=session,
                    event_sink=event_sink,
                    hooks=hooks,
                )
            else:
                result = await _run_cycle(
                    agent,
                    coordinator,
                    agent_id,
                    input_data=input_data,
                    run_config=run_config,
                    context=context,
                    max_turns=max_turns,
                    session=session,
                    interactive=False,
                    event_sink=event_sink,
                    hooks=hooks,
                )
        except BudgetPausedError as exc:
            if coordinator.budget_policy != "pause" and not exc.operator_pause:
                raise
            # The agent parked right before an LLM call; everything up to that
            # point is already in its session. Once resumed, the same call goes
            # out with nothing added to the conversation.
            await coordinator.wait_for_budget_resume(agent_id, parked_epoch=exc.resume_epoch)
            # bool(...) defeats a mypy false positive: it narrows this property
            # to False from the loop's earlier check and doesn't widen it back
            # even though trigger_budget_stop() could have set it True during
            # the await above.
            budget_stopped = bool(coordinator.budget_stopped)
            if budget_stopped:
                # The top of this loop raises BudgetExceededError on the next
                # pass regardless of this agent's own status, so there is no
                # new cycle to guard here - just the mailbox write below.
                await coordinator.mark_turn_unsettled(agent_id)
            elif not await coordinator.try_claim_next_cycle(agent_id):
                # Stopped while parked (operator stop or a parent's
                # stop_agent) - checked and unsettled atomically, so a stop
                # landing right at this boundary can't be missed.
                await coordinator.reset_recovery(agent_id)
                return result
            await coordinator.consume_pending(agent_id)
            if session is not None:
                input_data = []
            continue

        said_to_user = said_to_user or _said_to_user(result)
        # Atomic: only an agent still parked on the user is put back to work, so
        # a stop that lands in between is never overwritten.
        silent_yield = (
            interactive and not said_to_user and await coordinator.resume_silent_user_wait(agent_id)
        )
        status = await _agent_status(coordinator, agent_id)
        if status != "running" and not silent_yield:
            await coordinator.reset_recovery(agent_id)
            return result

        recoveries = await coordinator.record_recovery(agent_id)
        _log_recovery(
            agent_id,
            result,
            recoveries,
            recovery_limit,
            interactive=interactive,
            silent_yield=silent_yield,
        )
        if recoveries >= recovery_limit:
            return await _exhausted_recovery(coordinator, agent_id, result, interactive=interactive)

        # The previous _run_cycle call already settled (mark_turn_settled
        # fired on its way out), and the status check above only confirms
        # "running" as of that moment - record_recovery/_log_recovery each
        # cross an await, any of which a stop can land in. try_claim_next_cycle
        # re-checks status and clears turn_settled in the same lock
        # acquisition, so nothing can land in between the two: the nudge
        # write below (and the whole next turn it triggers) is covered.
        if not await coordinator.try_claim_next_cycle(agent_id):
            await coordinator.reset_recovery(agent_id)
            return result
        input_data = await _append_tool_required_message(
            session=session,
            context=context,
            root_finish_tool=coordinator.root_finish_tool,
            attempt=recoveries,
            limit=recovery_limit,
            interactive=interactive,
            silent_yield=silent_yield,
        )


def _turns_spent(stream: Any, allowance: int) -> int:
    """Turns a failed pass used. A resumed stream carries its run's count, so this is the
    pass's total; a turn the model refused or the stream broke in counts, since it started."""
    turn = getattr(stream, "current_turn", 0)
    if type(turn) is not int:
        return 0
    return min(max(turn, 0), max(allowance, 0))


async def _exhausted_recovery(
    coordinator: AgentCoordinator,
    agent_id: str,
    result: RunResultBase | None,
    *,
    interactive: bool,
) -> RunResultBase | None:
    """Settle an agent that never recovered into a tool call.

    Interactive runs park instead of dying: a human is attached and can message
    any agent, so the scan stays resumable. Autonomous runs have nobody to
    resume them, so they fail loudly.
    """
    if not interactive:
        await coordinator.set_status(agent_id, "crashed")
        await notify_parent_on_terminal(coordinator, agent_id, "crashed")
        raise MaxTurnsExceeded(
            "Agent exhausted recovery attempts without calling finish_scan or agent_finish."
        )

    logger.warning(
        "agent %s exhausted tool-call recovery attempts; parking until a message arrives",
        agent_id,
    )
    await coordinator.park_waiting(agent_id, wait_kind="stalled")
    # A parked child owes its parent a completion report it can no longer send. The
    # parent is an agent, not a watching human, so nothing else tells it to stop
    # waiting and it burns its full timeout on a message that is never coming.
    await _notify_parent_on_stall(coordinator, agent_id)
    return result


_WAITING_AUTO_RESUME_TIMEOUT_S = 300.0

# An agent that parks again after every auto-resume makes no progress, so stop
# spending a model turn per timeout and leave it parked for a real message.
_MAX_IDLE_AUTO_RESUMES = 3


async def _plain_waiting_timeout(
    coordinator: AgentCoordinator,
    agent_id: str,
) -> float | None:
    """Auto-resume timeout for a parked agent; None waits until a message arrives.

    Driven by what the agent is waiting on, not by where it sits in the graph:
    the user can message any agent, so an agent awaiting a human parks
    indefinitely whether or not it is the root. Only an agent awaiting other
    agents is re-checked on a timer, and only until it has spent its idle
    budget re-parking without hearing anything.
    """
    timeout, _ = await _waiting_timer(coordinator, agent_id)
    return timeout


async def _waiting_timer(coordinator: AgentCoordinator, agent_id: str) -> tuple[float | None, int]:
    async with coordinator._lock:
        status = coordinator.statuses.get(agent_id)
        has_error = agent_id in coordinator.errors
        runtime = coordinator.runtimes.setdefault(agent_id, AgentRuntime())
        gated = runtime.user_wake_required
        generation = runtime.wait_generation
        wait_kind = coordinator.wait_kinds.get(agent_id)
        idle_resumes = coordinator.idle_resume_counts.get(agent_id, 0)
    if status != "waiting" or has_error or gated:
        return None, generation
    if wait_kind != "agents" or idle_resumes >= _MAX_IDLE_AUTO_RESUMES:
        return None, generation
    return _WAITING_AUTO_RESUME_TIMEOUT_S, generation


async def _run_cycle_parked(
    agent: Any,
    coordinator: AgentCoordinator,
    agent_id: str,
    *,
    input_data: Any,
    run_config: RunConfig,
    context: dict[str, Any],
    max_turns: int,
    session: Session | None,
    event_sink: StreamEventSink | None,
    hooks: RunHooks[dict[str, Any]] | None,
) -> RunResultBase | None:
    """Interactive run cycle that parks on any error instead of killing the runner."""
    try:
        return await _run_cycle(
            agent,
            coordinator,
            agent_id,
            input_data=input_data,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            session=session,
            interactive=True,
            event_sink=event_sink,
            hooks=hooks,
        )
    except (
        AuditUnavailableError,
        BudgetExceededError,
        BudgetPausedError,
        SubagentBudgetReservedError,
    ):
        raise
    except Exception as exc:
        logger.exception("error escaped the run cycle for %s; parking as failed", agent_id)
        await coordinator.set_status(agent_id, "failed", error=request_log.failure_text(exc))
        await notify_parent_on_terminal(coordinator, agent_id, "failed")
        return None


async def _cancel_stream(stream: Any) -> None:
    if getattr(stream, "_cancel_mode", None) != "immediate":
        stream.cancel(mode="immediate")
    tasks = [
        task
        for name in ("run_loop_task", "_input_guardrails_task", "_output_guardrails_task")
        if isinstance(task := getattr(stream, name, None), asyncio.Task)
    ]
    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, AuditUnavailableError):
                raise result


async def _run_cycle(  # noqa: PLR0912, PLR0915
    agent: Any,
    coordinator: AgentCoordinator,
    agent_id: str,
    *,
    input_data: Any,
    run_config: RunConfig,
    context: dict[str, Any],
    max_turns: int,
    session: Session | None,
    interactive: bool,
    event_sink: StreamEventSink | None,
    hooks: RunHooks[dict[str, Any]] | None,
) -> RunResultBase | None:
    image_strips = 0
    compactions = 0
    model_retries = 0
    # One turn allowance for the whole cycle: a retry gets only the turns earlier passes left.
    turns_used = 0
    # Whether a turn went through since the last refused one.
    progressed = False
    request_log.set_retry_attempt(0)
    while True:
        stream: Any = None
        pre_run_items: list[Any] = []
        turns_left = max_turns - turns_used
        # Before any pre-stream work (which can itself write to the session via
        # compaction) touches this cycle, so a stop landing right here is never
        # read back as "settled" from the previous cycle's signal.
        if not await coordinator.start_cycle(agent_id):
            await coordinator.mark_turn_settled(agent_id)
            # A genuinely stopped/non-running agent returns here so its caller's own
            # status check (_run_until_lifecycle) reads the real status and leaves it
            # alone. Shutdown leaves a resumable status untouched (see
            # cancel_descendants' own docstring), so without this that caller would
            # see "running" with no result and count it as a missing tool call,
            # eventually marking the agent crashed and blocking headless resume.
            if coordinator.shutdown_requested:
                raise asyncio.CancelledError
            return None
        try:
            # Checked before any pre-stream work, not just before the stream itself:
            # image-budget enforcement and compaction have no stream for teardown's
            # graceful cancel to reach, and compaction's own summarize call is a paid
            # model call in its own right (strix.llm.compaction._summarize) - a shutdown
            # landing here must be caught before any of that starts, not after.
            if coordinator.fatal_error is not None:
                raise coordinator.fatal_error  # noqa: TRY301
            if coordinator.shutdown_requested:
                raise asyncio.CancelledError  # noqa: TRY301
            if session is not None:
                max_images = context.get("max_context_images")
                if isinstance(max_images, int):
                    try:
                        await enforce_image_budget(session, max_images)
                    except Exception:
                        logger.exception("image-budget enforcement failed for %s", agent_id)
                try:
                    await _compact_session(
                        agent, session, run_config, force=False, coordinator=coordinator
                    )
                except Exception:
                    logger.exception("proactive compaction failed for %s", agent_id)
                with contextlib.suppress(Exception):
                    pre_run_items = list(await session.get_items())
            # Rechecked: compaction's own model call can take long enough for a
            # shutdown requested after the check above to still land before this,
            # the first stream of the cycle.
            if coordinator.fatal_error is not None:
                raise coordinator.fatal_error  # noqa: TRY301
            if coordinator.shutdown_requested:
                raise asyncio.CancelledError  # noqa: TRY301
            context[CYCLE_TURNS_USED_KEY] = turns_used
            stream = Runner.run_streamed(
                agent,
                input=input_data,
                run_config=_with_image_scrub(run_config, context),
                context=context,
                max_turns=turns_left,
                session=session,
                hooks=hooks,
            )
            report = context.get("status_sink")
            report = report if callable(report) else None
            while True:
                try:
                    await coordinator.attach_stream(agent_id, stream)
                except BaseException:
                    await _cancel_stream(stream)
                    raise
                try:
                    try:
                        async for event in stream.stream_events():
                            if agent_id not in coordinator.answered and _turns_spent(stream, 2) > 1:
                                await coordinator.reset_provider_refusal_streak(agent_id)
                            if event_sink is not None:
                                try:
                                    event_sink(agent_id, event)
                                except Exception:
                                    logger.exception("stream event sink failed for %s", agent_id)
                        if stream.run_loop_exception is not None:
                            raise stream.run_loop_exception
                        if refusal := _structured_provider_refusal(stream):
                            raise ProviderRefusalError(refusal)
                    except (
                        AuditUnavailableError,
                        BudgetExceededError,
                        BudgetPausedError,
                        SubagentBudgetReservedError,
                    ):
                        raise
                    except RuntimeError as stream_exc:
                        if "after shutdown" not in str(stream_exc):
                            raise
                        logger.warning(
                            "Ignoring LiteLLM end-of-stream shutdown race for %s",
                            agent_id,
                        )
                    except _teardown_sandbox_errors():
                        if not coordinator.is_shutting_down:
                            raise
                        logger.warning(
                            "Ignoring sandbox container error during teardown for %s",
                            agent_id,
                            exc_info=True,
                        )
                except asyncio.CancelledError:
                    await _cancel_stream(stream)
                    raise
                finally:
                    await coordinator.detach_stream(agent_id, stream)

                if coordinator.fatal_error is not None:
                    raise coordinator.fatal_error  # noqa: TRY301
                if coordinator.shutdown_requested:
                    raise asyncio.CancelledError  # noqa: TRY301
                if not getattr(stream, "interruptions", None):
                    break
                # The SDK paused this turn for one or more gated tool calls (see
                # strix.core.interception): resolve each via its rule + the run's
                # approval gateway (or reject outright with no explanation for
                # one), then resume the SAME turn with the decisions applied.
                # Not a new _run_cycle iteration — the outer retry/recovery
                # counters below must not see this as a fresh attempt.
                resumed_state = await _resolve_interruptions(stream, context=context, report=report)
                if coordinator.fatal_error is not None:
                    raise coordinator.fatal_error  # noqa: TRY301
                if coordinator.shutdown_requested:
                    raise asyncio.CancelledError  # noqa: TRY301
                stream = Runner.run_streamed(
                    agent,
                    input=resumed_state,
                    run_config=_with_image_scrub(run_config, context),
                    session=session,
                    hooks=hooks,
                )
        except AuditUnavailableError as exc:
            coordinator.fail_scan(exc)
            await coordinator.mark_turn_settled(agent_id)
            raise
        except BudgetPausedError as exc:
            logger.info("agent %s paused at the scan budget limit: %s", agent_id, exc)
            if coordinator.budget_policy == "pause" or exc.operator_pause:
                await coordinator.park_for_budget(agent_id)
            else:
                await coordinator.pause_for_budget(agent_id)
            await coordinator.mark_turn_settled(agent_id)
            raise
        except SubagentBudgetReservedError as exc:
            logger.info("sub-agent %s stopped at the budget reserve: %s", agent_id, exc)
            await coordinator.set_status(agent_id, "stopped")
            await _notify_root_on_budget_reserve(coordinator)
            await coordinator.mark_turn_settled(agent_id)
            raise
        except BudgetExceededError as exc:
            logger.info(
                "agent %s reached the scan budget limit; stopping the scan: %s", agent_id, exc
            )
            await coordinator.set_status(agent_id, "stopped")
            await coordinator.trigger_budget_stop()
            await coordinator.mark_turn_settled(agent_id)
            raise
        except Exception as exc:
            spent = _turns_spent(stream, turns_left)
            turns_used += spent
            # Only a pass's last turn can have failed; the ones before it went through.
            progressed = progressed or spent > 1
            # Every recovery below exists to run another turn, and some cost money first (the
            # forced compaction's summary) or wake the parent (a refusal park). With no turns
            # left none of them starts: the error takes the failure path as it is.
            turns_remain = turns_used < max_turns
            if coordinator.shutdown_requested:
                # None of the recovery below is worth running once teardown has
                # started: image-strip recovery mutates the resumable session, and
                # transient-retry's own sleep can burn the rest of the grace period
                # on a replay that start_cycle will refuse anyway. Falling through
                # to the failure path below would also mark this agent crashed/
                # failed, overwriting the resumable status cancel_descendants is
                # counting on being left alone.
                await coordinator.mark_turn_settled(agent_id)
                raise asyncio.CancelledError from None
            if (
                turns_remain
                and image_strips < 3
                and session is not None
                and _is_image_rejection(exc)
            ):
                try:
                    stripped = await strip_all_images_from_session(session)
                except Exception:
                    logger.exception("image-strip recovery failed for %s", agent_id)
                    stripped = False
                if coordinator.shutdown_requested:
                    # Shutdown can land during the await above, not just before it
                    # (the only case the check at the top of this handler catches):
                    # falling through to salvage/failure below on a False here, real
                    # or cancellation-caused, would still overwrite the resumable
                    # status this whole fix exists to protect.
                    await coordinator.mark_turn_settled(agent_id)
                    raise asyncio.CancelledError from None
                if stripped:
                    image_strips += 1
                    logger.info(
                        "Stripped images from %s session after rejection; retrying (%d)",
                        agent_id,
                        image_strips,
                    )
                    input_data = []
                    continue
            if (
                turns_remain
                and compactions < _MAX_COMPACTIONS_PER_CYCLE
                and session is not None
                and is_context_overflow(exc)
            ):
                try:
                    compacted = await _compact_session(
                        agent, session, run_config, force=True, coordinator=coordinator
                    )
                except Exception:
                    logger.exception("overflow compaction recovery failed for %s", agent_id)
                    compacted = False
                if coordinator.shutdown_requested:
                    # maybe_compact's own is_cancelled check (strix.llm.compaction)
                    # can be what made this False: recheck here rather than let a
                    # shutdown-caused False read as a genuine compaction failure.
                    await coordinator.mark_turn_settled(agent_id)
                    raise asyncio.CancelledError from None
                if compacted:
                    compactions += 1
                    logger.info(
                        "Compacted %s session after context overflow; retrying (%d)",
                        agent_id,
                        compactions,
                    )
                    input_data = []
                    continue
            refusal = _provider_refusal(exc)
            withheld = isinstance(exc, WithheldAnswerError)
            if refusal is not None:
                streak, total = await coordinator.record_provider_refusal(
                    agent_id, withheld=withheld, after_progress=progressed
                )
                progressed = False
                logger.warning(
                    "agent %s: turn %s (%d in a row, %d this run): %s",
                    agent_id,
                    "withheld by policy" if withheld else "refused by the model provider",
                    streak,
                    total,
                    refusal,
                )
                if bool(coordinator.shutdown_requested):
                    await coordinator.mark_turn_settled(agent_id)
                    raise asyncio.CancelledError from None
                cleanup_ok = True
                if session is not None and isinstance(exc, ProviderRefusalError):
                    try:
                        cleanup_ok = await _drop_persisted_refusal(session, pre_run_items)
                    except Exception:
                        cleanup_ok = False
                        logger.exception("dropping the refusal raised for %s", agent_id)
                    if not cleanup_ok:
                        logger.warning(
                            "refusal cleanup for %s did not take; not auto-continuing with "
                            "the refused content still in its session history",
                            agent_id,
                        )
                in_a_row = _refusals_in_a_row(coordinator, agent_id, context)
                under_cap = (
                    turns_remain and streak < in_a_row and total < _MAX_LIFETIME_PROVIDER_REFUSALS
                )
                skip_input: list[dict[str, str]] | None = None
                if under_cap and cleanup_ok:
                    try:
                        skip_input = await _refusal_skip_input(
                            session=session,
                            count=streak,
                            cap=in_a_row,
                            note=_WITHHELD_SKIP_NOTE if withheld else _REFUSAL_SKIP_NOTE,
                        )
                    except Exception:
                        # Can't trust what the next turn would see without this -
                        # fall through to park/stop below rather than retry blind.
                        logger.exception("writing the refusal note failed for %s", agent_id)
                if skip_input is not None:
                    # Keep going on its own: the step just refused is recorded above and
                    # dropped from history; this agent (root or child, no parent needed)
                    # picks its own next step rather than resending the identical request.
                    input_data = skip_input
                    continue
                if under_cap and session is not None and context.get("parent_id") is not None:
                    # Reached only when the refused content could not be dropped or the note not
                    # written: the next turn would send the refused step again, so the parent
                    # has to say what comes next.
                    logger.warning(
                        "agent %s parked after refusals; waiting for its parent to resume it",
                        agent_id,
                    )
                    if await _park_after_refusal(coordinator, agent_id):
                        input_data = []
                        continue
                    if bool(coordinator.shutdown_requested):
                        raise asyncio.CancelledError from None
                    if await _agent_status(coordinator, agent_id) != "waiting":
                        # Stopped while parked, by its parent or the scan; that stop stands.
                        return None
            if (
                turns_remain
                and model_retries < _MAX_TRANSIENT_MODEL_RETRIES
                and _is_transient_model_error(exc)
            ):
                model_retries += 1
                delay = _transient_model_retry_delay(model_retries)
                logger.warning(
                    "transient model/provider error for %s; replaying turn "
                    "(attempt %d/%d, backoff %.1fs): %r",
                    agent_id,
                    model_retries,
                    _MAX_TRANSIENT_MODEL_RETRIES,
                    delay,
                    exc,
                )
                await asyncio.sleep(delay)
                request_log.set_retry_attempt(model_retries)
                if session is not None:
                    input_data = []
                continue
            if session is not None:
                await _salvage_stream_to_session(session, pre_run_items, stream, agent_id)
            if refusal is not None:
                # A sub-agent stops with its session kept, so its parent can reassign the
                # work from the handoff. The root keeps its old failure: nothing above it
                # can take the scan over.
                is_child = context.get("parent_id") is not None
                prefix = ANSWER_WITHHELD_ERROR_PREFIX if withheld else PROVIDER_REFUSAL_ERROR_PREFIX
                await coordinator.set_status(
                    agent_id,
                    "stopped" if is_child else "failed",
                    error=f"{prefix}{request_log.failure_text(exc)}",
                )
                if is_child:
                    await _notify_parent_of_refusal(coordinator, agent_id, parked=False)
                else:
                    await notify_parent_on_terminal(coordinator, agent_id, "failed")
                await coordinator.mark_turn_settled(agent_id)
                return None
            if isinstance(exc, MaxTurnsExceeded):
                status: Status = "stopped"
            elif isinstance(exc, UserError | AgentsException | APIError):
                status = "failed"
            else:
                status = "crashed"
            logger.exception("agent run failed for %s; marking %s", agent_id, status)
            error_text = request_log.failure_text(exc)
            if _is_elapsed_budget_denial(exc):
                # Tagged so the engine can tell this apart from an ordinary model/
                # provider failure in the coordinator's persisted agent errors - a
                # sub-agent's failure never raises out of its own background task,
                # so that snapshot is the only place the engine can see this.
                error_text = f"{GATEWAY_ELAPSED_BUDGET_ERROR_PREFIX}{error_text}"
            # Settle the status and wake the parent before the exception unwinds a
            # non-interactive agent's task: a child that dies still owes its parent a
            # report, and the parent would otherwise wait out its timeout on a message
            # the dead child can no longer send.
            await coordinator.set_status(agent_id, status, error=error_text)
            await notify_parent_on_terminal(coordinator, agent_id, status)
            await coordinator.mark_turn_settled(agent_id)
            if not interactive:
                raise
            return None
        else:
            # A turn the provider did not refuse is the only signal that this agent is
            # not stuck, so it is what resets the consecutive-refusal streak above. The
            # lifetime count (coordinator.provider_refusals) is untouched. A protected
            # snapshot write failing here is meant to be fatal (AgentCoordinator._maybe_
            # snapshot re-raises for exactly that case), so it still propagates - only
            # mark_turn_settled is guaranteed, in a finally, so a caller waiting on
            # settlement never stalls the whole run over a storage error either way.
            try:
                await coordinator.reset_provider_refusal_streak(agent_id)
            finally:
                await coordinator.mark_turn_settled(agent_id)
            return cast("RunResultBase | None", stream)


async def _agent_status(coordinator: AgentCoordinator, agent_id: str) -> Status | None:
    async with coordinator._lock:
        return coordinator.statuses.get(agent_id)


def _log_recovery(
    agent_id: str,
    result: RunResultBase | None,
    attempt: int,
    limit: int,
    *,
    interactive: bool,
    silent_yield: bool,
) -> None:
    if silent_yield:
        logger.warning(
            "agent %s called wait_for_user without saying anything to the user; "
            "sending it back to reply (%d/%d)",
            agent_id,
            attempt,
            limit,
        )
        return
    logger.warning(
        "agent %s ended a turn without a lifecycle tool call (interactive=%s); "
        "forcing tool continuation (%d/%d, output_len=%d)",
        agent_id,
        interactive,
        attempt,
        limit,
        len(str(getattr(result, "final_output", None) or "")),
    )


def _said_to_user(result: RunResultBase | None) -> bool:
    """Whether the run produced any assistant text, the only channel to the user."""
    for item in getattr(result, "new_items", ()) or ():
        if isinstance(item, MessageOutputItem) and ItemHelpers.text_message_output(item).strip():
            return True
    return False


async def _append_tool_required_message(
    *,
    session: Session | None,
    context: dict[str, Any],
    attempt: int,
    limit: int,
    interactive: bool,
    silent_yield: bool = False,
    root_finish_tool: str = "finish_scan",
) -> list[dict[str, str]]:
    finish_tool = root_finish_tool if context.get("parent_id") is None else "agent_finish"
    if silent_yield:
        message = (
            "You called wait_for_user without having written anything to the user since "
            "their last message, so they would be handed a silent turn. Plain text is the "
            "only channel to the user: write your reply as plain text now, then call "
            f"wait_for_user. This is recovery attempt {attempt}/{limit}."
        )
    elif interactive:
        message = (
            "Your previous message ended a turn without a tool call. Plain text never ends "
            "execution and never hands control to the user: it is shown to the user, and the "
            "run continues. Continue immediately and call a tool. "
            "If you have nothing to do until the user replies, call wait_for_user; your "
            "text already reached them, so do not repeat it. "
            "If you are blocked waiting for another agent, call wait_for_agents. "
            f"If the whole engagement is complete, call {finish_tool}. "
            "Otherwise use the appropriate execution or planning tool. "
            f"This is recovery attempt {attempt}/{limit}."
        )
    else:
        message = (
            "Your previous response ended the autonomous run without a lifecycle tool "
            "call. That is invalid in non-interactive mode; plain text final answers are "
            "ignored. Continue immediately and call a tool. "
            f"If your work is complete, call {finish_tool}. "
            "If you are blocked waiting for another agent, call wait_for_agents. "
            "Otherwise use the appropriate execution or planning tool. "
            f"This is recovery attempt {attempt}/{limit}."
        )
    item = {"role": "user", "content": message}
    if session is None:
        return [item]

    await session.add_items([cast("TResponseInputItem", item)])
    return []


_TERMINAL_NOTICE = {
    "completed": (
        "[Agent completed] {name} ({agent_id}) finished and is no longer running, but it "
        "sent no completion report. Stop waiting on this child; ask it directly if you "
        "need its results."
    ),
    "crashed": (
        "[Agent crash] {name} ({agent_id}) terminated unexpectedly. "
        "Stop waiting on this child unless you want to message it again."
    ),
    "failed": (
        "[Agent failed] {name} ({agent_id}) stopped with an error and will not "
        "send a completion report. Stop waiting on this child unless you want to "
        "message it again."
    ),
    "stopped": (
        "[Agent stopped] {name} ({agent_id}) was stopped before finishing (turn limit "
        "or an explicit stop). It will not send a completion report, so stop waiting "
        "on this child; account for its unfinished subtask and continue."
    ),
}


_REFUSAL_PARKED_NOTICE = (
    "[Agent refused] {turns} this run (lifetime cap {cap}). "
    "It is parked with its conversation intact and will stop on "
    "its own in {timeout} minutes. Give it a different task with send_message_to_agent; "
    "it keeps its history, so it may be refused again. Or reassign its other work: stop_agent "
    'it, then create_agent with continues_from="{agent_id}" to start a replacement from '
    "the handoff below. Leave the refused step out; do not have it worded differently."
)
_REFUSAL_STOPPED_NOTICE = (
    "[Agent refused] {turns} this run "
    "and it has stopped for good. It will not send a completion report. To continue its "
    'other work, create_agent with continues_from="{agent_id}" to start a replacement '
    "from the handoff below. Leave the refused steps out; do not have them worded differently."
)


async def _notify_parent_of_refusal(
    coordinator: AgentCoordinator, agent_id: str, *, parked: bool
) -> None:
    """Tell the parent a child was refused, with the child's handoff, as a typed notice."""
    async with coordinator._lock:
        parent = coordinator.parent_of.get(agent_id)
        name = coordinator.names.get(agent_id, agent_id)
        refused = coordinator.provider_refusals.get(agent_id, 0)
        withheld = coordinator.withheld_answers.get(agent_id, 0)
    if parent is None:
        return
    if not parked and not await coordinator.claim_parent_notice(agent_id):
        return
    if withheld:
        turns = (
            f"{refused + withheld} turn(s) of {name} ({agent_id}) were refused by the model "
            f"provider or withheld by policy ({withheld} withheld)"
        )
    else:
        turns = f"The model provider refused {name} ({agent_id}) {refused} time(s)"
    template = _REFUSAL_PARKED_NOTICE if parked else _REFUSAL_STOPPED_NOTICE
    text = template.format(
        turns=turns,
        agent_id=agent_id,
        cap=_MAX_LIFETIME_PROVIDER_REFUSALS,
        timeout=int(_REFUSAL_PARK_TIMEOUT_S // 60),
    )
    await coordinator.send(
        parent,
        {
            "from": agent_id,
            "type": "provider_refusal",
            "stop_reason": "provider_refusal",
            "parked": parked,
            "priority": "high",
            "content": f"{text}\n\n{render_handoff(agent_handoff(agent_id))}",
        },
        interrupt=False,
    )


_STALL_NOTICE = (
    "[Agent stalled] {name} ({agent_id}) kept ending turns without a tool call and is "
    "parked until it receives a message. It will not send a completion report on its "
    "own: either message it with a concrete next step to unblock it, or stop waiting on "
    "it and account for its unfinished subtask."
)


async def _notify_parent_on_stall(
    coordinator: AgentCoordinator,
    agent_id: str,
) -> None:
    """Tell the parent that a child parked mid-task, so it stops waiting blindly."""
    async with coordinator._lock:
        parent = coordinator.parent_of.get(agent_id)
        name = coordinator.names.get(agent_id, agent_id)
    if parent is None:
        return
    await coordinator.send(
        parent,
        {
            "from": agent_id,
            "type": "stalled",
            "priority": "high",
            "content": _STALL_NOTICE.format(name=name, agent_id=agent_id),
        },
        interrupt=False,
    )


async def notify_parent_on_terminal(
    coordinator: AgentCoordinator,
    agent_id: str,
    status: str,
) -> None:
    template = _TERMINAL_NOTICE.get(status)
    if template is None:
        return
    async with coordinator._lock:
        parent = coordinator.parent_of.get(agent_id)
        name = coordinator.names.get(agent_id, agent_id)
    if parent is None:
        return
    if not await coordinator.claim_parent_notice(agent_id):
        return
    await coordinator.send(
        parent,
        {
            "from": agent_id,
            "type": status,
            "priority": "high",
            "content": template.format(name=name, agent_id=agent_id),
        },
        interrupt=False,
    )


def _reserve_notice(finish_tool: str) -> dict[str, Any]:
    return {
        "from": "system",
        "type": "budget_reserve_stop",
        "priority": "high",
        "content": (
            "[Budget reserve] The scan has reached the sub-agent budget reserve: every "
            "sub-agent is being force-stopped as soon as its in-flight turn completes, and "
            "none will send a completion report. Their confirmed vulnerabilities are "
            "already filed as they were found. Do not wait on any sub-agents and do not "
            f"spawn new ones — wrap up now and call {finish_tool}."
        ),
    }


async def _notify_root_on_budget_reserve(coordinator: AgentCoordinator) -> None:
    root = await coordinator.claim_reserve_notification()
    if root is None:
        return
    await coordinator.send(root, _reserve_notice(coordinator.root_finish_tool))


async def _notify_parent_on_exit(
    coordinator: AgentCoordinator,
    agent_id: str,
) -> None:
    """Backstop for a child whose loop ended without telling its parent.

    Every terminal state counts, including ``completed``: a child that skips its
    completion report leaves the parent waiting on a message nobody will send.
    """
    status = await _agent_status(coordinator, agent_id)
    if status is None:
        return
    await notify_parent_on_terminal(coordinator, agent_id, status)


def _attribute_findings(report_state: Any, coordinator: AgentCoordinator, child_id: str) -> None:
    class_key = coordinator.metadata.get(child_id, {}).get("class_key")
    if class_key and report_state is not None:
        report_state.agent_class_keys[child_id] = class_key


def _tag_usage(
    report_state: Any, coordinator: AgentCoordinator, child_id: str, parent_ctx: dict[str, Any]
) -> None:
    if report_state is None:
        return
    identity = coordinator.metadata.get(child_id, {})
    # A grant kept while tiering is off, or a granted tier that fell back to the run-wide
    # model, is not the tier the child runs at.
    granted = identity.get("tier") if coordinator.child_tier is not None else None
    tier = ran_tier(parent_ctx, granted)
    report_state.bind_agent_identity(child_id, class_key=identity.get("class_key"), tier=tier)


def record_rules(agent_id: str, agent: Any, context: dict[str, Any]) -> None:
    """Refuse to start an agent without the run's signed rules, and note which text it got."""
    digest = received_digest(agent, context.get(RUN_RULES_KEY))
    if digest is None:
        return
    # Without the record, a later resume could not tell that this run had rules.
    report_state = get_global_report_state()
    if report_state is None:
        raise RunRulesError("The run keeps no record of its signed rules, so no agent was started.")
    try:
        report_state.record_agent_rules(agent_id, digest)
    except (OSError, RuntimeError) as exc:
        raise RunRulesError(
            f"The signed rules could not be recorded, so the agent was not started: {exc}"
        ) from exc


async def _start_child_runner(
    *,
    parent_ctx: dict[str, Any],
    coordinator: AgentCoordinator,
    agents_db_path: Path,
    sessions_to_close: list[SQLiteSession],
    run_config: RunConfig,
    max_turns: int,
    interactive: bool,
    child_agent: Any,
    child_id: str,
    name: str,
    parent_id: str | None,
    task: str,
    skills: list[str],
    initial_input: Any,
    start_parked: bool = False,
    restored_status: str | None = None,
    resume_instruction: str = "",
    event_sink: StreamEventSink | None = None,
    hooks: RunHooks[dict[str, Any]] | None = None,
) -> None:
    report_state = get_global_report_state()
    record_rules(child_id, child_agent, parent_ctx)
    session = open_agent_session(child_id, agents_db_path)
    sessions_to_close.append(session)
    _attribute_findings(report_state, coordinator, child_id)
    # The runner has not started, but it will write to this session (the seed
    # at least). Leaving turn_settled at its settled default would let a stop in
    # this window report the empty session as final, so it is cleared in the
    # same lock acquisition that attaches the runtime. run_agent_loop applies
    # the same condition when it starts.
    attached = await coordinator.attach_runtime(
        child_id,
        session=session,
        resumable=interactive,
        unsettled=bool(resume_instruction) or not (start_parked and interactive),
        guard_stopped_start=(
            not (start_parked and interactive)
            or (restored_status is not None and restored_status != "stopped")
        ),
    )
    if not attached:
        return
    # Usage is tagged once the child can run, so a start that loses to a stop relabels nothing.
    _tag_usage(report_state, coordinator, child_id, parent_ctx)
    if resume_instruction:
        try:
            async with session_write_lock(session):
                await session.add_items([{"role": "user", "content": resume_instruction}])
        except BaseException:
            await coordinator.mark_turn_settled(child_id)
            raise
        if start_parked and interactive:
            await coordinator.mark_turn_settled(child_id)

    # A tiered child sees its own model's image support, not its parent's.
    child_ctx: dict[str, Any] = {
        **parent_ctx,
        **tier_context(parent_ctx, coordinator.metadata.get(child_id)),
    }
    child_ctx["agent_id"] = child_id
    child_ctx["parent_id"] = parent_id
    child_ctx["task"] = task
    child_ctx[TURN_LIMIT_KEY] = skill_turn_limit(
        skills, parent_ctx.get(SUBAGENT_TURN_LIMITS_KEY) or {}
    )

    async def _child_loop() -> None:
        # A budget stop is a clean scan-wide shutdown, not a child failure: the
        # child's status and parent notification are already settled in
        # ``_run_cycle``. Swallow it here so the detached task does not surface a
        # spurious "Task exception was never retrieved" warning. The root agent
        # hits the same limit on its next call and tears the scan down.
        try:
            await run_agent_loop(
                agent=child_agent,
                initial_input=initial_input,
                run_config=run_config,
                context=child_ctx,
                max_turns=max_turns,
                coordinator=coordinator,
                agent_id=child_id,
                interactive=interactive,
                session=session,
                start_parked=start_parked,
                event_sink=event_sink,
                hooks=hooks,
            )
        except AuditUnavailableError as exc:
            coordinator.fail_scan(exc)
        except BudgetExceededError:
            logger.info("child %s stopped after reaching the scan budget limit", child_id)
        except SubagentBudgetReservedError:
            logger.info("child %s stopped at the sub-agent budget reserve", child_id)
        except Exception as exc:
            if await coordinator.fail_active(child_id, error=request_log.failure_text(exc)):
                release_provisioned_accounts(child_id)
                logger.exception("child %s loop failed before reaching a terminal state", child_id)
            else:
                await coordinator.mark_turn_settled(child_id)
        finally:
            if not coordinator.is_shutting_down:
                await _notify_parent_on_exit(coordinator, child_id)

    task_handle = asyncio.create_task(_child_loop(), name=f"agent-{name}-{child_id}")
    try:
        await coordinator.attach_runtime(child_id, task=task_handle)
    except BaseException:
        task_handle.cancel()
        await asyncio.gather(task_handle, return_exceptions=True)
        raise
