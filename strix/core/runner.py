# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Top-level Strix scan runner.

Two public entrypoints share one scan body (:func:`_run_scan`):

* :func:`run_strix_scan` — upstream-compatible entrypoint used by the CLI and
  TUI. Its signature and behaviour are unchanged from upstream.
* :func:`run_recon_scan` — Recon's entrypoint. A superset that additionally
  threads the trusted-egress gateway policy into the sandbox and runs the
  engine's deterministic coverage worker before sandbox teardown.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from agents import RunConfig
from agents.sandbox import SandboxRunConfig
from openai import RateLimitError

from strix.agents.factory import build_strix_agent, make_child_factory
from strix.agents.prompt import render_scope_prompt, render_system_prompt
from strix.config import codex, load_settings
from strix.config.models import (
    StrixProvider,
    configure_sdk_api_route,
    configure_sdk_model_defaults,
    model_supports_images,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.agents import TIERS, AgentCoordinator, BudgetPolicy, parse_child_tier
from strix.core.execution import (
    check_rules,
    respawn_subagents,
    run_agent_loop,
)
from strix.core.execution import (
    spawn_child_agent as start_child_agent,
)
from strix.core.hooks import (
    SUBAGENT_TURN_LIMITS_KEY,
    BudgetExceededError,
    ReportUsageHooks,
    recomputed_budget_flags,
)
from strix.core.inputs import (
    build_root_task,
    build_scan_targets,
    build_scope_context,
    build_web_scan_targets,
    make_model_settings,
)
from strix.core.interception import (
    APPROVAL_GATEWAY_KEY,
    ASK_DEADLINE_AT_KEY,
    ASK_TIMEOUT_SECONDS_KEY,
    INTERCEPTION_RULES_KEY,
    AuditUnavailableError,
)
from strix.core.pacing import ELAPSED_BUDGET_KEY, elapsed_budget_from
from strix.core.paths import heartbeat_dir, run_dir_for, runtime_state_dir
from strix.core.run_rules import (
    BARRED_SKILLS_KEY,
    RUN_RULES_KEY,
    RunRulesError,
    barred_skills_from,
    run_rules_from,
)
from strix.core.sealed_state import read_snapshot
from strix.core.sessions import open_agent_session, session_write_lock
from strix.core.tiers import (
    TIER_IMAGES_KEY,
    TIER_MODELS_KEY,
    TierModels,
    resolve_tier_runs,
    tier_images,
    tier_models_live,
)
from strix.llm import model_http, redaction
from strix.report.state import get_global_report_state
from strix.runtime import session_manager
from strix.telemetry import set_scan_phase
from strix.telemetry.logging import set_scan_id, setup_scan_logging
from strix.tools.agents_graph.tools import FINISH_PRECHECK_KEY, STOP_DESCENDANTS_ONLY_KEY
from strix.tools.auth.tool import HOST_RELOGIN_KEY
from strix.tools.exploitation.browser_proof import BROWSER_XSS_PROOF_KEY
from strix.tools.exploitation.client_trust_proof import CLIENT_TRUST_PROOF_KEY
from strix.tools.finish.tool import finish_scan
from strix.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    configure_spill_writer,
)
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from agents.memory import SQLiteSession
    from agents.result import RunResultBase
    from agents.tool import Tool

    from strix.config.settings import ReasoningEffort
    from strix.core.interception import ApprovalGateway, InterceptionRule
    from strix.runtime.status import StatusSink
    from strix.tools.mcp import (
        McpConnectionRequest,
        McpRegistry,
    )


logger = logging.getLogger(__name__)


async def _stage_resume_instruction(session: Any, instruction: str) -> None:
    """Persist a resume instruction before starting any restored agent."""
    if not instruction:
        return
    item = {"role": "user", "content": instruction}
    async with session_write_lock(session):
        previous = await session.get_items(limit=1)
        if previous and previous[-1] == item:
            return
        await session.add_items([item])


_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS = 30.0

StreamEventSink = Callable[[str, Any], None]
# (sandbox session, whether it is new to the hook) -> text for the root's instructions
PreAgentHook = Callable[[Any, bool], Awaitable[str | None]]
PostScanHook = Callable[[], None]

# Receives the run's MCP connection roster as a list of non-secret status dicts
# ({"name", "provider", "tool_count", "dead", "state"}), once when the connections
# are registered and again on lifecycle transitions. An interface
# can persist it, render it, or forward it on as connection status. Kept as a
# snapshot of the whole roster (not a per-
# connection delta) so every call carries a consistent, current picture.
McpStatusSink = Callable[[list[dict[str, Any]]], None]


def _mcp_roster_payload(registry: McpRegistry) -> list[dict[str, Any]]:
    """The run's MCP roster as non-secret lifecycle status dicts."""
    return [
        {
            "name": status.name,
            "provider": status.provider,
            "tool_count": status.tool_count,
            "dead": status.dead,
            "state": status.state,
        }
        for status in registry.statuses()
    ]


def _mcp_prompt_roster(registry: McpRegistry) -> list[dict[str, Any]]:
    """The MCP roster rendered in agent prompts, with only verified counts."""
    return [
        {
            "name": summary.name,
            "purpose": summary.purpose,
            "tool_count": summary.tool_count if summary.state == "catalog_ready" else None,
            "state": summary.state,
        }
        for summary in registry.summaries()
    ]


def _record_mcp_connections(connection_names: list[str]) -> None:
    """Record which MCP servers this run configured, for the interfaces.

    A server's tools are offered to the model under a name built from the
    connection name and the tool's own name, which cannot be split back apart, so
    the TUI and the run viewer need the names to match a tool call against before
    they can show which server it went out to. Kept on the run record because the
    viewer reads a finished run from disk.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connections(connection_names)


def _budget_stop_exit_reason(coordinator: AgentCoordinator) -> str:
    """The exit reason for a scan that ended on BudgetExceededError.

    The model-dollar budget is the default. A caller that stopped the scan for another
    cause (the engagement's elapsed budget) names it when it triggers the stop.
    """
    return coordinator.stop_reason or "budget_exceeded"


def _save_stop_artifacts() -> None:
    """Write the run artifacts once a scan that recorded a stop reason has fully wound down.

    Recon runs the scan directly, with no CLI cleanup to save the report afterward, and
    coverage.json carries the exit reason. Called at the very end of the scan's cleanup, so
    ``end_time``, the agent snapshot and the coverage document include the finalization work.
    """
    report_state = get_global_report_state()
    if report_state is None or report_state.scan_ended_exit_reason is None:
        return
    with contextlib.suppress(Exception):
        report_state.save_run_data(status="stopped")


async def _cleanup_after_audit_failure(
    scan_id: str, *, is_current: Callable[[], bool] | None = None
) -> bool:
    """Returns whatever ``session_manager.cleanup`` itself returned - see its own docstring -
    or ``False`` if it never ran at all, so a caller deciding whether it may ALSO touch the
    sandbox's shared heartbeat directly never does so on an unconfirmed outcome."""
    task = asyncio.create_task(session_manager.cleanup(scan_id, is_current=is_current))
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue
        except Exception:  # noqa: BLE001 - preserve the audit failure
            break
    try:
        return await task
    except (Exception, asyncio.CancelledError):
        logger.exception("Sandbox cleanup failed after audit failure for scan %s", scan_id)
        return False


def _note_exit_reason(reason: str) -> None:
    """Record why the scan stopped so the end-of-scan beacon reports it."""
    report_state = get_global_report_state()
    if report_state is not None and report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = reason


def _persist_mcp_status(roster: list[dict[str, Any]]) -> None:
    """Write the run's non-secret MCP connection status roster to run.json.

    The viewer rebuilds its display by re-reading the run's files from disk, so
    it cannot see the in-memory ``mcp_status_sink`` the TUI consumes. Persisting
    the same non-secret roster (name / provider / tool_count / dead) gives the
    viewer a source it can poll. Runs regardless of whether an interface sink is
    attached, so the standalone / non-TUI CLI path records health too.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connection_status(roster)


def _merge_root_prompt_context(
    scope_context: dict[str, Any],
    extra_system_prompt_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not extra_system_prompt_context:
        return scope_context
    reserved_keys = scope_context.keys() & extra_system_prompt_context.keys()
    if reserved_keys:
        raise ValueError(
            "extra_system_prompt_context cannot override built-in scope keys: "
            f"{sorted(reserved_keys)}",
        )
    return {**scope_context, **extra_system_prompt_context}


def _compose_root_instructions_override(
    root_instructions_override: str | None,
    *,
    skills: list[str],
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    interactive: bool,
    parallel_tool_calls: bool,
    system_prompt_context: dict[str, Any],
    supports_images: bool,
    report_tool: str,
    coverage_tools: bool,
    replace_scan_prompt: bool = False,
    root_finish_tool: str = "finish_scan",
) -> str | None:
    if root_instructions_override is None:
        return None
    if replace_scan_prompt:
        return f"{root_instructions_override}\n\n{render_scope_prompt(system_prompt_context)}"

    base_instructions = render_system_prompt(
        skills=skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_root=True,
        is_diff_scoped=is_diff_scoped,
        interactive=interactive,
        parallel_tool_calls=parallel_tool_calls,
        system_prompt_context=system_prompt_context,
        include_scope=False,
        supports_images=supports_images,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
        root_finish_tool=root_finish_tool,
    )
    return (
        f"{base_instructions}\n\n"
        "<root_scan_instructions_override>\n"
        "The following root scan instructions describe the task configuration.\n\n"
        f"{root_instructions_override}\n"
        "</root_scan_instructions_override>\n\n"
        f"{render_scope_prompt(system_prompt_context)}"
    )


def _sanitized_failure(exc: BaseException) -> BaseException:
    """A redacted stand-in for an exception leaving the engine.

    A fatal scan exception re-raised from here crosses into the Temporal
    activity and the control plane, where its message and cause chain are
    serialized to disk. A provider exception can carry a key in that text, so
    the engine never lets the raw object out: the message is scrubbed, the type
    is preserved when it can be reconstructed, and the cause/context chain is
    dropped (raise ... from None at the call site).
    """
    safe = redaction.redact_text(str(exc)) or type(exc).__name__
    try:
        return type(exc)(safe)
    except Exception:  # noqa: BLE001 - some exceptions need more than a message
        return RuntimeError(f"{type(exc).__module__}.{type(exc).__name__}: {safe}")


# The engine touches this file while a scan runs. The sandbox containers carry its path in
# recon.heartbeat_path, so both reapers can tell a live run (fresh) from a crashed worker (stale).
# The interval is far below the 900s staleness window.
_HEARTBEAT_INTERVAL_SEC = 30
_HEARTBEAT_PRUNE_MARGIN_SEC = 24 * 3600


def _attempt_heartbeat_path(directory: Path) -> Path:
    """A heartbeat file unique to this attempt, in ``directory`` (see ``paths.heartbeat_dir``).

    Containers left by a crashed attempt keep pointing at their own file, which stops advancing.
    A retry sharing one file would refresh the dead owner's signal, so the orphan never reaps.
    The directory sits outside the run directory a cold retry clears, so that file stays readable.
    The name records the sandbox TTL the attempt's containers are created under, for pruning.
    """
    from strix.runtime.docker_client import sandbox_ttl_sec

    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        logger.warning("could not create heartbeat directory %s", directory, exc_info=True)
    return directory / f".heartbeat-{uuid.uuid4().hex[:8]}-ttl{sandbox_ttl_sec()}"


def _prune_heartbeats(root: Path) -> None:
    """Remove the heartbeat files under ``root`` that no reaper can still need, and emptied dirs.

    A file last written longer ago than its own attempt's TTL can only be named by containers past
    their TTL deadline, which the reapers act on without reading it. The TTL comes from the file's
    name, so a setting changed since then cannot shorten it. The margin covers a last beat written
    before the containers were created. A file naming no TTL is kept. Symlinked directories are
    not followed: a checkout can carry one that points outside the run tree.
    """
    if root.is_symlink():
        return
    now = time.time()
    scans = [d for d in root.glob("*") if d.is_dir() and not d.is_symlink()]
    for path in (p for d in scans for p in d.glob(".heartbeat-*")):
        ttl = path.name.rpartition("-ttl")[2]
        if not ttl.isdigit():
            continue
        # Another scan on this host may be pruning the same files.
        with contextlib.suppress(OSError):
            if now - path.stat().st_mtime > int(ttl) + _HEARTBEAT_PRUNE_MARGIN_SEC:
                path.unlink()
                path.parent.rmdir()  # refused while other attempts still have files here


def _touch_heartbeat(path: Path) -> None:
    """Write the current time to ``path``. A failure is logged and never fails the run."""
    try:
        path.write_text(str(int(time.time())))
    except OSError:
        logger.warning("could not write heartbeat file %s", path, exc_info=True)


async def _heartbeat_writer(
    path: Path,
    interval: float = _HEARTBEAT_INTERVAL_SEC,
    alive: Callable[[], bool] | None = None,
) -> None:
    """Touch ``path`` every ``interval`` seconds while ``alive`` (when given) says the run lives."""
    while True:
        if alive is None or alive():
            _touch_heartbeat(path)
        await asyncio.sleep(interval)


class _SandboxHeartbeat:
    """The heartbeat of one scan's sandbox, owned by the session cache until cleanup.

    It runs on its own thread, not as a task on the event loop: the contained backend makes
    blocking docker calls (``containers.run``, ``helper.wait``, exec probes) on that loop, and a
    heartbeat that stops while one of them runs would let a retry reap a live setup.

    ``alive`` is the active phase's liveness check (the engine's progress watchdog). While it says
    the run has stalled the file stops advancing, so a retry elsewhere can reap it. Between
    phases ``alive`` is None and the writer keeps going, so a retained sandbox stays protected.
    """

    _JOIN_TIMEOUT_SEC = 5.0

    def __init__(self, path: Path, interval: float = _HEARTBEAT_INTERVAL_SEC) -> None:
        self.path = path
        self.alive: Callable[[], bool] | None = None
        self._interval = interval
        self._halt = threading.Event()
        self._thread: threading.Thread | None = None

    def _is_alive(self) -> bool:
        check = self.alive
        if check is None:
            return True
        try:
            return bool(check())
        except Exception:  # noqa: BLE001 - an unknown state keeps a live run protected
            return True

    def _run(self) -> None:
        while not self._halt.wait(self._interval):
            if self._is_alive():
                _touch_heartbeat(self.path)

    @property
    def stopped(self) -> bool:
        return self._thread is None or not self._thread.is_alive()

    def start(self, name: str) -> None:
        _touch_heartbeat(self.path)
        self._halt.clear()
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)
        self._thread.start()

    async def stop(self) -> None:
        thread = self._thread
        if thread is None:
            return
        self._halt.set()
        with contextlib.suppress(BaseException):
            await asyncio.to_thread(thread.join, self._JOIN_TIMEOUT_SEC)


async def _run_root_until_fatal(
    coordinator: AgentCoordinator, root_loop: Awaitable[RunResultBase | None], root_id: str
) -> RunResultBase | None:
    root_started = False

    async def run_root() -> tuple[RunResultBase | None, BaseException | None]:
        nonlocal root_started
        root_started = True
        # asyncio propagates these exceptions out of a Task before its waiter can clean up.
        try:
            return await root_loop, None
        except (KeyboardInterrupt, SystemExit) as exc:
            return None, exc

    root = asyncio.create_task(run_root())
    coordinator.root_task = root
    if coordinator.fatal_error is not None:
        root.cancel()
    fatal = asyncio.create_task(coordinator.fatal_error_event.wait())
    root_error: BaseException | None = None
    result = None
    try:
        await asyncio.wait((root, fatal), return_when=asyncio.FIRST_COMPLETED)
        if coordinator.fatal_error is None:
            result, root_error = await root
    except BaseException as exc:  # noqa: BLE001
        root_error = exc
        if isinstance(exc, AuditUnavailableError):
            coordinator.fail_scan(exc)
    finally:
        coordinator.request_shutdown()
        for task in (root, fatal):
            if not task.done() and not task.cancelling():
                task.cancel()

        async def settle() -> None:
            await coordinator.cancel_descendants(root_id)
            await asyncio.gather(root, fatal, return_exceptions=True)
            while coordinator.audit_handoffs:
                await asyncio.gather(*coordinator.audit_handoffs, return_exceptions=True)

        cleanup = asyncio.create_task(settle())
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError as exc:
                root_error = root_error or exc
        await cleanup
        if not root_started:
            if inspect.iscoroutine(root_loop):
                root_loop.close()
            elif isinstance(root_loop, asyncio.Future):
                root_loop.cancel()
        coordinator.root_task = None
    if coordinator.fatal_error is not None:
        raise coordinator.fatal_error
    if root_error is not None:
        raise root_error
    return result


async def _run_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    subagent_turn_limits: Mapping[str, int] | None = None,
    gateway_spec_path: str = "",
    gateway_spec_json: str = "",
    gateway_target_ports: tuple[int, ...] = (),
    engagement_id: str = "",
    heartbeat_alive: Callable[[], bool] | None = None,
    coverage_context: Any = None,
    run_coverage_worker_on_exit: bool = False,
    interception_rules: Sequence[InterceptionRule] | None = None,
    interception_deny_first: bool = False,
    approval_gateway: ApprovalGateway | None = None,
    ask_timeout_seconds: float | None = None,
    ask_deadline_at: float | None = None,
    pre_agent: PreAgentHook | None = None,
    post_scan: PostScanHook | None = None,
    browser_xss_proof: Any = None,
    client_trust_proof: Any = None,
    host_relogin: Any = None,
    tier_models: TierModels | None = None,
    finish_precheck: Callable[[str], Awaitable[str | None]] | None = None,
    stop_descendants_only: bool = False,
    is_current: Callable[[], bool] | None = None,
) -> RunResultBase | None:
    """Shared scan body for :func:`run_strix_scan` and :func:`run_recon_scan`.

    ``is_current`` (recon#4803) is forwarded to every call this run makes to
    :func:`strix.runtime.session_manager.cleanup`: tearing down a session this run did not
    necessarily create (a reused sandbox a different, genuinely concurrent attempt may still own)
    is checked against it right before acting, under the same per-scan lock session creation
    uses. This module never calls the recon control plane itself; the caller supplies its own
    closure (typically asking the control plane's lease authority whether this attempt's own
    identity is still current). Omitted (``None``, the default): unconditional, matching every
    caller before this guard existed. The sandbox's own heartbeat needs no guard of its own: it
    belongs to the sandbox, not to any one attempt - :func:`~strix.runtime.session_manager.
    create_or_reuse` is the only place it is ever started, and :func:`~strix.runtime.
    session_manager.cleanup`'s own guarded internal stop is the only place it is ever stopped.

    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``replace_root_scan_prompt=True`` makes it the root's whole prompt, followed
    by the scope, instead of adding it to the rendered scan prompt.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`strix.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``budget_policy`` decides what happens when the LLM spend reaches
    ``max_budget_usd``: ``"stop"`` warns the agents as the limit approaches and
    ends the scan at it; ``"pause"`` tells the agents nothing and parks every
    agent before its next LLM call until the caller resumes the scan through
    ``coordinator.resume_budget()`` (optionally with a higher limit) or cancels
    it. ``coordinator.pause_budget()`` parks a running scan the same way.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.strix/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    ``root_finish_tool`` is the tool the root agent ends the run with.
    ``report_tool`` is the tool every agent files findings with, in place of
    ``create_vulnerability_report``.
    ``coverage_tools=False`` drops the coverage ledger tools and their prompt
    rules from every agent.
    ``subagent_turn_limits`` maps a skill name to a soft turn limit for sub-agents
    spawned with that skill (the largest applies). Agents are warned 10 turns
    before it and reminded past it, but never stopped.

    The Recon-only parameters (``gateway_spec_path`` / ``gateway_spec_json`` /
    ``gateway_target_ports`` / ``coverage_context`` / ``run_coverage_worker_on_exit``)
    are documented on :func:`run_recon_scan`; they default to inert values so the
    upstream path (empty gateway policy, no coverage worker) is byte-for-byte the
    old behaviour.
    ``interception_rules`` are allow/deny/ask rules (see ``strix.core.interception``)
    evaluated against every tool call's name and JSON-encoded arguments. The first
    match wins unless ``interception_deny_first`` is set. ``None``/empty matches
    nothing, so callers that never pass rules see no behaviour change.
    An "ask" match needs ``approval_gateway`` to actually pause for a human
    decision; without one, an ask-matched call is rejected outright rather than
    silently allowed. ``ask_timeout_seconds`` bounds that wait (default-deny past
    it); the caller is expected to clamp it to whatever real deadline it is
    itself bound by (Recon clamps it to the engagement's remaining elapsed
    budget), since this function has no notion of one.
    """

    if not isinstance(interception_deny_first, bool):
        raise ValueError("interception_deny_first must be a boolean")  # noqa: TRY004
    # Checked before the scan log opens or anything runs, so a malformed cap fails the scan
    # with nothing started.
    env_child_tier = parse_child_tier(os.environ.get("STRIX_CHILD_MODEL_TIER"))
    run_rules = run_rules_from(scan_config)
    barred_skills = barred_skills_from(scan_config)

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    if scan_id is None:
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"

    run_dir = run_dir_for(scan_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    teardown_logging = setup_scan_logging(run_dir)
    set_scan_id(scan_id)

    agents_path = state_dir / "agents.json"
    agents_db = state_dir / "agents.db"
    is_resume = agents_path.exists()

    logger.info(
        "%s Strix scan %s (image=%s, max_turns=%d, interactive=%s, run_dir=%s)",
        "Resuming" if is_resume else "Starting",
        scan_id,
        image,
        max_turns,
        interactive,
        run_dir,
    )

    settings = load_settings()
    configure_sdk_model_defaults(settings)
    # A resume in the same process must not inherit connections that went dead.
    model_http.rotate()
    resolved_model = (model or settings.llm.model or "").strip()
    if not resolved_model:
        raise RuntimeError(
            "No LLM model configured. Set STRIX_LLM env or pass model= to run_strix_scan().",
        )
    if resolved_model != (settings.llm.model or "").strip() and not codex.subscription_model(
        resolved_model
    ):
        configure_sdk_api_route(resolved_model, settings)
    logger.info("LLM model resolved: %s", resolved_model)
    chat_completions_tools = uses_chat_completions_tool_schema(resolved_model, settings)
    strict_tool_schemas = supports_strict_tool_schemas(resolved_model)
    if not strict_tool_schemas:
        logger.info("Sending non-strict tool schemas: %s caps strict tools", resolved_model)
    supports_images = model_supports_images(resolved_model)
    if not supports_images:
        logger.info("Leaving out image tools: %s does not accept images", resolved_model)

    if budget_policy not in ("stop", "pause"):
        raise ValueError(f"unknown budget_policy: {budget_policy!r}")
    if coordinator is None:
        coordinator = AgentCoordinator()
    if coordinator.child_tier is None:
        coordinator.child_tier = env_child_tier
    coordinator.set_snapshot_path(agents_path)
    coordinator.set_budget_policy(budget_policy)
    coordinator.root_finish_tool = root_finish_tool.name

    from strix.tools.coverage.tools import hydrate_coverage_from_disk
    from strix.tools.notes.tools import hydrate_notes_from_disk
    from strix.tools.test_objects.tools import (
        hydrate_test_objects_from_disk,
        seed_provisioned_accounts,
    )
    from strix.tools.threat_model.tools import hydrate_threat_models_from_disk
    from strix.tools.todo.tools import hydrate_todos_from_disk

    hydrate_todos_from_disk(state_dir)
    hydrate_notes_from_disk(state_dir)
    hydrate_test_objects_from_disk(state_dir)
    seed_provisioned_accounts(str(scan_config.get("user_instructions") or ""))
    hydrate_coverage_from_disk(state_dir)
    hydrate_threat_models_from_disk(state_dir)

    root_id: str | None = None
    if is_resume:
        try:
            snap = json.loads(read_snapshot(agents_path))
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json is unreadable: {exc}",
            ) from exc
        if not agents_db.exists():
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: missing SDK session database at {agents_db}",
            )
        await coordinator.restore(snap)
        if not interactive and coordinator.operator_paused:
            teardown_logging()
            raise RuntimeError("Cannot resume an operator-paused scan in headless mode")
        report_state = get_global_report_state()
        if report_state is not None:
            budget_stopped, reserve_stopped = recomputed_budget_flags(
                report_state.get_total_llm_cost(),
                max_budget_usd,
                interactive=interactive,
                budget_policy=budget_policy,
            )
            # Under the pause policy the hooks re-park at the first call if the
            # spend is still at the limit, so a restored pause flag would only
            # hold agents back after the limit was raised.
            await coordinator.reset_budget_stops(
                budget_stopped=budget_stopped,
                reserve_stopped=reserve_stopped,
                budget_paused=(
                    interactive and budget_policy != "pause" and coordinator.budget_paused
                ),
            )
        for aid, parent in coordinator.parent_of.items():
            if parent is None:
                root_id = aid
                break
        if root_id is None:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json has no root agent (parent=None)",
            )
        await coordinator.validate_restored_specialists(root_id)
        logger.info(
            "Resume: restored coordinator with %d agent(s); root=%s",
            len(coordinator.statuses),
            root_id,
        )
    else:
        root_id = uuid.uuid4().hex[:8]

    logger.info("Bringing up sandbox session for scan %s", scan_id)
    set_scan_phase("sandbox_init")

    def _build_heartbeat(existing_path: str) -> _SandboxHeartbeat:
        """The sandbox's own heartbeat: reuse ``existing_path`` if one is named (a cached
        session whose heartbeat has stopped), else a fresh one. Called by create_or_reuse itself,
        under its own per-scan lock, so this is the only place a heartbeat is ever started -
        there is exactly one per sandbox, never two different attempts' own (recon#4803)."""
        if existing_path:
            return _SandboxHeartbeat(Path(existing_path))
        _prune_heartbeats(heartbeat_dir(run_dir).parent)
        return _SandboxHeartbeat(_attempt_heartbeat_path(heartbeat_dir(run_dir)))

    # is_current is checked by create_or_reuse itself, under its own lock, before it creates a
    # new sandbox or hands back a reused one - never a separate claim step afterward. A refusal
    # (or the guard raising) raises SessionNotCurrentError before anything is created, started or
    # handed back: no sandbox, no heartbeat, no cache entry, nothing for this attempt to clean
    # up. heartbeat_alive is installed on the real heartbeat before create_or_reuse ever
    # releases that lock, so there is no window left for a concurrent cleanup, or a replacement
    # session, to invalidate what this call thinks it still holds.
    bundle = await session_manager.create_or_reuse(
        scan_id,
        image=image,
        local_sources=local_sources or [],
        extra_files=extra_files,
        status_sink=status_sink,
        gateway_spec_path=gateway_spec_path,
        gateway_spec_json=gateway_spec_json,
        gateway_target_ports=gateway_target_ports,
        engagement_id=engagement_id,
        heartbeat_factory=_build_heartbeat,
        heartbeat_alive=heartbeat_alive,
        is_current=is_current,
        # Brokered credentials injected into the sandbox env, not the prompt (#34):
        # {RECON_CRED_<role>: password} lands in the container Environment so the
        # agent (and the header-auth authz probes) read the secret from env.
        extra_env=scan_config.get("sandbox_env") or {},
    )
    heartbeat: _SandboxHeartbeat | None = bundle.get("_heartbeat")
    # Whether this heartbeat is the one session_manager itself manages (it came back from a
    # REAL create_or_reuse, under its own lock) - as opposed to a local fallback built below for
    # a caller that replaced create_or_reuse with a stand-in never modelling heartbeat_factory at
    # all (every existing test fixture that mocks it wholesale). Only a session-managed
    # heartbeat can race a concurrent teardown; a fallback one cannot, because nothing else in
    # the process could possibly be contending for it.
    session_managed = heartbeat is not None
    if heartbeat is None:
        # No race to protect against here: a caller that replaces create_or_reuse this way is
        # never genuinely concurrent, and never modelled is_current/heartbeat_alive either.
        heartbeat = _build_heartbeat("")
        heartbeat.start(f"heartbeat-{scan_id}")
        heartbeat.alive = heartbeat_alive
        bundle["_heartbeat"] = heartbeat
    logger.info("Sandbox ready for scan %s", scan_id)
    set_scan_phase("agent_setup")

    sandbox_session = bundle["session"]

    async def _spill_to_workspace(output_id: str, text: str) -> str | None:
        """Write an oversized tool result into the sandbox; return its path or None."""
        path = f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"
        try:
            await sandbox_session.write(Path(path), io.BytesIO(text.encode("utf-8")))
        except Exception:
            logger.exception("failed to spill tool output to sandbox workspace")
            return None
        return path

    configure_spill_writer(_spill_to_workspace)

    sessions_to_close: list[SQLiteSession] = []
    mcp_registry: McpRegistry | None = None
    # What the scan body propagates, recorded by _record_scan_exit below so teardown knows
    # whether an exception is already on its way out. Teardown must not ask sys.exception():
    # awaited inside a caller's except block it answers with the caller's exception, and a
    # teardown failure or an operator cancellation would then be swallowed.
    scan_exc: BaseException | None = None
    scan_cancelled = False
    audit_failed = False
    scan_abnormal = False
    pre_agent_error: Exception | None = None
    resume_ready = not is_resume

    @contextlib.contextmanager
    def _record_scan_exit() -> Iterator[None]:
        """Record whatever leaves one of the scan body's exception handlers.

        Every exit from the body itself passes through a handler below, so wrapping the
        handlers records the scan's own outcome whole: an exception the handler re-raises, and
        an interrupt that arrives inside the handler while it is writing a final status.
        """
        nonlocal scan_exc, scan_abnormal, scan_cancelled
        try:
            yield
        except BaseException as exc:
            if scan_exc is None:
                scan_exc = exc
            if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)):
                # An interrupt inside a handler ends the scan abnormally too: the coverage
                # probes must not run, and the sandbox must not be kept for the next phase.
                scan_cancelled = True
                scan_abnormal = True
            raise

    try:
        if pre_agent is not None:
            # Marked before the call: a sandbox gets one new-sandbox call, even if it is cut off,
            # so a retry can never repeat what the hook already sent.
            new_sandbox = not bundle.get("_pre_agent_ran")
            bundle["_pre_agent_ran"] = True
            try:
                note = await pre_agent(sandbox_session, new_sandbox)
            except Exception as exc:
                pre_agent_error = exc
                raise
            if note:
                key = "resume_instruction" if is_resume else "user_instructions"
                joined = "\n\n".join(filter(None, [str(scan_config.get(key) or ""), note]))
                scan_config = {**scan_config, key: joined}
        # Inside the lifecycle: a status_sink that raises here fails the scan through the handlers
        # below, so the finally block tears the sandbox down and stops the heartbeat.
        report("Waiting for the first model response")
        targets = scan_config.get("targets") or []
        scan_mode = str(scan_config.get("scan_mode") or "deep")
        is_whitebox = any(t.get("type") == "local_code" for t in targets)
        diff_scope = scan_config.get("diff_scope")
        is_diff_scoped = bool(isinstance(diff_scope, dict) and diff_scope.get("active"))
        skills = list(scan_config.get("skills") or [])
        root_task = build_root_task(scan_config)

        def settings_for(model_name: str, effort: str | None = None) -> Any:
            return make_model_settings(
                cast("ReasoningEffort", effort) if effort else settings.llm.reasoning_effort,
                model_name=model_name,
                force_required_tool_choice=settings.llm.force_required_tool_choice,
                parallel_tool_calls=settings.llm.parallel_tool_calls,
                request_timeout=settings.llm.timeout,
                prompt_cache=settings.llm.prompt_cache,
                extra_headers=settings.llm.extra_headers,
                extra_body=settings.llm.extra_body,
            )

        model_settings = settings_for(resolved_model)
        run_config = RunConfig(
            model=resolved_model,
            model_provider=StrixProvider(),
            model_settings=model_settings,
            sandbox=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            trace_include_sensitive_data=False,
            # A hallucinated tool name is a recoverable model mistake, not a scan-ending
            # error: hand it back as a tool result so the agent can correct itself.
            tool_not_found_behavior="return_error_to_model",
        )
        tier_runs = resolve_tier_runs(
            coordinator.child_tier,
            tier_models,
            tiers=TIERS,
            run_model=resolved_model,
            run_config=run_config,
            settings=settings,
            settings_for=settings_for,
        )

        def run_config_for(tier: str | None) -> RunConfig:
            run = tier_runs.get(tier) if tier is not None else None
            return run.run_config if run is not None else run_config

        hooks = ReportUsageHooks(
            model=resolved_model,
            reasoning_effort=settings.llm.reasoning_effort,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            interactive=interactive,
            budget_policy=budget_policy,
            record_tool_timings=settings.telemetry.run_record_timings,
        )
        coordinator.set_budget_limit_setter(hooks.set_max_budget_usd)
        coordinator.set_budget_limit_reader(lambda: hooks.max_budget_usd)
        if interactive and budget_policy != "pause":
            coordinator.set_budget_extender(hooks.extend_budget)

        scope_context = build_scope_context(scan_config)

        # Attach the run's MCP connections and hold their live sessions in a
        # per-run registry. The connections are source-agnostic: a caller
        # (the SaaS/pro product) can supply them as mcp_connection_requests, and
        # when it does not the command-line path reads them from
        # ~/.strix/mcp-servers.json here. Either way one shared engine routine
        # does the connecting and populating. Nothing is registered as an agent
        # tool: every agent reaches these connections on demand through the
        # list_mcps / describe_mcp / call_mcp tools, guided by brief static prompt
        # guidance when any connection exists. Fail-open: a missing config, or a
        # server that will not connect, must never break a run.
        from strix.tools.mcp import (
            McpConnectionRequest,
            McpRegistry,
            load_user_mcp_configs,
        )

        mcp_registry = McpRegistry()
        try:
            if mcp_connection_requests is None:
                # Command-line default: read the user's file and wrap each config
                # in a bare request (no provider or transform), so this path is
                # exactly the old behavior.
                mcp_requests = [
                    McpConnectionRequest(config=config) for config in load_user_mcp_configs()
                ]
            else:
                mcp_requests = mcp_connection_requests
            if mcp_requests:
                for request in mcp_requests:
                    mcp_registry.register(request)
                _record_mcp_connections(mcp_registry.names())
                report(
                    f"MCP: configured {len(mcp_registry)} connection(s); "
                    "connecting and listing tools"
                )
                scope_context["mcp_available"] = True
                scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)

                def _emit_mcp_status() -> None:
                    scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)
                    roster = _mcp_roster_payload(mcp_registry)
                    _persist_mcp_status(roster)
                    if mcp_status_sink is not None:
                        try:
                            mcp_status_sink(roster)
                        except Exception:
                            logger.exception("MCP status sink failed")

                mcp_registry.set_status_sink(_emit_mcp_status)
                _emit_mcp_status()
                warmup_task = mcp_registry.start_warmup(max_concurrency=6)
                await asyncio.wait(
                    {warmup_task},
                    timeout=_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS,
                )
        except Exception:
            logger.exception("Failed to configure user MCP servers; continuing without them")

        root_context = _merge_root_prompt_context(scope_context, extra_system_prompt_context)
        root_instructions = _compose_root_instructions_override(
            root_instructions_override,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            system_prompt_context=root_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            replace_scan_prompt=replace_root_scan_prompt,
            root_finish_tool=root_finish_tool.name,
        )

        root_agent = build_strix_agent(
            name="Root Agent",
            skills=skills,
            is_root=True,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=root_context,
            instructions_override=root_instructions,
            run_rules=run_rules,
            barred_skills=barred_skills,
            supports_images=supports_images,
            finish_tool=root_finish_tool,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
        )
        # Before the root is registered, so a run refused here can start again in the same folder.
        check_rules(root_id, root_agent, run_rules)

        if not is_resume:
            await coordinator.register(
                root_id,
                "Root Agent",
                parent_id=None,
                task=root_task,
                skills=skills,
            )

        child_agent_builder = make_child_factory(
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=scope_context,
            supports_images=supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            tier_runs=tier_runs,
            run_rules=run_rules,
            barred_skills=barred_skills,
        )

        async def spawn_child_agent(**kwargs: Any) -> dict[str, Any]:
            return await start_child_agent(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                run_config_for=run_config_for,
                max_turns=max_turns,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
                **kwargs,
            )

        context: dict[str, Any] = {
            "coordinator": coordinator,
            "sandbox_session": bundle["session"],
            "caido_client": bundle["caido_client"],
            "mcp_registry": mcp_registry,
            "agent_id": root_id,
            "parent_id": None,
            "interactive": interactive,
            "spawn_child_agent": spawn_child_agent,
            "scan_targets": build_scan_targets(scan_config),
            "scan_web_targets": build_web_scan_targets(scan_config),
            "max_context_images": settings.runtime.max_context_images,
            "supports_images": supports_images,
            TIER_IMAGES_KEY: tier_images(tier_runs, supports_images),
            TIER_MODELS_KEY: tier_models_live(tier_runs),
            "coverage_tools": coverage_tools,
            "resumed": is_resume,
            SUBAGENT_TURN_LIMITS_KEY: dict(subagent_turn_limits or {}),
            # Lets a paused-for-approval wait (strix.core.execution) ping the same
            # progress channel _run_coverage_on_exit already uses, so the host's
            # stall/keepalive watchdog sees a legitimate human wait as progress,
            # not a hang. None when the caller gave no status_sink (plain CLI use).
            "status_sink": status_sink,
            INTERCEPTION_RULES_KEY: list(interception_rules or ()),
            "interception_deny_first": interception_deny_first,
            APPROVAL_GATEWAY_KEY: approval_gateway,
            ASK_TIMEOUT_SECONDS_KEY: ask_timeout_seconds,
            ASK_DEADLINE_AT_KEY: ask_deadline_at,
            ELAPSED_BUDGET_KEY: elapsed_budget_from(scan_config),
            # Recon's host proof object; the browser proof tools refuse without it.
            BROWSER_XSS_PROOF_KEY: browser_xss_proof,
            # Recon's host client-trust executor; prove_client_trust refuses without it.
            CLIENT_TRUST_PROOF_KEY: client_trust_proof,
            # Recon's host login; request_host_relogin refuses without it.
            HOST_RELOGIN_KEY: host_relogin,
            # Recon's check before a subagent may finish; agent_finish refuses while it objects.
            FINISH_PRECHECK_KEY: finish_precheck,
            STOP_DESCENDANTS_ONLY_KEY: stop_descendants_only,
            RUN_RULES_KEY: run_rules,
            BARRED_SKILLS_KEY: barred_skills,
        }

        root_session = open_agent_session(root_id, agents_db)
        sessions_to_close.append(root_session)
        await coordinator.attach_runtime(root_id, session=root_session)

        if is_resume:
            resume_instruction = str(scan_config.get("resume_instruction") or "").strip()
            child_instruction = str(scan_config.get("resume_child_instruction") or "").strip()
            if resume_instruction:
                await coordinator.queue_resume_instruction(root_id, resume_instruction)
            async with coordinator._lock:
                expected_root_status = coordinator.statuses.get(root_id)
                root_has_pending = coordinator.pending_counts.get(root_id, 0) > 0 or bool(
                    coordinator.runtimes[root_id].mailbox
                )
                root_has_user_message = any(
                    message.get("from") == "user"
                    for message in coordinator.runtimes[root_id].mailbox
                )
                child_ids = [
                    aid
                    for aid, status in coordinator.statuses.items()
                    if coordinator.parent_of.get(aid) is not None
                    and (interactive or status in {"running", "waiting", "budget_paused"})
                ]
                child_user_messages = [
                    aid
                    for aid in child_ids
                    if any(
                        message.get("from") == "user"
                        for message in coordinator.runtimes[aid].mailbox
                    )
                ]
            gated_root = (
                interactive
                and expected_root_status in {"failed", "crashed", "stopped"}
                and not resume_instruction
                and not root_has_user_message
            )
            root_pending = 0
            if not gated_root:
                if root_has_pending and (
                    expected_root_status == "waiting" or resume_instruction or root_has_user_message
                ):
                    await coordinator.prepare_root_resume(root_id, expected_root_status, run=True)
                    async with coordinator._lock:
                        expected_root_status = coordinator.statuses.get(root_id)
                root_pending, _ = await coordinator.consume_pending(root_id, strict=True)
            for child_id in child_ids:
                child_session = open_agent_session(child_id, agents_db)
                sessions_to_close.append(child_session)
                await coordinator.attach_runtime(child_id, session=child_session)
                if interactive and (
                    child_instruction or coordinator.pending_counts.get(child_id, 0) > 0
                ):
                    await coordinator.prepare_child_resume(child_id)
                await coordinator.consume_pending(child_id, strict=True)
                if child_instruction:
                    await _stage_resume_instruction(child_session, child_instruction)
            if resume_instruction or root_pending:
                await coordinator.reset_recovery(root_id)
                await coordinator.reset_idle_resumes(root_id)
            if (
                interactive
                and (resume_instruction or root_has_user_message or child_user_messages)
                and coordinator.budget_paused
                and not coordinator.operator_paused
                and budget_policy != "pause"
            ):
                exclude = (
                    root_id
                    if resume_instruction or root_has_user_message
                    else child_user_messages[0]
                )
                await coordinator.resume_from_budget_pause(exclude=exclude)
                for child_id in child_user_messages:
                    await coordinator.prepare_child_resume(child_id)
                async with coordinator._lock:
                    expected_root_status = coordinator.statuses.get(root_id)
            await coordinator.prepare_root_resume(
                root_id,
                expected_root_status,
                run=bool(not interactive or resume_instruction or root_pending),
            )
            resume_ready = True
            await respawn_subagents(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                parent_ctx=context,
                root_id=root_id,
                resume_instruction="",
                run_config_for=run_config_for,
                event_sink=event_sink,
                hooks=hooks,
            )

        initial_input: Any = [] if is_resume else root_task

        async with coordinator._lock:
            root_status = coordinator.statuses.get(root_id)

        set_scan_phase("agent_loop")
        result = await _run_root_until_fatal(
            coordinator,
            run_agent_loop(
                agent=root_agent,
                initial_input=initial_input,
                run_config=run_config,
                context=context,
                max_turns=max_turns,
                coordinator=coordinator,
                agent_id=root_id,
                interactive=interactive,
                session=root_session,
                start_parked=bool(interactive and is_resume and root_status != "running"),
                event_sink=event_sink,
                hooks=hooks,
            ),
            root_id,
        )
        await coordinator.cancel_descendants(root_id)
        if coordinator.fatal_error is not None:
            raise coordinator.fatal_error  # noqa: TRY301
        if not interactive and result is not None:
            final = getattr(result, "final_output", None)
            # Lifecycle tools mark the root completed.
            async with coordinator._lock:
                root_completed = coordinator.statuses.get(root_id) == "completed"
            if not root_completed:
                logger.error(
                    "Scan %s ended without calling finish_scan. The agent "
                    "emitted a text-only turn instead of a lifecycle tool call, "
                    "so no executive report was written. output_len=%d",
                    scan_id,
                    len(str(final or "")),
                )
        return result  # noqa: TRY300
    except BudgetExceededError as exc:
        with _record_scan_exit():
            if exc is pre_agent_error:
                scan_abnormal = True
                raise
            logger.info("Scan %s stopped: %s", scan_id, exc)
            _note_exit_reason(_budget_stop_exit_reason(coordinator))
            if root_id is not None:
                with contextlib.suppress(Exception):
                    await coordinator.set_status(root_id, "stopped")
        return None
    except RateLimitError as exc:
        with _record_scan_exit():
            if exc is pre_agent_error:
                scan_abnormal = True
                raise
            logger.warning(
                "Scan %s stopped: persistent rate limit from the LLM provider (%s). "
                "Resume with 'recon --resume %s' once the limit clears.",
                scan_id,
                exc,
                scan_id,
            )
            _note_exit_reason("rate_limited")
            if root_id is not None:
                with contextlib.suppress(Exception):
                    await coordinator.set_status(root_id, "stopped")
        return None
    except (asyncio.CancelledError, KeyboardInterrupt):
        with _record_scan_exit():
            logger.info("Scan %s interrupted by the user", scan_id)
            scan_cancelled = True
            scan_abnormal = True
            if root_id is not None:
                with contextlib.suppress(Exception):
                    await coordinator.set_status(root_id, "running")
            raise
    except BaseException as exc:
        with _record_scan_exit():
            audit_failed = isinstance(exc, AuditUnavailableError)
            logger.exception("Strix scan %s failed", scan_id)
            scan_abnormal = True
            if root_id is not None and exc is not pre_agent_error:
                with contextlib.suppress(Exception):
                    await coordinator.set_status(root_id, "failed")
            if audit_failed:
                report_state = get_global_report_state()
                if report_state is not None:
                    with contextlib.suppress(Exception):
                        report_state.record_audit_failure()
            if exc is pre_agent_error:
                raise  # the caller's own error: its type and details are what it acts on
            # Scrub before the exception leaves the engine for the Temporal activity
            # and control plane; drop the cause chain so no raw text rides along.
            raise _sanitized_failure(exc) from None
    finally:
        # One guarded teardown boundary, taken on every exit path. Each step runs to completion
        # even when the operator cancels this scan or a step is interrupted: the snapshot hook
        # and the sandbox release are the engine's last chance to keep an attempt's evidence.
        # An exception the scan body itself is unwinding (most importantly
        # AuditUnavailableError) stays primary; a teardown-originated one is raised at the end,
        # once every step has settled.
        primary_exc: BaseException | None = scan_exc
        # Teardown's own trouble, tracked apart from the scan body's: a step that failed or was
        # abandoned may still be working inside the sandbox, which decides whether this
        # teardown may still start the coverage worker's probes.
        teardown_failed = False

        def _record_teardown_exception(exc: BaseException) -> None:
            nonlocal primary_exc, scan_abnormal, scan_cancelled, teardown_failed
            logger.warning("Teardown of scan %s did not complete cleanly", scan_id, exc_info=exc)
            if primary_exc is None:
                primary_exc = exc
            # An interrupted teardown leaves nothing owning the sandbox, so release it below.
            scan_abnormal = True
            teardown_failed = True
            if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)):
                scan_cancelled = True

        async def _settled(awaitable: Awaitable[Any]) -> tuple[Any, BaseException | None]:
            # asyncio rethrows KeyboardInterrupt and SystemExit out of a task into the event
            # loop before the waiter resumes, so catch everything inside the task and hand it
            # back as a value, as _run_root_until_fatal does for the root agent loop.
            try:
                return await awaitable, None
            except BaseException as exc:  # noqa: BLE001 - recorded once teardown settles
                return None, exc

        async def _guarded_await(
            awaitable: Awaitable[Any],
            *,
            suppress_exceptions: bool = False,
            bounded: bool = True,
        ) -> Any:
            """Run one teardown step, then record how it ended.

            ``bounded`` steps run before the evidence snapshot, so one that never settles is
            abandoned at its deadline rather than allowed to cost the snapshot. The sandbox
            release and the heartbeat stop pass ``bounded=False``: nothing is left for a
            deadline to protect there, and walking away from a half-finished container delete
            while the reaper is free to recreate the sandbox is worse than waiting for it.
            """
            loop = asyncio.get_running_loop()
            ends_at = loop.time() + _TEARDOWN_STEP_DEADLINE_S if bounded else None
            task = asyncio.ensure_future(_settled(awaitable))
            while not task.done():
                remaining = None
                if ends_at is not None:
                    remaining = ends_at - loop.time()
                    if remaining <= 0:
                        break
                try:
                    # asyncio.wait, not shield: cancelling this scan leaves the step running,
                    # so the interruption is recorded and the step still gets its deadline.
                    await asyncio.wait({task}, timeout=remaining)
                except (asyncio.CancelledError, KeyboardInterrupt) as exc:
                    _record_teardown_exception(exc)
                except BaseException as exc:  # noqa: BLE001 - asyncio.wait raises nothing else
                    _record_teardown_exception(exc)
                    break
            if not task.done():
                task.cancel()
                try:
                    await asyncio.wait({task}, timeout=_TEARDOWN_ABANDON_GRACE_S)
                except BaseException as exc:  # noqa: BLE001 - interrupted while it settles
                    _record_teardown_exception(exc)
                # Recorded even for a step whose ordinary failures are best-effort: one that
                # will not settle may still be working inside the sandbox, so the phase fails
                # and the sandbox is released instead of being handed to the next phase.
                _record_teardown_exception(
                    TimeoutError(
                        f"teardown step did not finish within {_TEARDOWN_STEP_DEADLINE_S:.0f}s"
                    )
                )
                return None
            try:
                value, failure = task.result()
            except BaseException as exc:  # noqa: BLE001 - the step cancelled its own task
                _record_teardown_exception(exc)
                return None
            if failure is None:
                return value
            if not (suppress_exceptions and isinstance(failure, Exception)):
                _record_teardown_exception(failure)
            return None

        def _guarded_call(call: Callable[..., Any], *, suppress_exceptions: bool = True) -> Any:
            try:
                return call()
            except Exception as exc:  # noqa: BLE001 - recorded or suppressed, never raised here
                # Session-close, audit-recording and telemetry callbacks were historically
                # best-effort. Preserve that contract; the snapshot hook is not one of them.
                if not suppress_exceptions:
                    _record_teardown_exception(exc)
                return None
            except BaseException as exc:  # noqa: BLE001 - cancellation/interrupt
                _record_teardown_exception(exc)
                return None

        async def _guarded_coverage(awaitable: Awaitable[Any]) -> Any:
            """Coverage is the one step the operator can cut short.

            It is awaited unshielded, so cancelling the scan stops the worker's probes instead
            of waiting out their deadline. Teardown then runs on to the snapshot and release.
            """
            try:
                return await awaitable
            except BaseException as exc:  # noqa: BLE001 - re-raised after teardown
                _record_teardown_exception(exc)
                return None

        configure_spill_writer(None)
        # Settle descendants before closing sessions: on a clean finish a child
        # can still be mid-turn, and closing its session underneath it crashes it.
        if root_id is not None:
            await _guarded_await(coordinator.cancel_descendants(root_id), suppress_exceptions=True)
        for s in sessions_to_close:
            # Bound in the lambda, so a session object without close() is the guarded call's
            # problem and not this loop's: the runner tolerates a stub session.
            _guarded_call(lambda s=s: s.close())
        if audit_failed:
            report_state = get_global_report_state()
            if report_state is not None:
                _guarded_call(report_state.record_audit_failure)
        if mcp_registry is not None:
            await _guarded_await(mcp_registry.close(), suppress_exceptions=True)
        # A list without agents would make the next start look like a resume, and that one fails.
        if coordinator.statuses:
            await _guarded_await(coordinator._maybe_snapshot(), suppress_exceptions=True)
        # Recon: capture the gateway's observed traffic and run the engine's
        # deterministic coverage worker while the sandbox session + gateway
        # client are still live in the session cache — they exec through the
        # gateway and write their revision-bound results to the run dir for the
        # engine to fold onto the coverage ledger after this returns. This must
        # precede the release below, which evicts the session they need. Skipped on
        # an interrupt — a cancelled scan is being torn down, not finished, and the
        # worker's probe budget could run long. Gated by the flag the Recon
        # entrypoint sets on its final phase; a no-op for run_strix_scan.
        if (
            (audit_failed or (run_coverage_worker_on_exit and is_resume))
            and scan_abnormal
            and not scan_cancelled
        ):
            await _guarded_coverage(
                _capture_gateway_coverage(scan_id, run_dir, failed_attempt=True)
            )
        # A refused start sends nothing further, the coverage probes included. Nor does a
        # teardown that has already gone wrong: an abandoned step may still be acting inside
        # the sandbox, and the worker's traffic would mix into this attempt's evidence.
        if (
            run_coverage_worker_on_exit
            and not scan_cancelled
            and not teardown_failed
            and not audit_failed
            and pre_agent_error is None
            and resume_ready
            and not coordinator.operator_paused
            and not (is_resume and scan_abnormal)
        ):

            async def _coverage_with_deadline() -> None:
                try:
                    await asyncio.wait_for(
                        _run_coverage_on_exit(
                            scan_id,
                            run_dir,
                            scan_config,
                            coverage_context,
                            report,
                            browser_xss_proof,
                            is_current,
                        ),
                        timeout=_COVERAGE_DEADLINE_S,
                    )
                except TimeoutError:
                    logger.exception(
                        "coverage on exit exceeded its %.0fs deadline for scan %s; "
                        "abandoning it and tearing down (the engine records the "
                        "missing/partial coverage)",
                        _COVERAGE_DEADLINE_S,
                        scan_id,
                    )

            await _guarded_coverage(_coverage_with_deadline())

        # The snapshot hook reads the live capture client's verified role stamps, so it runs
        # while the session cache still holds that client and before the release below evicts
        # it. A pending cancellation cannot skip it, and a failing hook cannot skip the
        # release: the failure is recorded and raised after teardown instead, because by then
        # the sandbox it would have snapshotted is gone and the caller must not see success.
        if post_scan is not None:
            _guarded_call(post_scan, suppress_exceptions=False)

        released = False

        async def _release_sandbox() -> None:
            """Drop this scan's sandbox from the session cache - or, if ``is_current`` says this
            attempt no longer may, leave it for whichever attempt actually owns it. Runs at most
            once. session_manager.cleanup makes this decision itself, under its own per-scan
            lock, including stopping the sandbox's own one heartbeat when it proceeds - the only
            place that heartbeat is ever stopped (recon#4803): attempts never start or stop it
            directly, so a stale attempt can never silently take the live one down with it.

            When ``session_managed`` is false (every existing test fixture that replaces
            session_manager.cleanup with a stand-in never touching a real heartbeat), also stops
            this run's own LOCAL heartbeat reference directly, unconditionally - nothing else in
            the process could possibly be contending for it. A session-managed heartbeat is
            NEVER stopped directly here, even when cleanup's own return looks like success: two
            attempts tearing down concurrently can each see "nothing cached" and each read that
            as success, racing the first attempt's own still-running container delete. Only
            cleanup's own internal stop, which runs after that delete settles, may ever touch a
            session-managed heartbeat.
            """
            nonlocal released
            if released:
                return
            released = True
            logger.info("Tearing down sandbox session for scan %s", scan_id)
            cleaned_up = await _guarded_await(
                _cleanup_after_audit_failure(scan_id, is_current=is_current)
                if audit_failed
                else session_manager.cleanup(scan_id, is_current=is_current),
                bounded=False,
            )
            if not session_managed and cleaned_up is not False:
                await _guarded_await(heartbeat.stop(), bounded=False)

        # Report artifacts first: they need nothing from the sandbox, and writing them before
        # the release keeps the release and the heartbeat as the last decisions teardown makes.
        if not scan_cancelled:
            _guarded_call(_save_stop_artifacts)
        # An abnormal phase releases the sandbox even when the caller asked to retain it: the
        # failed attempt's sandbox would otherwise stay cached for a retry in this worker that
        # never goes near the reaper, with its heartbeat already gone. scan_abnormal is read
        # here rather than earlier, so a step interrupted anywhere above still releases it.
        if cleanup_on_exit or scan_abnormal:
            await _release_sandbox()
        else:
            # Retaining the sandbox for a later phase: guarded exactly like installing the
            # callback was - a stale attempt's own retain-without-release must not clear the
            # real owner's liveness callback on the one heartbeat they share. Routed through the
            # same teardown guard as every other step here, so a cancellation while this await is
            # still contending for the lock still reaches teardown_logging and the
            # scan_abnormal/not-released fallback release below, instead of skipping them.
            await _guarded_await(
                session_manager.set_heartbeat_alive(
                    scan_id, heartbeat, None, is_current=is_current
                ),
                bounded=False,
            )
        logger.info("Strix scan %s done", scan_id)
        _guarded_call(teardown_logging)
        if scan_abnormal and not released:
            # Only the two callbacks above can get here: one of them was interrupted after the
            # decision, and a failed phase's sandbox must not stay cached for a retry.
            await _release_sandbox()

        # The scan body's own exception is already unwinding and stays primary. A
        # teardown-originated one is raised here instead, scrubbed like a scan failure when it
        # is an ordinary exception, because it crosses into the Temporal activity too.
        if scan_exc is None and primary_exc is not None:
            if isinstance(primary_exc, Exception):
                raise _sanitized_failure(primary_exc) from None
            raise primary_exc


def _ensure_engine_on_path() -> None:
    """Best-effort add the ``engine/`` dir to sys.path so ``recon_engine`` imports.

    The Recon venv normally has it on sys.path already; this is a safety net for
    hosts that import this module from an unusual CWD. Mirrors the helper in
    ``strix.tools.ledger.tools``.
    """
    import sys

    here = Path(__file__).resolve()
    # engine/ is the ancestor above third_party/strix/strix/core/runner.py.
    engine_dir = here.parents[4]
    if engine_dir.name == "engine" and str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))


def _primary_web_target_url(scan_config: dict[str, Any]) -> str:
    """The first authorized web-application target URL in ``scan_config``, or ``""``.

    The coverage worker uses observed gateway traffic to find the target base and
    falls back to this declared origin when the agent never exercised the target
    (e.g. an exhausted budget). Mirrors the ``web_application`` -> ``target_url``
    mapping in :func:`strix.core.inputs.build_scope_context`.
    """
    for target in scan_config.get("targets") or []:
        if not isinstance(target, dict) or target.get("type") != "web_application":
            continue
        details = target.get("details") or {}
        url = str(details.get("target_url") or "").strip()
        if url:
            return url
    return ""


# How often the coverage phase reports progress to the status sink. The engine's
# activity heartbeat ticker has a no-progress stall watchdog (default 600s) that
# stops heartbeating so Temporal retries a hung agent; the deterministic coverage
# worker can legitimately probe a large surface for longer than that AFTER the
# agent loop has ended (so no agent events arrive). A steady progress ping keeps
# a healthy coverage run from being mistaken for a hang. Well under any sane stall.
_COVERAGE_PROGRESS_INTERVAL_S = 60.0

# Hard upper bound on the whole coverage-on-exit phase. The progress ping above
# keeps the stall watchdog quiet while coverage runs, which is correct for a
# healthy run but would also hide a genuinely hung step forever — so the phase is
# wrapped in this deadline. It is generous headroom over the worker's own probe
# budget (worker _TOTAL_BUDGET_SECONDS is 1200s); past it, coverage is abandoned
# and the sandbox is torn down, so the engine completes the run (its finalizer
# records the missing/partial coverage) instead of the activity hanging.
_COVERAGE_DEADLINE_S = 1800.0

# Bound on each teardown step that runs before the evidence snapshot. Those steps are waited on
# even while this scan is being cancelled, so an interrupt cannot cost the snapshot; the deadline
# is what stops one that never settles (a child that ignores cancellation, a stuck MCP server)
# from holding the scan open instead. Generous: a child mid-turn settles in seconds. Past it the
# step is cancelled, the phase is marked abnormal because the step may still be using the
# sandbox, and teardown goes on to the snapshot and the release.
_TEARDOWN_STEP_DEADLINE_S = 300.0
_TEARDOWN_ABANDON_GRACE_S = 5.0


async def _capture_gateway_coverage(
    scan_id: str, run_dir: Path, *, failed_attempt: bool = False
) -> None:
    try:
        _ensure_engine_on_path()
        from recon_engine.backends.gateway_capture_client import persist_gateway_coverage

        if failed_attempt:
            run_dir = run_dir / "failed-attempt-traffic" / uuid.uuid4().hex
            run_dir.mkdir(parents=True, exist_ok=True)
        await persist_gateway_coverage(scan_id, run_dir)
    except Exception:
        logger.exception("gateway traffic capture failed for scan %s", scan_id)


async def _run_coverage_on_exit(
    scan_id: str,
    run_dir: Path,
    scan_config: dict[str, Any],
    coverage_context: Any,
    report: Callable[[str], None],
    browser_xss_proof: Any = None,
    is_current: Callable[[], bool] | None = None,
) -> None:
    """Capture gateway coverage, then run the engine's deterministic coverage worker.

    Both steps run before sandbox teardown while the sandbox session and gateway
    client are still live in ``session_manager._SESSION_CACHE`` — the Recon
    entrypoint asks for this on its final/monolithic phase, right before this
    runner evicts the session. Order matters: persisting the gateway's observed
    traffic first writes ``gateway_endpoints.json``, which the authz worker reads
    to find the exercised origin and GraphQL endpoint (and which the engine folds
    into api-surface coverage); without it the worker falls back to the declared
    target and loses observed-traffic evidence.

    Both live in the Recon engine, which this package does not hard-depend on, so
    they are imported lazily. Everything is best-effort: a missing ``recon_engine``
    or a step failure is logged and never masks the scan's own outcome — the worker
    writes a revision-bound failure envelope the engine reads back.

    ``report`` is pinged on a timer throughout so the engine's heartbeat stall
    watchdog does not kill a healthy but long coverage run (no agent events arrive
    once the agent loop has ended).

    ``browser_xss_proof`` is the SAME host object (if any) already driving the
    agent's own ``prepare_browser_xss_proof``/``observe_browser_xss_proof`` tools
    (see ``_run_scan``'s own parameter of that name). Handed through unchanged so
    the worker's own XSS coverage executor can run the identical browser witness
    the agent uses, under the same per-attempt authority it was already built
    with — never a second instance, and never anything that outlives this call.

    ``is_current`` is the SAME closure (if any) already guarding
    ``session_manager.create_or_reuse``/``cleanup`` for this attempt (see
    ``_run_scan``'s own parameter of that name, recon#4803). Handed through unchanged, never
    rebuilt: the worker's own XSS gate asks it itself, right before pairing the credential-bearing
    ``browser_proof_host`` with a gateway reader a genuinely concurrent retry's bring-up could have
    replaced underneath it.
    """
    try:
        _ensure_engine_on_path()
        from recon_engine.coverage_worker import run_authz_worker
    except Exception:  # noqa: BLE001 - any import failure degrades to a plain scan
        logger.warning(
            "coverage on exit requested but recon_engine is not importable; "
            "skipping (install the engine or run via run_strix_scan for a plain scan)",
            exc_info=True,
        )
        return

    async def _progress_pump() -> None:
        while True:
            await asyncio.sleep(_COVERAGE_PROGRESS_INTERVAL_S)
            with contextlib.suppress(Exception):
                report("coverage worker running")

    report("coverage: capturing gateway traffic")
    pump = asyncio.create_task(_progress_pump())
    try:
        # Observed-traffic coverage first: the worker and the engine both read it.
        await _capture_gateway_coverage(scan_id, run_dir)
        target_url = _primary_web_target_url(scan_config)
        # ``browser_proof_host``/``is_current`` are both new; an engine pinned before either lands
        # has no such parameter. Each is passed only when the engine's own signature already names
        # it, so a strix merge that outruns the engine's matching pin bump still runs the worker's
        # every OTHER case, instead of the whole call raising TypeError and the worker silently not
        # running at all.
        _authz_kwargs: dict[str, Any] = {
            "target_url": target_url,
            "coverage_context": coverage_context,
        }
        _authz_params = inspect.signature(run_authz_worker).parameters
        if "browser_proof_host" in _authz_params:
            _authz_kwargs["browser_proof_host"] = browser_xss_proof
        if "is_current" in _authz_params:
            _authz_kwargs["is_current"] = is_current
        try:
            await run_authz_worker(scan_id, run_dir, **_authz_kwargs)
        except Exception:
            logger.exception("coverage worker on exit failed (non-fatal)")
    finally:
        pump.cancel()
        with contextlib.suppress(BaseException):
            await pump


async def run_strix_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    subagent_turn_limits: Mapping[str, int] | None = None,
    interception_rules: Sequence[InterceptionRule] | None = None,
    interception_deny_first: bool = False,
    approval_gateway: ApprovalGateway | None = None,
    ask_timeout_seconds: float | None = None,
    ask_deadline_at: float | None = None,
) -> RunResultBase | None:
    """Run or resume one Strix scan against a sandbox.

    Parameters are documented on :func:`_run_scan`.
    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`strix.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.strix/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    """
    return await _run_scan(
        scan_config=scan_config,
        scan_id=scan_id,
        image=image,
        local_sources=local_sources,
        extra_files=extra_files,
        coordinator=coordinator,
        interactive=interactive,
        max_turns=max_turns,
        max_budget_usd=max_budget_usd,
        budget_policy=budget_policy,
        model=model,
        cleanup_on_exit=cleanup_on_exit,
        event_sink=event_sink,
        root_instructions_override=root_instructions_override,
        replace_root_scan_prompt=replace_root_scan_prompt,
        extra_system_prompt_context=extra_system_prompt_context,
        status_sink=status_sink,
        mcp_connection_requests=mcp_connection_requests,
        mcp_status_sink=mcp_status_sink,
        root_finish_tool=root_finish_tool,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
        subagent_turn_limits=subagent_turn_limits,
        interception_rules=interception_rules,
        interception_deny_first=interception_deny_first,
        approval_gateway=approval_gateway,
        ask_timeout_seconds=ask_timeout_seconds,
        ask_deadline_at=ask_deadline_at,
    )


async def run_recon_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = True,
    subagent_turn_limits: Mapping[str, int] | None = None,
    gateway_spec_path: str = "",
    gateway_spec_json: str = "",
    gateway_target_ports: tuple[int, ...] = (),
    engagement_id: str = "",
    heartbeat_alive: Callable[[], bool] | None = None,
    coverage_context: Any = None,
    run_coverage_worker_on_exit: bool = False,
    interception_rules: Sequence[InterceptionRule] | None = None,
    interception_deny_first: bool = False,
    approval_gateway: ApprovalGateway | None = None,
    ask_timeout_seconds: float | None = None,
    ask_deadline_at: float | None = None,
    pre_agent: PreAgentHook | None = None,
    post_scan: PostScanHook | None = None,
    browser_xss_proof: Any = None,
    client_trust_proof: Any = None,
    host_relogin: Any = None,
    tier_models: TierModels | None = None,
    finish_precheck: Callable[[str], Awaitable[str | None]] | None = None,
    stop_descendants_only: bool = False,
    is_current: Callable[[], bool] | None = None,
) -> RunResultBase | None:
    """Recon's scan entrypoint: :func:`run_strix_scan` plus trusted egress + coverage.

    Accepts every :func:`run_strix_scan` parameter (same contract) and, on top:

    ``gateway_spec_path`` / ``gateway_spec_json`` carry the engagement's
    rules-of-engagement egress policy to the sandbox. Exactly one may be set
    (path for the docker-contained backend's mounted spec, JSON for the k8s
    sibling-gateway Pod). ``engagement_id`` is the owning engagement; the contained docker
    backend uses it, with ``scan_id``, to reap that engagement's orphaned boundary on retry.
    ``gateway_target_ports`` pins the non-standard target
    port(s) the gateway allows. These are forwarded unchanged to
    :func:`strix.runtime.session_manager.create_or_reuse`, which validates them
    fail-closed; an empty policy leaves the sandbox exactly as a plain scan.

    ``coverage_context`` is the engine's per-run coverage-ledger handle. It is
    not consumed inside the scan loop; it is handed to the on-exit coverage
    worker so the worker reads the exact pinned revision and the declared
    GraphQL endpoint from it.

    ``run_coverage_worker_on_exit`` asks this runner to invoke the engine's
    deterministic coverage/authz worker once, before sandbox teardown, while the
    sandbox session and gateway client are still live. The engine sets it on a
    monolithic run and on the final phase of a phased run (aligned with
    ``cleanup_on_exit``); on earlier phases it is ``False`` so the shared sandbox
    survives. The worker writes its results to the run dir for the engine to
    fold onto the coverage ledger after this returns.
    ``interception_rules`` / ``approval_gateway`` / ``ask_timeout_seconds`` are
    documented on :func:`_run_scan`; Recon compiles the rules from the
    engagement's signed RoE and clamps the timeout to its remaining elapsed
    budget before calling in.

    ``pre_agent`` is awaited once the sandbox is ready and before any model turn, with the sandbox
    session and whether this sandbox is new to the hook. Text it returns joins the root's
    instructions. An exception ends the run, unchanged, with no model turn and no coverage worker.
    The hook must redact its own error.
    ``post_scan`` runs after optional coverage and immediately before sandbox cleanup, including
    cancellation and failure paths. It is synchronous so cancellation cannot interrupt it.
    ``browser_xss_proof`` is the host object behind ``prepare_browser_xss_proof`` and
    ``observe_browser_xss_proof``. It holds every nonce and runs the render observer; ``None``
    leaves both tools refusing.
    ``client_trust_proof`` is the host object behind ``prove_client_trust``. It derives the token,
    draws every control and sends every write; ``None`` leaves the tool refusing.
    ``host_relogin`` is the host object behind ``request_host_relogin``: it signs a signed-out role
    in again with the brokered credentials. ``None`` leaves the tool refusing.
    ``tier_models`` names the model (and optionally the reasoning effort) for each child tier
    under ``STRIX_CHILD_MODEL_TIER``. A tier it names no model for runs on the run-wide model,
    with a warning.
    ``finish_precheck`` is awaited with a subagent's id when it calls ``agent_finish``. Text it
    returns refuses the finish and is shown to the agent; ``None`` lets it finish. An exception
    refuses too. Unset, ``agent_finish`` is unchanged.
    ``stop_descendants_only`` makes ``stop_agent`` refuse a target that is not the caller's own
    descendant, so a specialist cannot end a sibling's or an ancestor's work.
    ``is_current`` is documented on :func:`_run_scan`: Recon passes a closure asking the control
    plane's lease authority whether this attempt's own identity is still current, so a
    destructive or state-changing decision about a session a genuinely concurrent attempt might
    still own is never made on timing alone.

    Unlike :func:`run_strix_scan`, it refuses a ``scan_config`` without ``run_rules`` or
    ``barred_skills``: a Recon run always has both, so one that names neither has lost them.
    """
    if run_rules_from(scan_config) is None:
        raise RunRulesError("Recon named no signed rules for this run, so no agent was started.")
    if barred_skills_from(scan_config) is None:
        raise RunRulesError("Recon named no barred skills for this run, so no agent was started.")
    return await _run_scan(
        scan_config=scan_config,
        scan_id=scan_id,
        image=image,
        local_sources=local_sources,
        extra_files=extra_files,
        coordinator=coordinator,
        interactive=interactive,
        max_turns=max_turns,
        max_budget_usd=max_budget_usd,
        budget_policy=budget_policy,
        model=model,
        cleanup_on_exit=cleanup_on_exit,
        event_sink=event_sink,
        root_instructions_override=root_instructions_override,
        replace_root_scan_prompt=replace_root_scan_prompt,
        extra_system_prompt_context=extra_system_prompt_context,
        status_sink=status_sink,
        mcp_connection_requests=mcp_connection_requests,
        mcp_status_sink=mcp_status_sink,
        root_finish_tool=root_finish_tool,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
        subagent_turn_limits=subagent_turn_limits,
        gateway_spec_path=gateway_spec_path,
        gateway_spec_json=gateway_spec_json,
        gateway_target_ports=gateway_target_ports,
        engagement_id=engagement_id,
        heartbeat_alive=heartbeat_alive,
        coverage_context=coverage_context,
        run_coverage_worker_on_exit=run_coverage_worker_on_exit,
        interception_rules=interception_rules,
        interception_deny_first=interception_deny_first,
        approval_gateway=approval_gateway,
        ask_timeout_seconds=ask_timeout_seconds,
        ask_deadline_at=ask_deadline_at,
        pre_agent=pre_agent,
        post_scan=post_scan,
        browser_xss_proof=browser_xss_proof,
        client_trust_proof=client_trust_proof,
        host_relogin=host_relogin,
        tier_models=tier_models,
        finish_precheck=finish_precheck,
        stop_descendants_only=stop_descendants_only,
        is_current=is_current,
    )
