# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""SDK-native state for Strix's addressable agent graph."""

from __future__ import annotations

import asyncio
import json
import logging
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from strix.core.sealed_state import binding_for, is_sealed, read_snapshot, seal_bytes
from strix.core.sessions import _PooledConnectionSession, session_write_lock
from strix.llm import redaction, turn_retry


if TYPE_CHECKING:
    from collections.abc import Callable

    from agents.items import TResponseInputItem
    from agents.memory import Session

    from strix.core.sealed_state import StateSealer


logger = logging.getLogger(__name__)

Status = Literal["running", "waiting", "completed", "stopped", "crashed", "failed", "budget_paused"]

BudgetPolicy = Literal["stop", "pause"]

TERMINAL_STATUSES: frozenset[str] = frozenset({"completed", "stopped", "crashed", "failed"})

# Agents that still have work to do or to wake up for. A parked agent is mid-task:
# a scan is not finished while one exists, and it can be stopped like any other.
ACTIVE_STATUSES: frozenset[str] = frozenset({"running", "waiting", "budget_paused"})

# Why an agent parked. The user can message any agent, so this - not the agent's
# position in the tree - decides whether waiting is bounded: only an agent waiting
# on other agents is re-checked on a timer.
WaitKind = Literal["user", "agents", "stalled"]


def _settled_event() -> asyncio.Event:
    """An Event that starts set: an agent with no cycle in flight yet has
    nothing unsettled to wait for."""
    event = asyncio.Event()
    event.set()
    return event


@dataclass(slots=True)
class AgentRuntime:
    session: Session | None = None
    task: asyncio.Task[Any] | None = None
    stream: Any | None = None
    interrupt_on_message: bool = False
    # Whether the agent's loop parks after a terminal state and can be woken by a
    # later message. A non-interactive loop returns instead, so once such an
    # agent is terminal nothing will ever read its mailbox again.
    resumable: bool = True
    guard_stopped_start: bool = False
    runtime_attached: bool = False
    stop_pending_count: int | None = None
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    mailbox: list[dict[str, Any]] = field(default_factory=list)
    user_wake_required: bool = False
    # Cleared by mark_turn_unsettled/attach_stream before each point in
    # execution.py that writes to this agent's session (a cycle starting,
    # the initial seed, a recovery nudge, a post-pause mailbox drain), set
    # by mark_turn_settled once a cycle truly ends and every write for it
    # (including a crash's salvage write) has landed. An interactive
    # agent's background task keeps running (it parks in wait_for_message)
    # after a stop, so the task finishing is not a usable "turn is over"
    # signal — this event is, for a non-interactive agent.
    turn_settled: asyncio.Event = field(default_factory=_settled_event)


class AgentCoordinator:
    """Single owner for graph state, SDK runtimes, messages, and resume snapshots."""

    def __init__(self) -> None:
        self.statuses: dict[str, Status] = {}
        self.parent_of: dict[str, str | None] = {}
        self.names: dict[str, str] = {}
        self.metadata: dict[str, dict[str, Any]] = {}
        self.pending_counts: dict[str, int] = {}
        self.errors: dict[str, str] = {}
        self.recovery_counts: dict[str, int] = {}
        self.turn_retries = turn_retry.RetryLedger()
        self.idle_resume_counts: dict[str, int] = {}
        self.wait_kinds: dict[str, WaitKind] = {}
        self.runtimes: dict[str, AgentRuntime] = {}
        self._parent_notified: set[str] = set()
        self._lock = asyncio.Lock()
        self._snapshot_path: Path | None = None
        self._snapshot_protected = False
        self._snapshot_sealer: StateSealer | None = None
        self._snapshot_run_id: str | None = None
        self._protected_inflight: set[str] = set()
        self.is_shutting_down = False
        self.root_finish_tool = "finish_scan"
        self._budget_stopped = False
        # Why the scan-wide stop was raised; the first reason wins. None until a stop.
        self._stop_reason: str | None = None
        self._reserve_stopped = False
        self._budget_paused = False
        self._operator_paused = False
        self._resume_epoch = 0
        self._budget_policy: BudgetPolicy = "stop"
        self._extend_budget: Callable[[], None] | None = None
        self._set_budget_limit: Callable[[float | None], None] | None = None

    def set_snapshot_path(self, path: Path) -> None:
        binding = binding_for(path)
        protected = binding is not None
        if path.exists():
            marked = is_sealed(path.read_bytes())
            if marked != protected:
                raise ValueError("snapshot protection does not match the configured sealer")
            if protected:
                read_snapshot(path)
        self._snapshot_sealer = binding[0] if binding else None
        self._snapshot_run_id = binding[1] if binding else None
        self._snapshot_protected = protected
        self._snapshot_path = path

    def mark_shutting_down(self) -> None:
        self.is_shutting_down = True

    @property
    def budget_stopped(self) -> bool:
        return self._budget_stopped

    @property
    def stop_reason(self) -> str | None:
        return self._stop_reason

    async def trigger_budget_stop(self, reason: str = "budget_exceeded") -> None:
        """Signal a scan-wide stop and wake every parked agent so it exits.

        ``reason`` is what the run's exit reason reports; the model-dollar budget keeps the
        default, and the first reason to land is kept so a later stop cannot relabel it.
        """
        async with self._lock:
            self._budget_stopped = True
            if self._stop_reason is None:
                self._stop_reason = reason
            for runtime in self.runtimes.values():
                runtime.wake.set()

    @property
    def reserve_stopped(self) -> bool:
        return self._reserve_stopped

    @property
    def budget_paused(self) -> bool:
        return self._budget_paused

    @property
    def operator_paused(self) -> bool:
        return self._operator_paused

    @property
    def resume_epoch(self) -> int:
        """Bumped by every ``resume_budget``; an agent parks against the value it read."""
        return self._resume_epoch

    @property
    def budget_policy(self) -> BudgetPolicy:
        return self._budget_policy

    def set_budget_policy(self, policy: BudgetPolicy) -> None:
        self._budget_policy = policy

    def set_budget_extender(self, extend: Callable[[], None]) -> None:
        self._extend_budget = extend

    def set_budget_limit_setter(self, setter: Callable[[float | None], None]) -> None:
        self._set_budget_limit = setter

    async def pause_for_budget(self, agent_id: str) -> None:
        async with self._lock:
            self._budget_paused = True
        await self.set_status(agent_id, "budget_paused")

    async def park_for_budget(self, agent_id: str) -> bool:
        """Park ``agent_id`` before an LLM call (pause policy).

        Only a ``running`` agent parks; returns False when it was stopped in the
        meantime, so the stop is not overwritten.
        """
        async with self._lock:
            if self.statuses.get(agent_id) != "running":
                return False
            self._set_status_locked(agent_id, "budget_paused")
        logger.info("agent.status %s=budget_paused", agent_id)
        await self._maybe_snapshot()
        return True

    async def pause_budget(self) -> None:
        """Operator pause: every agent parks before its next LLM call.

        Agents mid-call or mid-tool finish that step first, so their spend still
        lands; nothing is cancelled.
        """
        async with self._lock:
            self._budget_paused = True
            self._operator_paused = True
        logger.info("scan paused by the operator")
        await self._maybe_snapshot()

    async def resume_budget(self, *, max_budget_usd: float | None = None) -> list[str]:
        """Lift the pause and wake every parked agent; returns the woken agent ids.

        With ``max_budget_usd`` the scan's limit is replaced first (``None`` keeps
        the current one). Agents continue with the LLM call they parked on; no
        message is added to any session. An agent that parks again on its next
        call (the new limit is already spent) is not an error.
        """
        if max_budget_usd is not None and self._set_budget_limit is not None:
            self._set_budget_limit(max_budget_usd)
        async with self._lock:
            self._budget_paused = False
            self._operator_paused = False
            self._resume_epoch += 1
            woken = [aid for aid, status in self.statuses.items() if status == "budget_paused"]
            for aid in woken:
                self.runtimes.setdefault(aid, AgentRuntime()).wake.set()
        logger.info("scan resumed; woke %d parked agent(s)", len(woken))
        await self._maybe_snapshot()
        return woken

    async def wait_for_budget_resume(self, agent_id: str, *, parked_epoch: int) -> None:
        """Block until a resume newer than ``parked_epoch``, a scan-wide stop, or
        the agent itself being stopped while parked.

        ``parked_epoch`` is the ``resume_epoch`` the agent read when it decided to
        park, so a resume that lands between that decision and this wait is not
        missed. The switch back to ``running`` happens under the lock, so a stop
        can never be overwritten by it; on return the agent is ``running`` unless
        it was stopped.
        """
        while True:
            async with self._lock:
                runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
                if self._budget_stopped or self.statuses.get(agent_id) != "budget_paused":
                    return
                if self._resume_epoch != parked_epoch:
                    self._set_status_locked(agent_id, "running")
                    break
                wake = runtime.wake
                wake.clear()
            await wake.wait()
        logger.info("agent.status %s=running", agent_id)
        await self._maybe_snapshot()

    async def resume_from_budget_pause(self, *, exclude: str | None = None) -> None:
        """Legacy interactive resume: extend by the original budget and nudge agents."""
        async with self._lock:
            if not self._budget_paused:
                return
            self._budget_paused = False
            paused = [aid for aid, status in self.statuses.items() if status == "budget_paused"]
        if self._extend_budget is not None:
            self._extend_budget()
        for aid in paused:
            await self.set_status(aid, "waiting")
            if aid != exclude:
                await self.send(
                    aid,
                    {
                        "from": "system",
                        "type": "budget_extended",
                        "content": (
                            "[Budget] The user extended the scan budget \u2014 continue your "
                            "current task."
                        ),
                    },
                )

    async def reset_budget_stops(
        self,
        *,
        budget_stopped: bool,
        reserve_stopped: bool,
        budget_paused: bool = False,
    ) -> None:
        async with self._lock:
            self._budget_stopped = budget_stopped
            if not budget_stopped:
                self._stop_reason = None
            self._reserve_stopped = reserve_stopped
            if not budget_paused:
                self._budget_paused = self._operator_paused
                for aid, status in self.statuses.items():
                    if status == "budget_paused":
                        self.statuses[aid] = "waiting"
        await self._maybe_snapshot()

    async def claim_reserve_notification(self) -> str | None:
        async with self._lock:
            if self._reserve_stopped:
                return None
            self._reserve_stopped = True
            for runtime in self.runtimes.values():
                runtime.wake.set()
            return next((aid for aid, parent in self.parent_of.items() if parent is None), None)

    async def register(
        self,
        agent_id: str,
        name: str,
        parent_id: str | None,
        *,
        task: str | None = None,
        skills: list[str] | None = None,
        class_key: str | None = None,
    ) -> None:
        async with self._lock:
            self.statuses[agent_id] = "running"
            self.parent_of[agent_id] = parent_id
            self.names[agent_id] = name
            self.pending_counts.setdefault(agent_id, 0)
            self.metadata[agent_id] = {
                "task": task or "",
                "skills": list(skills or []),
            }
            if class_key:
                self.metadata[agent_id]["class_key"] = class_key
            self.runtimes.setdefault(agent_id, AgentRuntime())
        logger.info("agent.register %s (%s) parent=%s", agent_id, name, parent_id or "-")
        await self._maybe_snapshot()

    async def attach_runtime(
        self,
        agent_id: str,
        *,
        session: Session | None = None,
        task: asyncio.Task[Any] | None = None,
        interrupt_on_message: bool | None = None,
        resumable: bool | None = None,
        unsettled: bool = False,
        guard_stopped_start: bool = False,
    ) -> bool:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if guard_stopped_start and self.statuses.get(agent_id) == "stopped":
                runtime.resumable = False
                if session is not None:
                    runtime.session = session
                return False
            runtime.runtime_attached = True
            if unsettled:
                runtime.turn_settled.clear()
            if guard_stopped_start:
                runtime.guard_stopped_start = True
            if session is not None:
                runtime.session = session
            if task is not None:
                runtime.task = task
            if interrupt_on_message is not None:
                runtime.interrupt_on_message = interrupt_on_message
            if resumable is not None:
                runtime.resumable = resumable
            return True

    async def mark_running(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id in self.statuses:
                self._set_running_locked(agent_id)
        await self._maybe_snapshot()

    async def start_cycle(self, agent_id: str) -> bool:
        """Honor a stop before a newly attached child's first cycle."""
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            guarded = runtime.guard_stopped_start
            if guarded and self.statuses.get(agent_id) == "stopped":
                runtime.turn_settled.set()
                return False
            runtime.guard_stopped_start = False
            runtime.stop_pending_count = None
            if agent_id in self.statuses:
                self._set_running_locked(agent_id)
        await self._maybe_snapshot()
        return True

    async def resume_silent_user_wait(self, agent_id: str) -> bool:
        """Undo a park on the user, unless the agent's state has moved on since.

        Returns False without touching anything when the agent is no longer
        waiting on the user (a stop or a delivered message got there first).
        """
        async with self._lock:
            if self.statuses.get(agent_id) != "waiting" or self.wait_kinds.get(agent_id) != "user":
                return False
            self._set_running_locked(agent_id)
        await self._maybe_snapshot()
        return True

    def _set_running_locked(self, agent_id: str) -> None:
        self.statuses[agent_id] = "running"
        self.errors.pop(agent_id, None)
        self.wait_kinds.pop(agent_id, None)
        self.runtimes.setdefault(agent_id, AgentRuntime()).user_wake_required = False
        self._parent_notified.discard(agent_id)

    async def park_waiting(self, agent_id: str, *, wait_kind: WaitKind) -> None:
        """Park an agent, recording what it is waiting on so the driver can time it."""
        async with self._lock:
            if agent_id in self.statuses:
                self.wait_kinds[agent_id] = wait_kind
        await self.set_status(agent_id, "waiting")

    async def wait_kind_of(self, agent_id: str) -> WaitKind | None:
        async with self._lock:
            return self.wait_kinds.get(agent_id)

    async def record_recovery(self, agent_id: str) -> int:
        """Count a turn that ended without a lifecycle tool call; return the new total.

        Persisted so a resumed agent cannot earn a fresh nudge budget on every
        auto-resume and loop forever.
        """
        async with self._lock:
            count = self.recovery_counts.get(agent_id, 0) + 1
            self.recovery_counts[agent_id] = count
        await self._maybe_snapshot()
        return count

    async def reset_recovery(self, agent_id: str) -> None:
        """Clear the nudge budget after real progress (new message or a lifecycle tool)."""
        async with self._lock:
            if self.recovery_counts.pop(agent_id, None) is None:
                return
        await self._maybe_snapshot()

    async def record_idle_resume(self, agent_id: str) -> int:
        """Count an auto-resume that no message triggered; return the new total.

        An agent that parks again after every auto-resume would otherwise burn a
        model turn per timeout for the rest of the scan.
        """
        async with self._lock:
            count = self.idle_resume_counts.get(agent_id, 0) + 1
            self.idle_resume_counts[agent_id] = count
        await self._maybe_snapshot()
        return count

    async def reset_idle_resumes(self, agent_id: str) -> None:
        async with self._lock:
            if self.idle_resume_counts.pop(agent_id, None) is None:
                return
        await self._maybe_snapshot()

    async def set_status(
        self, agent_id: str, status: Status | str, *, error: str | None = None
    ) -> None:
        async with self._lock:
            if agent_id not in self.statuses:
                return
            self._set_status_locked(agent_id, status, error=error)
        logger.info("agent.status %s=%s", agent_id, status)
        await self._maybe_snapshot()

    def _set_status_locked(
        self, agent_id: str, status: Status | str, *, error: str | None = None
    ) -> None:
        self.statuses[agent_id] = status  # type: ignore[assignment]
        if error is not None:
            self.errors[agent_id] = error
        elif status == "running":
            self.errors.pop(agent_id, None)
        if status == "running":
            # Running again means a fresh stint that owes its parent its own notice.
            self._parent_notified.discard(agent_id)
        runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
        runtime.user_wake_required = status in {"failed", "crashed"}
        runtime.wake.set()

    async def claim_parent_notice(self, agent_id: str) -> bool:
        """Reserve the one notice a child owes its parent when it stops running.

        A completion report and a terminal notice carry the same information, so
        whichever comes first claims the slot and the other is skipped.
        """
        async with self._lock:
            if agent_id in self._parent_notified:
                return False
            self._parent_notified.add(agent_id)
            return True

    def _unreachable_locked(self, agent_id: str) -> bool:
        """True when the agent is terminal and no loop will ever read its mailbox."""
        if self.statuses.get(agent_id) not in TERMINAL_STATUSES:
            return False
        runtime = self.runtimes.get(agent_id)
        return runtime is not None and not runtime.resumable

    async def reachability(self, agent_id: str) -> tuple[bool, Status | None]:
        """Whether a message to ``agent_id`` can still be acted on, plus its status."""
        async with self._lock:
            status = self.statuses.get(agent_id)
            if status is None:
                return False, None
            return not self._unreachable_locked(agent_id), status

    async def send(
        self, target_agent_id: str, message: dict[str, Any], *, interrupt: bool = True
    ) -> bool:
        """Queue a user/peer message in the target's mailbox and wake it.

        Returns False when nothing will ever read the message: the target is
        unknown, or it is terminal and its loop does not park for wake-ups.
        """
        from_user = message.get("from") == "user"
        if (
            from_user
            and self._budget_paused
            and not self._operator_paused
            and self._budget_policy != "pause"
        ):
            await self.resume_from_budget_pause(exclude=target_agent_id)
        async with self._lock:
            if target_agent_id not in self.statuses:
                logger.debug("agent.send dropped unknown target=%s", target_agent_id)
                return False
            runtime = self.runtimes.setdefault(target_agent_id, AgentRuntime())
            if (
                self._unreachable_locked(target_agent_id)
                or (
                    self.statuses[target_agent_id] == "stopped"
                    and not runtime.runtime_attached
                    and self.parent_of.get(target_agent_id) is not None
                )
            ):
                logger.info(
                    "agent.send dropped: target=%s is %s and cannot be woken",
                    target_agent_id,
                    self.statuses[target_agent_id],
                )
                return False
            before = None
            if self._snapshot_protected:
                before = (
                    list(runtime.mailbox),
                    runtime.user_wake_required,
                    dict(self.pending_counts),
                    dict(self.statuses),
                    dict(self.errors),
                    dict(self.wait_kinds),
                    dict(self.recovery_counts),
                    dict(self.idle_resume_counts),
                    set(self._parent_notified),
                )
            runtime.mailbox.append(dict(message))
            self.pending_counts[target_agent_id] = self.pending_counts.get(target_agent_id, 0) + 1
            if from_user:
                runtime.user_wake_required = False
                self.errors.pop(target_agent_id, None)
                self.wait_kinds.pop(target_agent_id, None)
                self.recovery_counts.pop(target_agent_id, None)
                self.idle_resume_counts.pop(target_agent_id, None)
                self._parent_notified.discard(target_agent_id)
                held = self._operator_paused and self.statuses[target_agent_id] == "budget_paused"
                if not held:
                    self.statuses[target_agent_id] = "waiting"
            if before is not None:
                try:
                    self._write_snapshot(self._snapshot_locked())
                except BaseException:
                    (
                        runtime.mailbox,
                        runtime.user_wake_required,
                        self.pending_counts,
                        self.statuses,
                        self.errors,
                        self.wait_kinds,
                        self.recovery_counts,
                        self.idle_resume_counts,
                        self._parent_notified,
                    ) = before
                    raise
            runtime.wake.set()
            stream = runtime.stream
            interrupt_on_message = runtime.interrupt_on_message
        if stream is not None and interrupt and interrupt_on_message:
            stream.cancel(mode="immediate")
        if not self._snapshot_protected:
            await self._maybe_snapshot()
        return True

    async def wait_for_message(self, agent_id: str, *, timeout: float | None = None) -> bool:
        """Wait until a message is ready for ``agent_id``; False on ``timeout``."""
        while True:
            async with self._lock:
                runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
                reserve_exit = self._reserve_stopped and self.parent_of.get(agent_id) is not None
                pending = self.pending_counts.get(agent_id, 0)
                pending_ready = pending > 0 and not runtime.user_wake_required
                if runtime.stop_pending_count is not None:
                    pending_ready = pending_ready and pending > runtime.stop_pending_count
                if self._budget_stopped or reserve_exit or pending_ready:
                    return True
                wake = runtime.wake
                wake.clear()
            if timeout is None:
                await wake.wait()
            else:
                try:
                    await asyncio.wait_for(wake.wait(), timeout)
                except TimeoutError:
                    async with self._lock:
                        if self.runtimes[agent_id].stop_pending_count is not None:
                            timeout = None
                            continue
                    return False

    def _claim_mailbox_delivery_locked(self, agent_id: str, runtime: AgentRuntime) -> bool:
        if not runtime.guard_stopped_start:
            return True
        if self.statuses.get(agent_id) == "stopped":
            if (
                runtime.stop_pending_count is None
                or self.pending_counts.get(agent_id, 0) <= runtime.stop_pending_count
            ):
                return False
            self.statuses[agent_id] = "waiting"
        runtime.turn_settled.clear()
        return True

    async def consume_pending(
        self,
        agent_id: str,
        *,
        include_items: bool = False,
    ) -> tuple[int, list[Any]]:
        """Drain the agent's mailbox into its own SDK session."""
        if self._snapshot_protected:
            return await self._consume_protected(agent_id, include_items=include_items)
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if not self._claim_mailbox_delivery_locked(agent_id, runtime):
                return 0, []
            queued = list(runtime.mailbox)
            runtime.mailbox.clear()
            count = max(self.pending_counts.get(agent_id, 0), len(queued))
            self.pending_counts[agent_id] = 0
            runtime.stop_pending_count = None
            session = runtime.session
        if count <= 0:
            return 0, []
        items = [self._message_to_session_item(m) for m in queued]
        if items:
            if session is None:
                logger.warning(
                    "agent %s has no SDK session attached; %d queued messages were not persisted",
                    agent_id,
                    len(items),
                )
            else:
                try:
                    async with session_write_lock(session):
                        await session.add_items(items)
                except Exception:
                    logger.exception(
                        "failed to append %d queued messages to the session of %s",
                        len(items),
                        agent_id,
                    )
        await self._maybe_snapshot()
        if not include_items:
            return count, []
        return count, items

    async def _consume_protected(  # noqa: PLR0912, PLR0915
        self, agent_id: str, *, include_items: bool
    ) -> tuple[int, list[Any]]:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if agent_id in self._protected_inflight:
                return 0, []
            queued = list(runtime.mailbox)
            count = max(self.pending_counts.get(agent_id, 0), len(queued))
            if count <= 0:
                return 0, []
            session = runtime.session
            if (
                not isinstance(session, _PooledConnectionSession)
                or session._session_sealer() is not self._snapshot_sealer
            ):
                raise RuntimeError("protected agent requires a protected session")
            ids: list[str | None] = []
            for message in queued:
                if message.get("from") == "user" and message.get("type") == "chat":
                    mid = message.get("id")
                    if not isinstance(mid, str) or not mid:
                        raise ValueError("protected chat message requires an ID")
                    ids.append(mid)
                else:
                    ids.append(None)
            if not self._claim_mailbox_delivery_locked(agent_id, runtime):
                return 0, []
            self._protected_inflight.add(agent_id)
        items = [self._message_to_session_item(message) for message in queued]
        try:
            async with session_write_lock(session):
                inserted = await session.add_protected_messages(items, ids)
            async with self._lock:
                if runtime.mailbox[: len(queued)] != queued:
                    raise RuntimeError("protected mailbox changed during delivery")  # noqa: TRY301
                before_count = self.pending_counts.get(agent_id, 0)
                before_cutoff = runtime.stop_pending_count
                del runtime.mailbox[: len(queued)]
                self.pending_counts[agent_id] = max(0, before_count - count)
                if runtime.stop_pending_count is not None:
                    runtime.stop_pending_count = max(0, runtime.stop_pending_count - count)
                try:
                    self._write_snapshot(self._snapshot_locked())
                except BaseException:
                    runtime.mailbox = queued + runtime.mailbox
                    self.pending_counts[agent_id] = before_count
                    runtime.stop_pending_count = before_cutoff
                    raise
        except BaseException:
            async with self._lock:
                if runtime.guard_stopped_start and runtime.stop_pending_count is not None:
                    self.statuses[agent_id] = "stopped"
                    runtime.turn_settled.set()
                    runtime.resumable = False
                    try:
                        self._write_snapshot(self._snapshot_locked())
                    except Exception:
                        logger.exception("failed to persist stopped mailbox after delivery failure")
            raise
        finally:
            async with self._lock:
                self._protected_inflight.discard(agent_id)
        return count, inserted if include_items else []

    async def request_stop(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id not in self.statuses:
                return
            self.statuses[agent_id] = "stopped"
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if runtime.guard_stopped_start or (
                self.parent_of.get(agent_id) is not None and not runtime.runtime_attached
            ):
                runtime.guard_stopped_start = True
                runtime.stop_pending_count = self.pending_counts.get(agent_id, 0)
            runtime.wake.set()
            stream = runtime.stream
        if stream is not None:
            stream.cancel(mode="after_turn")
        await self._maybe_snapshot()

    async def cancel_descendants(self, agent_id: str) -> None:
        tasks = []
        async with self._lock:
            for aid in reversed(self._subtree_order_locked(agent_id)):
                task = self.runtimes.get(aid, AgentRuntime()).task
                if task is not None and not task.done():
                    tasks.append(task)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def cancel_descendants_graceful(self, agent_id: str) -> list[str]:
        """Stop a subtree leaves-first and report which agents were stopped."""
        async with self._lock:
            order = self._subtree_order_locked(agent_id)
        stopped = list(reversed(order))
        for aid in stopped:
            await self.request_stop(aid)
        await self._maybe_snapshot()
        return stopped

    async def join_stopped(self, agent_id: str, timeout: float) -> bool:
        """Wait for a gracefully-stopped agent's current turn to actually finish.

        ``request_stop`` only cancels the stream with ``mode="after_turn"``;
        the turn, and the session write that comes with it, finish later,
        signalled by ``turn_settled``. Do not wait on the agent's whole
        background task instead: an interactive agent's task keeps running
        after a stop (it parks in an indefinite wait-for-message loop), so
        it would never finish even once the session is already stable.
        Returns ``False`` on timeout — the turn may still be in flight, so
        the session may not yet reflect it.
        """
        async with self._lock:
            runtime = self.runtimes.get(agent_id)
            event = runtime.turn_settled if runtime else None
        if event is None or event.is_set():
            return True
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
        except TimeoutError:
            return False
        return True

    async def writes_are_final(self, agent_id: str) -> bool:
        """Whether nothing more can ever be written to the agent's session.

        Read as one snapshot under the lock: the agent must be non-resumable,
        in a terminal status, and its turn settled. A stop can race a cycle's
        startup and see the status flip back to running, so a settled turn
        alone does not prove the agent is done. An agent with no runtime
        recorded is not treated as final.
        """
        async with self._lock:
            runtime = self.runtimes.get(agent_id)
            if runtime is None or runtime.resumable:
                return False
            return (
                self.statuses.get(agent_id) in TERMINAL_STATUSES and runtime.turn_settled.is_set()
            )

    async def session_items(self, agent_id: str) -> list[Any] | None:
        """Read back a stopped agent's own session items.

        Used to recover evidence a validator already captured (tool calls,
        proxy output, confirmed PoCs) before ``stop_agent`` ended it, instead
        of discarding it and making the caller re-derive the same work.

        Returns ``None`` if the read itself failed (a closed/unavailable
        session store) — distinct from ``[]``, which means the agent simply
        has no session or an empty one. A caller that treated a failed read
        the same as "no evidence" could report a lead dropped when the
        evidence was actually there and just unreadable right now.
        """
        async with self._lock:
            runtime = self.runtimes.get(agent_id)
            session = runtime.session if runtime else None
        if session is None:
            return []
        try:
            return list(await session.get_items())
        except Exception:
            logger.exception("failed to read session items for %s", agent_id)
            return None

    async def attach_stream(
        self,
        agent_id: str,
        stream: Any,
    ) -> None:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            runtime.stream = stream
            runtime.turn_settled.clear()

    async def detach_stream(
        self,
        agent_id: str,
        stream: Any,
    ) -> None:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if runtime.stream is stream:
                runtime.stream = None

    async def mark_turn_unsettled(self, agent_id: str) -> None:
        """Signal that a new cycle has begun and may write to the session.

        Called at the very top of ``_run_cycle``'s loop body, before the
        pre-stream work (image-budget enforcement, compaction) that can
        itself mutate the session. Without this, a stop landing between two
        cycles would see the previous cycle's settled ``turn_settled`` and
        report evidence as final while that pre-stream work was still
        running — ``attach_stream`` clears the same event, but only once the
        stream actually starts, which is too late to cover that window.
        """
        async with self._lock:
            self.runtimes.setdefault(agent_id, AgentRuntime()).turn_settled.clear()

    async def try_claim_next_cycle(self, agent_id: str) -> bool:
        """Atomically check "is this agent still running" and, if so, mark
        its turn unsettled for the write that is about to follow.

        A separate status check and ``mark_turn_unsettled`` call leave a gap
        between them — any ``await`` is a point where ``request_stop`` can
        interleave and flip the status, and ``_run_until_lifecycle``'s
        recovery path has several between its own status check and its
        session write. Doing both under one lock closes that: a stop either
        lands before this call (seen here, nothing proceeds) or after it
        (turn_settled is already correctly cleared for it to wait on).
        Returns ``False`` when the agent is not running - the caller must
        not write to its session or start another cycle.
        """
        async with self._lock:
            if self.statuses.get(agent_id) != "running":
                return False
            self.runtimes.setdefault(agent_id, AgentRuntime()).turn_settled.clear()
            return True

    async def mark_turn_settled(self, agent_id: str) -> None:
        """Signal that a cycle is done writing to the agent's session.

        Called from the cycle's own true exit points (success, a terminal
        failure after any salvage write, or a budget exception with nothing
        left to write) — never from ``detach_stream``, which fires before a
        retry's own session write (image-strip, compaction, salvage) and
        would otherwise mark the turn settled while it is still mutating
        the session.
        """
        async with self._lock:
            self.runtimes.setdefault(agent_id, AgentRuntime()).turn_settled.set()

    async def is_ancestor(self, ancestor_id: str, agent_id: str) -> bool:
        """Whether ``ancestor_id`` is ``agent_id``'s parent, grandparent, etc."""
        async with self._lock:
            parent_of = dict(self.parent_of)
        seen: set[str] = set()
        current = parent_of.get(agent_id)
        while current is not None and current not in seen:
            if current == ancestor_id:
                return True
            seen.add(current)
            current = parent_of.get(current)
        return False

    async def active_agents_except(self, agent_id: str) -> list[dict[str, Any]]:
        async with self._lock:
            return [
                {
                    "agent_id": aid,
                    "name": self.names.get(aid, aid),
                    "status": status,
                    "parent_id": self.parent_of.get(aid),
                }
                for aid, status in self.statuses.items()
                if aid != agent_id and status in ACTIVE_STATUSES
            ]

    async def graph_snapshot(
        self,
    ) -> tuple[dict[str, str | None], dict[str, Status], dict[str, str], dict[str, str]]:
        async with self._lock:
            return (
                dict(self.parent_of),
                dict(self.statuses),
                dict(self.names),
                dict(self.errors),
            )

    def _message_to_session_item(self, message: dict[str, Any]) -> TResponseInputItem:
        sender = str(message.get("from", "unknown"))
        content = str(message.get("content", ""))
        if sender == "user":
            return cast("TResponseInputItem", {"role": "user", "content": content})
        sender_name = self.names.get(sender, sender)
        msg_type = message.get("type", "information")
        priority = message.get("priority", "normal")
        return cast(
            "TResponseInputItem",
            {
                "role": "user",
                "content": (
                    f"[Message from {sender_name} ({sender}) | type={msg_type} "
                    f"| priority={priority}]\n{content}"
                ),
            },
        )

    def _subtree_order_locked(self, agent_id: str) -> list[str]:
        queue = [agent_id]
        order: list[str] = []
        while queue:
            aid = queue.pop()
            order.append(aid)
            queue.extend(child for child, parent in self.parent_of.items() if parent == aid)
        return order

    async def snapshot(self) -> dict[str, Any]:
        """The on-disk resume snapshot.

        ``names``, ``metadata`` and ``mailboxes`` are agent-controlled free
        text (a spawned agent's name and task, inter-agent messages that the
        agent tools explicitly invite for sharing a discovered credential) -
        scrubbed on the way out with :func:`redaction.redact_structure` so a
        credential-shaped value never reaches ``agents.json``. The in-memory
        state this is copied from is left untouched, so a live agent keeps
        acting on the real value; only a process that resumes from disk after
        this point sees the scrubbed copy, same as the already-redacted
        ``errors`` field. A protected operator chat retains its content for
        resume, except for registered internal secrets.
        """
        async with self._lock:
            return self._snapshot_locked()

    def _snapshot_locked(self) -> dict[str, Any]:
        return {
            "statuses": dict(self.statuses),
            "parent_of": dict(self.parent_of),
            "names": {aid: redaction.redact_text(name) for aid, name in self.names.items()},
            "metadata": {
                aid: cast("dict[str, Any]", redaction.redact_structure(dict(md)))
                for aid, md in self.metadata.items()
            },
            "pending_counts": dict(self.pending_counts),
            "recovery_counts": dict(self.recovery_counts),
            "turn_retries": self.turn_retries.counts(),
            "turn_stalls": dict(self.turn_retries.stalls),
            "held_retries": cast(
                "dict[str, Any]", redaction.redact_structure(dict(self.turn_retries.held))
            ),
            "idle_resume_counts": dict(self.idle_resume_counts),
            "wait_kinds": dict(self.wait_kinds),
            "mailboxes": {
                aid: [
                    cast(
                        "dict[str, Any]",
                        redaction.redact_literals_in_structure(dict(m))
                        if self._snapshot_protected
                        and m.get("from") == "user"
                        and m.get("type") == "chat"
                        else redaction.redact_structure(dict(m)),
                    )
                    for m in runtime.mailbox
                ]
                for aid, runtime in self.runtimes.items()
                if runtime.mailbox
            },
            "mailbox_stop_cutoffs": {
                aid: runtime.stop_pending_count
                for aid, runtime in self.runtimes.items()
                if runtime.stop_pending_count is not None
            },
            "errors": dict(self.errors),
            "budget_stopped": self._budget_stopped,
            "stop_reason": self._stop_reason,
            "reserve_stopped": self._reserve_stopped,
            "budget_paused": self._budget_paused,
            "operator_paused": self._operator_paused,
        }

    async def restore(self, snap: dict[str, Any]) -> None:
        async with self._lock:
            self.statuses = dict(snap.get("statuses", {}))
            self.parent_of = dict(snap.get("parent_of", {}))
            self.names = dict(snap.get("names", {}))
            self.metadata = {aid: dict(md) for aid, md in snap.get("metadata", {}).items()}
            self.pending_counts = dict(snap.get("pending_counts", {}))
            self.errors = dict(snap.get("errors", {}))
            self.recovery_counts = dict(snap.get("recovery_counts", {}))
            self.turn_retries.restore(
                snap.get("turn_retries", {}),
                snap.get("held_retries", {}),
                snap.get("turn_stalls", {}),
            )
            self.idle_resume_counts = dict(snap.get("idle_resume_counts", {}))
            self.wait_kinds = dict(snap.get("wait_kinds", {}))
            mailboxes = snap.get("mailboxes", {})
            for runtime in self.runtimes.values():
                runtime.stop_pending_count = None
                runtime.guard_stopped_start = False
            if isinstance(mailboxes, dict):
                for aid, msgs in mailboxes.items():
                    if isinstance(msgs, list):
                        runtime = self.runtimes.setdefault(aid, AgentRuntime())
                        runtime.mailbox = [dict(m) for m in msgs if isinstance(m, dict)]
            cutoffs = snap.get("mailbox_stop_cutoffs", {})
            if isinstance(cutoffs, dict):
                for aid, count in cutoffs.items():
                    if isinstance(aid, str) and isinstance(count, int) and count >= 0:
                        runtime = self.runtimes.setdefault(aid, AgentRuntime())
                        runtime.stop_pending_count = count
                        runtime.guard_stopped_start = True
            self._budget_stopped = bool(snap.get("budget_stopped", False))
            reason = snap.get("stop_reason")
            self._stop_reason = reason if self._budget_stopped and isinstance(reason, str) else None
            self._reserve_stopped = bool(snap.get("reserve_stopped", False))
            self._budget_paused = bool(snap.get("budget_paused", False))
            self._operator_paused = bool(snap.get("operator_paused", False))
            for aid in self.statuses:
                self.runtimes.setdefault(aid, AgentRuntime())

    def _write_snapshot(self, data: dict[str, Any]) -> None:
        path = self._snapshot_path
        if path is None:
            return
        binding = binding_for(path)
        sealer = binding[0] if binding else None
        run_id = binding[1] if binding else None
        if self._snapshot_sealer is not sealer or self._snapshot_run_id != run_id:
            raise ValueError("snapshot protection changed while open")
        payload = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        if sealer is not None:
            payload = seal_bytes(sealer, "agent-graph:" + cast("str", run_id), payload)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)

    async def _maybe_snapshot(self) -> None:
        if self._snapshot_path is None:
            return
        binding = binding_for(self._snapshot_path)
        sealer = binding[0] if binding else None
        run_id = binding[1] if binding else None
        if self._snapshot_sealer is not sealer or self._snapshot_run_id != run_id:
            raise ValueError("snapshot protection changed while open")
        try:
            self._write_snapshot(await self.snapshot())
        except Exception:
            if self._snapshot_protected:
                raise
            logger.exception("coordinator snapshot to %s failed", self._snapshot_path)


def coordinator_from_context(ctx: dict[str, Any]) -> AgentCoordinator | None:
    coordinator = ctx.get("coordinator")
    return coordinator if isinstance(coordinator, AgentCoordinator) else None
