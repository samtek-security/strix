# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""SDK-native state for Strix's addressable agent graph."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import tempfile
import uuid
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

Tier = Literal["large", "medium"]
# Ordered cheapest first; an agent never runs above the tier the host allows its children.
TIERS: tuple[Tier, ...] = ("medium", "large")

# Why an agent parked. The user can message any agent, so this - not the agent's
# position in the tree - decides whether waiting is bounded: only an agent waiting
# on other agents is re-checked on a timer.
WaitKind = Literal["user", "agents", "stalled", "provider_refusal"]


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
    stop_pending_count: int | None = None
    stop_epoch: int = 0
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    mailbox: list[dict[str, Any]] = field(default_factory=list)
    user_wake_required: bool = False
    wait_generation: int = 0
    # Cleared by mark_turn_unsettled/attach_stream before each point in
    # execution.py that writes to this agent's session (a cycle starting,
    # the initial seed, a recovery nudge, a post-pause mailbox drain), set
    # by mark_turn_settled once a cycle truly ends and every write for it
    # (including a crash's salvage write) has landed. An interactive
    # agent's background task keeps running (it parks in wait_for_message)
    # after a stop, so the task finishing is not a usable "turn is over"
    # signal — this event is, for a non-interactive agent.
    turn_settled: asyncio.Event = field(default_factory=_settled_event)


def parse_child_tier(raw: str | None) -> Tier | None:
    """The host's child tier cap from ``STRIX_CHILD_MODEL_TIER``: unset or blank is None."""
    value = (raw or "").strip().lower()
    if value and value not in TIERS:
        raise ValueError("STRIX_CHILD_MODEL_TIER must be large or medium")
    return value or None


# Total budget for cancel_descendants' graceful pass, split across however many
# descendants are live. Matches stop_agent's own evidence budget: a descendant mid-turn
# gets the same chance to finish writing (queue_finding/promote_finding persist as they
# run) before the hard cancel that has always followed.
_CANCEL_DESCENDANTS_GRACE_S = 20.0


class AgentCoordinator:
    """Single owner for graph state, SDK runtimes, messages, and resume snapshots."""

    def __init__(self, child_tier: Tier | None = None) -> None:
        raw_limit = os.environ.get("STRIX_MAX_DIRECT_SPECIALISTS", "4")
        try:
            self.specialist_limit = int(raw_limit)
        except ValueError as exc:
            raise ValueError("STRIX_MAX_DIRECT_SPECIALISTS must be an integer from 1 to 8") from exc
        if not 1 <= self.specialist_limit <= 8:
            raise ValueError("STRIX_MAX_DIRECT_SPECIALISTS must be an integer from 1 to 8")
        logger.info("Direct specialist limit: %d", self.specialist_limit)
        # The host sets the children's tier; an agent can ask for a cheaper one, never a dearer one.
        # None keeps every agent on the run-wide model, as before tiering.
        self.child_tier = parse_child_tier(child_tier)
        self.statuses: dict[str, Status] = {}
        self.parent_of: dict[str, str | None] = {}
        self.names: dict[str, str] = {}
        self.metadata: dict[str, dict[str, Any]] = {}
        self.pending_counts: dict[str, int] = {}
        self.errors: dict[str, str] = {}
        self.recovery_counts: dict[str, int] = {}
        self.turn_retries = turn_retry.RetryLedger()
        # Model turns the provider refused, per agent, over the whole run (resumes
        # included); never reset, so a report built from it matches what the model
        # gateway itself counted. recon_engine.activities reads this snapshot key.
        self.provider_refusals: dict[str, int] = {}
        # Answers a policy withheld, per agent, counted like the refusals above but apart
        # from them: the provider did not refuse those turns.
        self.withheld_answers: dict[str, int] = {}
        # Both kinds together, but only since this agent's last non-refused turn; cleared by
        # reset_provider_refusal_streak. An agent refused on, say, every other turn
        # never strings several in a row, yet still bills a refused call every time,
        # which is what the lifetime count above is for.
        self.provider_refusal_streak: dict[str, int] = {}
        # Agents the model has answered at least once. One it never answered ends sooner.
        self.answered: set[str] = set()
        # Each sub-agent's opening input, kept for one restart after repeated refusals.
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
        self.shutdown_requested = False
        self.fatal_error: BaseException | None = None
        self.fatal_error_event = asyncio.Event()
        self.root_task: asyncio.Task[Any] | None = None
        self.audit_handoffs: set[asyncio.Task[Any]] = set()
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
        self._read_budget_limit: Callable[[], float | None] | None = None

    def fail_scan(self, error: BaseException) -> None:
        if self.fatal_error is not None:
            return
        self.fatal_error = error
        self.fatal_error_event.set()
        current = asyncio.current_task()
        tasks = [self.root_task, *(runtime.task for runtime in self.runtimes.values())]
        for task in tasks:
            if (
                task is not None
                and task is not current
                and not task.done()
                and not task.cancelling()
            ):
                task.cancel()
        for runtime in self.runtimes.values():
            if runtime.stream is not None:
                with contextlib.suppress(Exception):
                    runtime.stream.cancel(mode="immediate")
            runtime.wake.set()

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

    def request_shutdown(self) -> None:
        self.shutdown_requested = True
        for runtime in self.runtimes.values():
            runtime.wake.set()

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

    def set_budget_limit_reader(self, reader: Callable[[], float | None]) -> None:
        self._read_budget_limit = reader

    @property
    def max_budget_usd(self) -> float | None:
        """The scan's current cost limit, or None when it has none or the runner gave no reader."""
        return self._read_budget_limit() if self._read_budget_limit is not None else None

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
        logger.info("agent.register %s parent=%s", agent_id, parent_id or "-")
        await self._maybe_snapshot()

    def _occupied_locked(self, agent_id: str) -> bool:
        runtime = self.runtimes.get(agent_id)
        return (
            self.statuses.get(agent_id) in ACTIVE_STATUSES
            or (runtime is not None and not runtime.turn_settled.is_set())
            or any(
                self._occupied_locked(child)
                for child, parent in self.parent_of.items()
                if parent == agent_id
            )
        )

    def _admission_error_locked(
        self, parent_id: str, exclude: str | None = None, *, allow_completed_parent: bool = False
    ) -> str | None:
        if self.shutdown_requested:
            # A specialist admitted here seeds a session and starts a task outside
            # cancel_descendants' own live-descendant snapshot (agents.py:1240-1246),
            # so it would outlive teardown entirely; a revived terminal child is the
            # same problem by another path (agent.send above). Both go through here.
            return "Scan is shutting down."
        parent_status = self.statuses.get(parent_id)
        if parent_status not in ACTIVE_STATUSES and not (
            allow_completed_parent and parent_status == "completed"
        ):
            return "Parent agent is not active."
        grandparent = self.parent_of.get(parent_id)
        limit = self.specialist_limit if grandparent is None else 1
        if grandparent is not None and self.parent_of.get(grandparent) is not None:
            return "Specialist depth limit reached. Do this task locally."
        count = sum(
            self._occupied_locked(child)
            for child, parent in self.parent_of.items()
            if parent == parent_id and child != exclude
        )
        if count >= limit:
            return f"Specialist limit reached ({limit}). Wait for a child to finish, then retry."
        return None

    async def register_specialist(
        self,
        agent_id: str,
        name: str,
        parent_id: str,
        *,
        task: str,
        skills: list[str],
        class_key: str | None,
        tier: str | None = None,
        validates: str | None = None,
    ) -> str | None:
        async with self._lock:
            error = self._admission_error_locked(parent_id) or self._validator_error_locked(
                parent_id, validates
            )
            if error:
                return error
            self.statuses[agent_id] = "running"
            self.parent_of[agent_id] = parent_id
            self.names[agent_id] = name
            self.pending_counts[agent_id] = 0
            self.metadata[agent_id] = {"task": task, "skills": list(skills)}
            key = class_key or self.metadata.get(parent_id, {}).get("class_key")
            if key:
                self.metadata[agent_id]["class_key"] = key
            if validates:
                self._hand_candidate_locked(agent_id, validates)
            granted = self._child_tier_locked(agent_id, parent_id, tier)
            if granted:
                self.metadata[agent_id]["tier"] = granted
            self.runtimes.setdefault(agent_id, AgentRuntime()).turn_settled.clear()
        return None

    def _validator_error_locked(self, parent_id: str, validates: str | None) -> str | None:
        """A host exempts a validator from its discovery stop, so only the root assigns one, and a
        candidate is handed on only once its holder has ended."""
        if not validates:
            return None
        if self.parent_of.get(parent_id, "") is not None:
            return "Only the root agent can create a validator."
        for other, meta in self.metadata.items():
            # A stopped holder still finishing its turn, or with a child at work, still spends.
            live = self._occupied_locked(other)
            if live and isinstance(meta, dict) and meta.get("validates") == validates:
                return f"{validates} already has a live validator ({other})."
        return None

    def _hand_candidate_locked(self, agent_id: str, validates: str) -> None:
        """The only place a validator tag is written: ``agent_id`` now holds the reserve for
        ``validates``. An earlier holder loses its tag, so however it is revived later (a wake-up,
        a stop undone by unread mail) it runs as an ordinary agent. Set before the child's first
        turn, so a budget gate reading it never sees an untagged validator."""
        for meta in self.metadata.values():
            if isinstance(meta, dict) and meta.get("validates") == validates:
                del meta["validates"]
        self.metadata[agent_id]["validates"] = validates

    def _child_tier_locked(
        self, agent_id: str, parent_id: str | None, requested: str | None
    ) -> Tier | None:
        """The tier ``agent_id`` runs at: what it asked for, capped by the host's child tier and
        by its parent's tier. A request the cap lowers is logged."""
        if self.child_tier is None:
            if requested:
                logger.info("agent %s asked for tier %s; tiering is off", agent_id, requested)
            return None
        allowed = TIERS.index(self.child_tier)
        parent_tier = self.metadata.get(parent_id, {}).get("tier") if parent_id else None
        if parent_tier in TIERS:
            allowed = min(allowed, TIERS.index(parent_tier))
        if requested is None:
            return TIERS[allowed]
        if requested not in TIERS or TIERS.index(requested) > allowed:
            logger.warning(
                "agent %s asked for tier %s; running at %s", agent_id, requested, TIERS[allowed]
            )
            return TIERS[allowed]
        return requested

    async def restored_tier(self, agent_id: str) -> Tier | None:
        """The tier a respawned agent resumes at: its recorded tier under today's cap."""
        async with self._lock:
            md = self.metadata.setdefault(agent_id, {})
            if self.child_tier is None:
                # Kept for a later resume under a cap, so turning tiering off and on again
                # never moves a child to a dearer tier than it was granted.
                return None
            granted = self._child_tier_locked(
                agent_id, self.parent_of.get(agent_id), md.pop("tier", None)
            )
            if granted:
                md["tier"] = granted
            return granted

    async def validate_restored_specialists(self, root_id: str) -> None:
        """Reject a restored live graph that cannot satisfy this run's limits."""
        async with self._lock:
            if (
                set(self.parent_of) != set(self.statuses)
                or self.parent_of.get(root_id, "missing") is not None
            ):
                raise ValueError("Invalid restored agent graph")
            for agent_id in self.statuses:
                seen: set[str] = set()
                node = agent_id
                while node != root_id:
                    if node in seen or node not in self.parent_of:
                        raise ValueError("Invalid restored agent graph")
                    seen.add(node)
                    parent = self.parent_of[node]
                    if parent is None:
                        raise ValueError("Invalid restored agent graph")
                    node = parent
            direct = [
                aid
                for aid, parent in self.parent_of.items()
                if parent == root_id and self._occupied_locked(aid)
            ]
            if len(direct) > self.specialist_limit:
                raise ValueError("Restored graph exceeds direct specialist limit")
            for aid in direct:
                children = [
                    child
                    for child, parent in self.parent_of.items()
                    if parent == aid and self._occupied_locked(child)
                ]
                if len(children) > 1:
                    raise ValueError("Restored graph exceeds nested specialist limit")
                if any(
                    parent in children and self._occupied_locked(child)
                    for child, parent in self.parent_of.items()
                ):
                    raise ValueError("Restored graph exceeds specialist depth limit")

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
                runtime.turn_settled.set()
                if session is not None:
                    runtime.session = session
                return False
            if unsettled:
                runtime.turn_settled.clear()
            if guard_stopped_start:
                runtime.guard_stopped_start = True
            if session is not None:
                runtime.session = session
            if task is not None:
                runtime.task = task
                if self.fatal_error is not None:
                    task.cancel()
            if interrupt_on_message is not None:
                runtime.interrupt_on_message = interrupt_on_message
            if resumable is not None:
                runtime.resumable = resumable
            return True

    async def mark_running(self, agent_id: str) -> None:
        async with self._lock:
            if self.statuses.get(agent_id) in ACTIVE_STATUSES:
                self._set_running_locked(agent_id)
        await self._maybe_snapshot()

    async def start_cycle(self, agent_id: str) -> bool:
        """Claim a cycle without reviving an agent stopped during setup."""
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            status = self.statuses.get(agent_id)
            followup = (
                status == "stopped"
                and runtime.guard_stopped_start
                and runtime.stop_pending_count is not None
                and self.pending_counts.get(agent_id, 0) > runtime.stop_pending_count
                and not runtime.user_wake_required
            )
            if (
                self.fatal_error is not None
                or self.shutdown_requested
                or (status not in {"running", "waiting"} and not followup)
            ):
                if runtime.guard_stopped_start:
                    runtime.turn_settled.set()
                return False
            runtime.guard_stopped_start = False
            runtime.stop_pending_count = None
            runtime.turn_settled.clear()
            self._set_running_locked(agent_id)
        await self._maybe_snapshot()
        return True

    async def prepare_root_resume(
        self, agent_id: str, expected: Status | None, *, run: bool
    ) -> None:
        async with self._lock:
            if self.statuses.get(agent_id) != expected:
                raise RuntimeError("Root status changed while preparing resume")
            if self._budget_paused and (run or expected not in TERMINAL_STATUSES):
                self._set_status_locked(agent_id, "budget_paused")
            elif run:
                self._set_running_locked(agent_id)

    async def queue_resume_instruction(self, agent_id: str, instruction: str) -> None:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if (
                runtime.mailbox
                and runtime.mailbox[-1].get("from") == "user"
                and (runtime.mailbox[-1].get("content") == instruction)
            ):
                return
            previous_count = self.pending_counts.get(agent_id, 0)
            runtime.mailbox.append(
                _queued_message(
                    {"from": "user", "type": "resume_instruction", "content": instruction},
                    self._snapshot_protected,
                )
            )
            self.pending_counts[agent_id] = previous_count + 1
            try:
                self._write_snapshot(self._snapshot_locked())
            except BaseException:
                runtime.mailbox.pop()
                self.pending_counts[agent_id] = previous_count
                raise

    async def prepare_child_resume(self, agent_id: str) -> None:
        async with self._lock:
            if self.statuses.get(agent_id) == "waiting" and not self._budget_paused:
                self._set_running_locked(agent_id)
                self.recovery_counts.pop(agent_id, None)
                self.idle_resume_counts.pop(agent_id, None)
        await self._maybe_snapshot()

    async def wait_for_restored_budget(self, agent_id: str) -> bool:
        """Wait for an explicit budget resume without consuming queued messages.

        Returns True when this call moved the agent back to running, so its
        driver can resume the parked turn instead of waiting for unrelated mail.
        """
        while True:
            async with self._lock:
                if (
                    self.shutdown_requested
                    or self.statuses.get(agent_id) != "budget_paused"
                    or self._budget_stopped
                    or (self._reserve_stopped and self.parent_of.get(agent_id) is not None)
                ):
                    return False
                if not self._budget_paused:
                    self._set_running_locked(agent_id)
                    return True
                wake = self.runtimes.setdefault(agent_id, AgentRuntime()).wake
                wake.clear()
            await wake.wait()

    async def fail_active(self, agent_id: str, *, error: str) -> bool:
        """Settle an active agent as failed without overwriting a concurrent stop."""
        async with self._lock:
            if self.statuses.get(agent_id) not in ACTIVE_STATUSES:
                return False
            self._set_status_locked(agent_id, "failed", error=error)
            self.runtimes.setdefault(agent_id, AgentRuntime()).turn_settled.set()
        logger.info("agent.status %s=failed", agent_id)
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
        runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
        runtime.user_wake_required = False
        runtime.wait_generation += 1
        self._parent_notified.discard(agent_id)

    async def park_waiting(self, agent_id: str, *, wait_kind: WaitKind) -> None:
        """Park an agent, recording what it is waiting on so the driver can time it."""
        async with self._lock:
            if self.statuses.get(agent_id) in {"running", "waiting"}:
                self.wait_kinds[agent_id] = wait_kind
                self._set_status_locked(agent_id, "waiting")
                self.runtimes[agent_id].wait_generation += 1
        await self._maybe_snapshot()

    async def waiting_generation(self, agent_id: str) -> int:
        async with self._lock:
            return self.runtimes.setdefault(agent_id, AgentRuntime()).wait_generation

    async def expire_wait(self, agent_id: str, generation: int, limit: int) -> str:
        """Expire the exact wait that armed a timer, or ignore a stale timer."""
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if self.statuses.get(agent_id) != "waiting" or runtime.wait_generation != generation:
                return "stale"
            count = self.idle_resume_counts.get(agent_id, 0) + 1
            self.idle_resume_counts[agent_id] = count
            runtime.wait_generation += 1
            if count >= limit:
                self.wait_kinds[agent_id] = "stalled"
                result = "stalled"
            else:
                runtime.mailbox.append(
                    _queued_message(
                        {
                            "from": "system",
                            "type": "auto_resume",
                            "content": "Waiting timeout reached. Resuming execution.",
                        },
                        self._snapshot_protected,
                    )
                )
                self.pending_counts[agent_id] = self.pending_counts.get(agent_id, 0) + 1
                result = "resume"
        await self._maybe_snapshot()
        return result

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

    async def record_provider_refusal(
        self, agent_id: str, *, withheld: bool = False, after_progress: bool = False
    ) -> tuple[int, int]:
        """Count a model turn the provider refused, or whose answer was withheld; return
        (streak, lifetime total) over both kinds. ``after_progress`` says a turn went through
        since the agent's last such turn, so this one starts a new streak.

        Both go up together; only the streak is ever cleared
        (``reset_provider_refusal_streak``), by a turn the provider did not refuse.
        The lifetime total is what a report built from this snapshot reads, so it
        has to keep matching what the model gateway itself counted even once a
        stuck agent is allowed to carry on past an occasional refusal.
        """
        async with self._lock:
            streak = 1 if after_progress else self.provider_refusal_streak.get(agent_id, 0) + 1
            self.provider_refusal_streak[agent_id] = streak
            counts = self.withheld_answers if withheld else self.provider_refusals
            counts[agent_id] = counts.get(agent_id, 0) + 1
            if after_progress:
                self.answered.add(agent_id)
            total = self.provider_refusals.get(agent_id, 0) + self.withheld_answers.get(agent_id, 0)
        await self._maybe_snapshot()
        return streak, total

    async def reset_provider_refusal_streak(self, agent_id: str) -> None:
        """Clear the refusal streak after a turn the provider did not refuse.

        A long, otherwise healthy run can cross any fixed number of refusals
        if they are only ever counted cumulatively; what actually means an
        agent is stuck is an unbroken run of them, so a genuine success
        between refusals starts that count over. The lifetime total this does
        not touch is what still bounds overall spend - see
        _MAX_LIFETIME_PROVIDER_REFUSALS in execution.py.
        """
        async with self._lock:
            first = agent_id not in self.answered
            self.answered.add(agent_id)
            if self.provider_refusal_streak.pop(agent_id, None) is None and not first:
                return
        await self._maybe_snapshot()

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
        runtime.wait_generation += 1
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

    async def send(  # noqa: PLR0912
        self, target_agent_id: str, message: dict[str, Any], *, interrupt: bool = True
    ) -> bool:
        """Queue a user/peer message in the target's mailbox and wake it.

        Returns False when nothing will ever read the message: the target is
        unknown, or it is terminal and its loop does not park for wake-ups.
        """
        from_user = message.get("from") == "user"
        async with self._lock:
            if target_agent_id not in self.statuses:
                logger.debug("agent.send dropped unknown target=%s", target_agent_id)
                return False
            if self._unreachable_locked(target_agent_id):
                logger.info(
                    "agent.send dropped: target=%s is %s and cannot be woken",
                    target_agent_id,
                    self.statuses[target_agent_id],
                )
                return False
            runtime = self.runtimes.setdefault(target_agent_id, AgentRuntime())
            parent = self.parent_of.get(target_agent_id)
            if self.statuses[target_agent_id] in TERMINAL_STATUSES and parent is not None:
                if (
                    not runtime.resumable
                    or runtime.task is None
                    or runtime.task.done()
                    or message.get("type") == "auto_resume"
                    or (runtime.user_wake_required and not from_user)
                ):
                    return False
                if self._admission_error_locked(
                    parent, exclude=target_agent_id, allow_completed_parent=from_user
                ):
                    return False
                grandparent = self.parent_of.get(parent)
                if (
                    grandparent is not None
                    and not self._occupied_locked(parent)
                    and self._admission_error_locked(
                        grandparent, exclude=parent, allow_completed_parent=from_user
                    )
                ):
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
            queued_message = _queued_message(message, self._snapshot_protected)
            if runtime.stop_pending_count is None and (
                (parent is not None and self.statuses[target_agent_id] in TERMINAL_STATUSES)
                or (parent is None and self.statuses[target_agent_id] == "completed")
            ):
                self.statuses[target_agent_id] = "waiting"
                runtime.wait_generation += 1
            runtime.mailbox.append(queued_message)
            self.pending_counts[target_agent_id] = self.pending_counts.get(target_agent_id, 0) + 1
            if from_user:
                runtime.user_wake_required = False
                self.errors.pop(target_agent_id, None)
                self.wait_kinds.pop(target_agent_id, None)
                self.recovery_counts.pop(target_agent_id, None)
                self.idle_resume_counts.pop(target_agent_id, None)
                self._parent_notified.discard(target_agent_id)
                held = self._operator_paused and self.statuses[target_agent_id] == "budget_paused"
                if not held and runtime.stop_pending_count is None:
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
            runtime.wait_generation += 1
            runtime.wake.set()
            stream = runtime.stream
            interrupt_on_message = runtime.interrupt_on_message
        if (
            from_user
            and self._budget_paused
            and not self._operator_paused
            and self._budget_policy != "pause"
        ):
            await self.resume_from_budget_pause(exclude=target_agent_id)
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
                else:
                    pending_ready = pending_ready and self.statuses.get(agent_id) in {
                        "running",
                        "waiting",
                    }
                stopped_headless = (
                    not runtime.resumable and self.statuses.get(agent_id) in TERMINAL_STATUSES
                )
                if (
                    self.shutdown_requested
                    or self._budget_stopped
                    or reserve_exit
                    or pending_ready
                    or stopped_headless
                ):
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
        if self.statuses.get(agent_id) == "stopped" and (
            runtime.stop_pending_count is None
            or self.pending_counts.get(agent_id, 0) <= runtime.stop_pending_count
        ):
            return False
        runtime.turn_settled.clear()
        return True

    async def consume_pending(
        self,
        agent_id: str,
        *,
        include_items: bool = False,
        strict: bool = False,
    ) -> tuple[int, list[Any]]:
        """Drain the agent's mailbox into its own SDK session."""
        if self._snapshot_protected:
            return await self._consume_protected(agent_id, include_items=include_items)
        runtime = self.runtimes.get(agent_id)
        if strict or (
            runtime is not None and isinstance(runtime.session, _PooledConnectionSession)
        ):
            return await self._consume_strict(agent_id, include_items=include_items)
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if not self._claim_mailbox_delivery_locked(agent_id, runtime):
                return 0, []
            stop_epoch = runtime.stop_epoch
            queued = list(runtime.mailbox)
            runtime.mailbox.clear()
            count = max(self.pending_counts.get(agent_id, 0), len(queued))
            self.pending_counts[agent_id] = 0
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
        async with self._lock:
            if (
                runtime.stop_epoch == stop_epoch
                and runtime.stop_pending_count is not None
                and runtime.stop_pending_count < count
            ):
                runtime.stop_pending_count = None
                if self.statuses.get(agent_id) == "stopped":
                    self.statuses[agent_id] = "waiting"
        await self._maybe_snapshot()
        if not include_items:
            return count, []
        return count, items

    def _awaiting_stopped_runner_locked(self, agent_id: str, runtime: AgentRuntime) -> bool:
        return (
            runtime.guard_stopped_start
            and self.statuses.get(agent_id) == "stopped"
            and runtime.task is None
        )

    async def _consume_strict(  # noqa: PLR0912
        self, agent_id: str, *, include_items: bool
    ) -> tuple[int, list[Any]]:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if agent_id in self._protected_inflight:
                raise RuntimeError("Agent mailbox delivery is already in progress")
            if self._awaiting_stopped_runner_locked(agent_id, runtime):
                return 0, []
            stop_epoch = runtime.stop_epoch
            queued = list(runtime.mailbox)
            count = max(self.pending_counts.get(agent_id, 0), len(queued))
            if not count:
                return 0, []
            session = runtime.session
            if session is None:
                raise RuntimeError("Agent mailbox has no session")
            if isinstance(session, _PooledConnectionSession):
                for message in runtime.mailbox:
                    delivery_id = message.get("_delivery_id")
                    if not isinstance(delivery_id, str) or not delivery_id:
                        message["_delivery_id"] = uuid.uuid4().hex
                queued = list(runtime.mailbox)
                # The IDs must survive a crash after the session commit.
                self._write_snapshot(self._snapshot_locked())
            if runtime.guard_stopped_start:
                runtime.turn_settled.clear()
            self._protected_inflight.add(agent_id)
        items = [self._message_to_session_item(message) for message in queued]
        try:
            async with session_write_lock(session):
                if items:
                    if isinstance(session, _PooledConnectionSession):
                        ids = [message["_delivery_id"] for message in queued]
                        items = await session.add_mailbox_messages(items, ids)
                    else:
                        await session.add_items(items)
            async with self._lock:
                self._finish_mailbox_delivery_locked(agent_id, runtime, queued, count, stop_epoch)
        except BaseException:
            async with self._lock:
                if self.statuses.get(agent_id) == "stopped":
                    runtime.turn_settled.set()
            raise
        finally:
            async with self._lock:
                self._protected_inflight.discard(agent_id)
        return count, items if include_items else []

    async def _consume_protected(
        self, agent_id: str, *, include_items: bool
    ) -> tuple[int, list[Any]]:
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            if agent_id in self._protected_inflight or self._awaiting_stopped_runner_locked(
                agent_id, runtime
            ):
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
            ids: list[str] = []
            for message in queued:
                if message.get("from") == "user" and message.get("type") == "chat":
                    mid = message.get("id")
                    if not isinstance(mid, str) or not mid:
                        raise ValueError("protected chat message requires an ID")
                    ids.append("chat:" + mid)
                else:
                    mid = message.get("_delivery_id")
                    if not isinstance(mid, str) or not mid:
                        raise ValueError("protected mailbox entry requires a delivery ID")
                    ids.append("mailbox:" + mid)
            if not self._claim_mailbox_delivery_locked(agent_id, runtime):
                return 0, []
            stop_epoch = runtime.stop_epoch
            self._protected_inflight.add(agent_id)
        items = [self._message_to_session_item(message) for message in queued]
        try:
            async with session_write_lock(session):
                inserted = await session.add_protected_messages(items, ids)
            async with self._lock:
                self._finish_mailbox_delivery_locked(agent_id, runtime, queued, count, stop_epoch)
        except BaseException:
            async with self._lock:
                if self.statuses.get(agent_id) == "stopped":
                    runtime.turn_settled.set()
            raise
        finally:
            async with self._lock:
                self._protected_inflight.discard(agent_id)
        return count, inserted if include_items else []

    def _finish_mailbox_delivery_locked(
        self,
        agent_id: str,
        runtime: AgentRuntime,
        queued: list[dict[str, Any]],
        count: int,
        stop_epoch: int,
    ) -> None:
        if runtime.mailbox[: len(queued)] != queued:
            raise RuntimeError("Agent mailbox changed during delivery")
        before_count = self.pending_counts.get(agent_id, 0)
        before_cutoff = runtime.stop_pending_count
        before_status = self.statuses.get(agent_id)
        del runtime.mailbox[: len(queued)]
        self.pending_counts[agent_id] = max(0, before_count - count)
        if runtime.stop_pending_count is not None:
            if runtime.stop_epoch == stop_epoch and runtime.stop_pending_count < count:
                runtime.stop_pending_count = None
                if self.statuses.get(agent_id) == "stopped":
                    self.statuses[agent_id] = "waiting"
            else:
                runtime.stop_pending_count -= count
        try:
            self._write_snapshot(self._snapshot_locked())
        except BaseException:
            runtime.mailbox = queued + runtime.mailbox
            self.pending_counts[agent_id] = before_count
            runtime.stop_pending_count = before_cutoff
            if before_status is not None:
                self.statuses[agent_id] = before_status
            raise

    async def request_stop(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id not in self.statuses:
                return
            self.statuses[agent_id] = "stopped"
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            runtime.wait_generation += 1
            runtime.stop_epoch += 1
            if runtime.guard_stopped_start or (
                self.parent_of.get(agent_id) is not None and runtime.task is None
            ):
                runtime.stop_pending_count = self.pending_counts.get(agent_id, 0)
            runtime.wake.set()
            stream = runtime.stream
        if stream is not None:
            stream.cancel(mode="after_turn")
        await self._maybe_snapshot()

    async def cancel_descendants(self, agent_id: str) -> None:
        """Stop every live descendant, leaves-first, then hard-cancel what is still running.

        A bounded graceful nudge goes out first — the same ``mode="after_turn"`` cancel
        ``request_stop`` sends its stream, so a descendant mid-turn gets a chance to finish
        it: queue_finding and promote_finding persist as they run, so a turn that reaches
        either before this grace period runs out keeps what it wrote. Unlike
        ``request_stop``, this does not flip the descendant's status to ``stopped``: this
        path runs on every exit, resumable ones included (a worker crash, a rate limit),
        and a resumable child's status must stay ``running``/``waiting``/``budget_paused``
        or headless resume skips it (see ``runner.py``'s resume gate). Anything not settled
        by the grace period is hard-cancelled as before, from a ``finally`` so a failure in
        the graceful pass can never skip it — this path runs on a clean finish too and must
        never hang on, or fail to cancel, a descendant that will not settle.

        Requests shutdown itself rather than trusting a caller to have done it already: a
        cancellation during ``respawn_subagents`` can reach here before
        ``_run_root_until_fatal`` ever calls ``request_shutdown``, and every live
        descendant's own cycle/compaction/stream-resume checks read that flag to refuse
        fresh work during the grace period below.
        """
        self.request_shutdown()
        async with self._lock:
            live = [
                aid
                for aid in reversed(self._subtree_order_locked(agent_id))
                if (task := self.runtimes.get(aid, AgentRuntime()).task) is not None
                and not task.done()
            ]
        if not live:
            return
        try:
            async with self._lock:
                streams = [self.runtimes.get(aid, AgentRuntime()).stream for aid in live]
            for stream in streams:
                if stream is None:
                    continue
                try:
                    stream.cancel(mode="after_turn")
                except Exception:
                    # One misbehaving stream must not cost every other live
                    # descendant its own grace window, nor escape to the caller
                    # (_run_root_until_fatal's cleanup) and skip the hard-cancel
                    # backstop below, or its own root/audit-handoff joins.
                    logger.exception("graceful cancel failed for a descendant of %s", agent_id)
            join_timeout = _CANCEL_DESCENDANTS_GRACE_S / len(live)
            for aid in live:
                await self._join_settled_or_done(aid, join_timeout)
        finally:
            tasks = []
            async with self._lock:
                for aid in live:
                    task = self.runtimes.get(aid, AgentRuntime()).task
                    if task is not None and not task.done():
                        tasks.append(task)
            for task in tasks:
                if not task.cancelling():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

    async def _join_settled_or_done(self, agent_id: str, timeout: float) -> None:
        """Wait, bounded, for the agent's turn to settle or its task to end, whichever
        first - returning at once when either already has. A turn can end without ever
        settling (a cancelled stream raises before ``mark_turn_settled`` runs), so waiting
        on the settle event alone could run out this whole timeout after the task is
        already gone; waiting on the task alone makes the same mistake for an agent whose
        turn already settled but whose task keeps running (an interactive agent parks in
        wait_for_message rather than exiting)."""
        async with self._lock:
            runtime = self.runtimes.get(agent_id)
            task = runtime.task if runtime else None
            event = runtime.turn_settled if runtime else None
        if event is None or event.is_set() or (task is not None and task.done()):
            return
        waiters: set[asyncio.Future[Any]] = {asyncio.ensure_future(event.wait())}
        if task is not None:
            waiters.add(task)
        pending = waiters
        try:
            _done, pending = await asyncio.wait(
                waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            # Runs even if asyncio.wait itself is cancelled from outside (pending
            # then still holds every waiter, since none of them completed), so the
            # event.wait() future this method creates is never leaked running.
            for fut in pending:
                if fut is not task:
                    fut.cancel()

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
            stopped = self.statuses.get(agent_id) == "stopped"
        if stopped:
            stream.cancel(mode="immediate")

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
            "provider_refusals": dict(self.provider_refusals),
            "withheld_answers": dict(self.withheld_answers),
            "provider_refusal_streak": dict(self.provider_refusal_streak),
            "answered": sorted(self.answered),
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
                        and m.get("type") in {"chat", "resume_instruction"}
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
            self.provider_refusals = {
                str(aid): n
                for aid, n in snap.get("provider_refusals", {}).items()
                if isinstance(n, int)
            }
            self.withheld_answers = {
                str(aid): n
                for aid, n in snap.get("withheld_answers", {}).items()
                if isinstance(n, int)
            }
            self.provider_refusal_streak = {
                str(aid): n
                for aid, n in snap.get("provider_refusal_streak", {}).items()
                if isinstance(n, int)
            }
            # A snapshot from before this was kept does not say, so its agents keep the longer limit.
            self.answered = {str(aid) for aid in snap.get("answered", self.statuses)}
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


def _queued_message(message: dict[str, Any], protected: bool) -> dict[str, Any]:
    queued = dict(message)
    if protected and message.get("from") == "user" and message.get("type") == "chat":
        if not isinstance(message.get("id"), str) or not message["id"]:
            raise ValueError("protected chat message requires an ID")
    else:
        queued["_delivery_id"] = uuid.uuid4().hex
    return queued


def coordinator_from_context(ctx: dict[str, Any]) -> AgentCoordinator | None:
    coordinator = ctx.get("coordinator")
    return coordinator if isinstance(coordinator, AgentCoordinator) else None
