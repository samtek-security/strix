# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Per-run coverage ledger — mirrored to {state_dir}/coverage.json.

Findings answer "what did we find". Coverage answers "what did we look at,
and how did each one close" — the negative space a client report needs in
order to be trustworthy. Every agent records the surfaces it reviewed; the
root agent reconciles them at the end of the scan.

Entries here are **agent-reported**: an agent's own account of what it
assessed. ``strix.report.coverage`` pairs them with machine-observed facts
(which agents ran, which skills they carried, how the run terminated) and
labels the provenance of each, so a reader can tell a self-report from an
observation. The runtime mirror under ``{state_dir}`` exists for resume; the
client-facing artifact is ``{run_dir}/coverage.json``.

Route discovery lives in the same ledger but is not a security conclusion: a
discovery row says which routes and artifacts a reviewer looked for, never
whether anything reachable was tested. The vocabulary and the per-target state
machine are in :mod:`strix.tools.coverage.discovery`; this module owns the
storage, and :func:`reconcile_discovery` is the only writer of discovery gaps.
"""

from __future__ import annotations

import asyncio
import json
import logging
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.tools.coverage.discovery import (
    DISCOVERY_COMPLETE,
    DISCOVERY_GAP_PRECEDENCE,
    DISCOVERY_GAP_REASONS,
    DISCOVERY_RISK_AREA,
    DISCOVERY_SURFACE,
    SCOPE_CONFLICT,
    checklist_errors,
    checklist_evidence,
    discovery_payload,
    discovery_target,
    is_discovery_entry,
    nonempty_strings,
    parse_absent_artifacts,
    recorded_enumeration,
    state_from_entries,
    superseded_history,
)


logger = logging.getLogger(__name__)


_coverage_storage: dict[str, dict[str, Any]] = {}
_coverage_lock = threading.RLock()
_coverage_path: Path | None = None
_ENTRY_ID_GENERATION_ATTEMPTS = 1024
_EVIDENCE_PREVIEW_CHARS = 240

VALID_OUTCOMES: tuple[str, ...] = (
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
)

_OUTCOMES_REQUIRING_EVIDENCE = frozenset({"ruled_out", "not_applicable", "needs_follow_up"})


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _discovery_row_locked(target: str) -> tuple[str, dict[str, Any]] | None:
    """The ledger row holding discovery state for exactly *target*; callers hold the lock."""
    key = target.strip()
    for entry_id, entry in _coverage_storage.items():
        if entry.get("risk_area") == DISCOVERY_RISK_AREA and discovery_target(entry) == key:
            return entry_id, entry
    return None


def discovery_state(target: str) -> dict[str, Any]:
    """What the live ledger lets this run say about route discovery for *target*."""
    return state_from_entries(get_coverage_entries(), target)


def discovery_is_complete(target: str) -> bool:
    """Whether *target* carries an accepted discovery checklist."""
    return discovery_state(target)["status"] == DISCOVERY_COMPLETE


def _caller_identity(ctx: RunContextWrapper) -> tuple[str | None, str | None]:
    """Return the (agent_id, agent_name) of the agent invoking this tool."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    raw_agent_id = inner.get("agent_id")
    agent_id = raw_agent_id if isinstance(raw_agent_id, str) else None
    agent_name: str | None = None
    coordinator = inner.get("coordinator")
    if agent_id is not None and coordinator is not None:
        names = getattr(coordinator, "names", {})
        if isinstance(names, dict):
            raw_agent_name = names.get(agent_id)
            agent_name = raw_agent_name if isinstance(raw_agent_name, str) else None
    return agent_id, agent_name


def _generate_entry_id() -> str | None:
    """Allocate an unused entry id. Callers must already hold ``_coverage_lock``."""
    for _ in range(_ENTRY_ID_GENERATION_ATTEMPTS):
        entry_id = uuid.uuid4().hex[:6]
        if entry_id not in _coverage_storage:
            return entry_id
    return None


def hydrate_coverage_from_disk(state_dir: Path) -> None:
    global _coverage_path  # noqa: PLW0603
    _coverage_path = state_dir / "coverage.json"
    with _coverage_lock:
        _coverage_storage.clear()
        if not _coverage_path.exists():
            return
        try:
            data = json.loads(_coverage_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "coverage.json at %s is unreadable; starting with empty coverage",
                _coverage_path,
            )
            return
        if not isinstance(data, dict):
            return
        _coverage_storage.update(
            {
                eid: entry
                for eid, entry in data.items()
                if isinstance(eid, str) and isinstance(entry, dict)
            }
        )
        logger.info(
            "coverage hydrated from %s (%d entr(ies))",
            _coverage_path,
            len(_coverage_storage),
        )


def _persist_locked() -> None:
    """Mirror the ledger to disk. Callers must already hold ``_coverage_lock``.

    Serialization and the rename happen in one critical section. Releasing
    the lock in between would let a writer holding an older serialization win
    the rename and silently roll back a concurrent agent's entry, so the
    ledger would hydrate short on resume.
    """
    path = _coverage_path
    if path is None:
        return
    try:
        payload = json.dumps(_coverage_storage, ensure_ascii=False, default=str)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except Exception:
        logger.exception("coverage persist to %s failed", path)


def get_coverage_entries() -> list[dict[str, Any]]:
    """Return every coverage entry, newest last. Used by ``finish_scan``."""
    with _coverage_lock:
        entries = [{**entry, "entry_id": eid} for eid, entry in _coverage_storage.items()]
    entries.sort(key=lambda e: str(e.get("created_at", "")))
    return entries


def outcome_counts() -> dict[str, int]:
    """Count every coverage entry per outcome, in the canonical outcome order.

    This is the agents' own view of the ledger, so it counts the discovery rows
    that ``list_coverage`` lists. Report and finish consumers want
    :func:`security_outcome_counts` instead.
    """
    counts: dict[str, int] = {}
    for entry in get_coverage_entries():
        outcome = str(entry.get("outcome", "")).lower()
        counts[outcome] = counts.get(outcome, 0) + 1
    return {o: counts[o] for o in VALID_OUTCOMES if o in counts}


def security_outcome_counts() -> dict[str, int]:
    """Count the assessed security surfaces per outcome, discovery rows excluded.

    A discovery row says which routes were looked for, never whether anything
    reachable was tested. Counting one as ``no_issue_found`` would let a run that
    recorded discovery and nothing else publish a clean security result.
    """
    counts: dict[str, int] = {}
    for entry in get_coverage_entries():
        if is_discovery_entry(entry):
            continue
        outcome = str(entry.get("outcome", "")).lower()
        counts[outcome] = counts.get(outcome, 0) + 1
    return {o: counts[o] for o in VALID_OUTCOMES if o in counts}


def assessed_entries() -> list[dict[str, Any]]:
    """Every ledger row that states a security conclusion, newest last."""
    return [entry for entry in get_coverage_entries() if not is_discovery_entry(entry)]


def _validate(
    *, surface: str, risk_area: str, outcome: str, evidence: str
) -> tuple[str, list[str]]:
    errors: list[str] = []
    if not surface.strip():
        errors.append("surface cannot be empty - name the endpoint, route, file, or component")
    if not risk_area.strip():
        errors.append("risk_area cannot be empty - name what you were testing for")
    normalized = outcome.strip().lower().replace("-", "_").replace(" ", "_")
    if normalized not in VALID_OUTCOMES:
        errors.append(f"Invalid outcome: {outcome!r}. Must be one of: {list(VALID_OUTCOMES)}")
    elif normalized in _OUTCOMES_REQUIRING_EVIDENCE and not evidence.strip():
        errors.append(
            f"evidence is required for outcome '{normalized}' - name the specific control, "
            "the reason it does not apply, or what is still missing"
        )
    return normalized, errors


def _duplicate_of_locked(surface: str, risk_area: str) -> tuple[str, dict[str, Any]] | None:
    """Find an existing row for this exact surface and risk area.

    Callers must already hold ``_coverage_lock``. The uniqueness check and the
    insertion that depends on it have to be one critical section: otherwise
    two agents recording the same surface concurrently both see "no
    duplicate", and the ledger ends up with exactly the parallel rows this
    rejection exists to prevent.

    Discovery rows are skipped. They are keyed on their exact target by
    :func:`_discovery_row_locked`, and case-folding them here would make
    ``/API`` collide with ``/api``.
    """
    key = (surface.strip().lower(), risk_area.strip().lower())
    for entry_id, entry in _coverage_storage.items():
        if is_discovery_entry(entry):
            continue
        existing = (
            str(entry.get("surface", "")).strip().lower(),
            str(entry.get("risk_area", "")).strip().lower(),
        )
        if existing == key:
            return entry_id, dict(entry)
    return None


def _record_impl(
    *,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    if risk_area.strip().casefold() == DISCOVERY_RISK_AREA:
        return {
            "success": False,
            "error": (
                f"'{DISCOVERY_RISK_AREA}' is recorded with record_discovery, which "
                "carries the structured per-target evidence. A free-text row here would "
                "sit in the report as a security conclusion the scan never reached."
            ),
        }
    normalized, errors = _validate(
        surface=surface, risk_area=risk_area, outcome=outcome, evidence=evidence
    )
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    entry: dict[str, Any] = {
        "surface": surface.strip(),
        "risk_area": risk_area.strip(),
        "outcome": normalized,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    if evidence.strip():
        entry["evidence"] = evidence.strip()
    if agent_id:
        entry["agent_id"] = agent_id
    if agent_name:
        entry["agent_name"] = agent_name

    with _coverage_lock:
        duplicate = _duplicate_of_locked(surface, risk_area)
        if duplicate is not None:
            existing_id, existing = duplicate
            owner = existing.get("agent_name") or "another agent"
            return {
                "success": False,
                "error": (
                    f"'{surface.strip()}' ({risk_area.strip()}) already has coverage entry "
                    f"{existing_id}, recorded by {owner} as "
                    f"'{existing.get('outcome', '')}'. Two rows for one surface leave the "
                    "report showing a stale conclusion beside its replacement. If your "
                    "review reached a different conclusion, move that entry with "
                    f"update_coverage(entry_id='{existing_id}', ...) and say in evidence "
                    "what changed. If you reviewed something genuinely different, name the "
                    "surface or risk area more precisely and record it again."
                ),
                "existing_entry_id": existing_id,
                "existing_outcome": existing.get("outcome", ""),
            }

        entry_id = _generate_entry_id()
        if entry_id is None:
            return {"success": False, "error": "Could not allocate a coverage entry id"}
        _coverage_storage[entry_id] = entry
        _persist_locked()
    logger.info(
        "Coverage recorded: id=%s outcome=%s surface=%s",
        entry_id,
        normalized,
        entry["surface"],
    )
    return {
        "success": True,
        "entry_id": entry_id,
        "outcome": normalized,
        "message": f"Coverage recorded for '{entry['surface']}' ({normalized})",
    }


def _record_discovery_impl(
    *,
    target: str,
    wordlist_entries: int,
    gateway_evidence: list[str],
    nested_paths: list[str],
    parameters_tested: list[str],
    method_matrix: list[str],
    static_documents: list[str],
    static_scripts: list[str],
    absent_artifacts: list[str] | None = None,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    absent, absent_errors = parse_absent_artifacts(absent_artifacts)
    if absent_errors:
        return {
            "success": False,
            "error": "Declared absences are not usable",
            "errors": absent_errors,
        }

    discovery: dict[str, Any] = {
        "target": target.strip(),
        "status": DISCOVERY_COMPLETE,
        "wordlist_entries": wordlist_entries,
        "gateway_evidence": nonempty_strings(gateway_evidence),
        "nested_paths": nonempty_strings(nested_paths),
        "parameters_tested": nonempty_strings(parameters_tested),
        "method_matrix": nonempty_strings(method_matrix),
        "static_documents": nonempty_strings(static_documents),
        "static_scripts": nonempty_strings(static_scripts),
    }
    if absent:
        discovery["absent"] = absent
    errors = checklist_errors(discovery)
    if errors:
        return {"success": False, "error": "Discovery checklist is incomplete", "errors": errors}

    entry: dict[str, Any] = {
        "surface": f"{DISCOVERY_SURFACE}: {target.strip()}",
        "risk_area": DISCOVERY_RISK_AREA,
        "outcome": "no_issue_found",
        "evidence": checklist_evidence(discovery),
        "discovery": discovery,
        "created_at": _now(),
    }
    if agent_id:
        entry["agent_id"] = agent_id
    if agent_name:
        entry["agent_name"] = agent_name

    with _coverage_lock:
        return _place_checklist_locked(target.strip(), entry)


def _place_checklist_locked(target: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Put a validated checklist into the ledger; callers hold the lock.

    One row per target, so a second checklist for a target that already has one
    is an error rather than a parallel row: the report would otherwise carry two
    accounts of the same discovery and no way to tell which one holds.
    """
    found = _discovery_row_locked(target)
    if found is None:
        entry_id = _generate_entry_id()
        if entry_id is None:
            return {"success": False, "error": "Could not allocate a discovery entry id"}
        _coverage_storage[entry_id] = entry
        _persist_locked()
        logger.info("Discovery checklist recorded: id=%s target=%s", entry_id, target)
        return {"success": True, "entry_id": entry_id, "message": _recorded_message(target)}

    entry_id, row = found
    status = discovery_payload(row).get("status")
    if status == DISCOVERY_COMPLETE:
        return {
            "success": False,
            "error": (
                f"A discovery checklist is already recorded for {target} as entry "
                f"{entry_id}. If later work invalidated it, reopen it with "
                f"update_coverage(entry_id='{entry_id}', outcome='needs_follow_up', "
                "evidence='<what changed>') and then record the corrected checklist."
            ),
            "existing_entry_id": entry_id,
        }
    if status == "out_of_scope":
        # Evidence gathered past a boundary the user set is not coverage, so the
        # ledger will not hold it even when a worker offers it.
        return {
            "success": False,
            "error": (
                f"Route enumeration for {target} is outside the user-authorized scope, so "
                "no checklist can be recorded against it. Stop enumerating this target and "
                "report the restriction as the gap it is."
            ),
            "existing_entry_id": entry_id,
        }

    entry["history"] = superseded_history(row)
    entry["created_at"] = row.get("created_at", entry["created_at"])
    entry["updated_at"] = _now()
    _coverage_storage[entry_id] = entry
    _persist_locked()
    logger.info("Discovery checklist corrected: id=%s target=%s", entry_id, target)
    return {
        "success": True,
        "entry_id": entry_id,
        "corrected": True,
        "message": _recorded_message(target),
    }


def _recorded_message(target: str) -> str:
    return (
        f"Discovery checklist recorded for {target}. It reports the routes and artifacts "
        "you examined; it is not evidence that no undiscovered routes remain, so do not "
        "write the report as though the route space were exhausted."
    )


def _gap_rank(status: str) -> int:
    """How strong a gap claim is; lower is stronger. An unknown status is weakest."""
    try:
        return DISCOVERY_GAP_PRECEDENCE.index(status)
    except ValueError:
        return len(DISCOVERY_GAP_PRECEDENCE)


def _gap_status(
    target: str,
    *,
    out_of_scope: set[str],
    documented_gaps: dict[str, str],
    reserve_stopped: bool,
) -> str | None:
    """The reason *target* carries no publishable checklist, or None when it does."""
    if target in out_of_scope:
        return "out_of_scope"
    if discovery_is_complete(target):
        return None
    if target in documented_gaps:
        return "unavailable"
    return "reserve_stopped" if reserve_stopped else "unfinished"


def _supersedes(*, status: str, reason: str, previous_status: str, previous_reason: str) -> bool:
    """Whether this pass may replace the reason already on *target*'s row.

    Two one-way rules. A weaker claim never displaces a stronger one, or a second
    reconciliation would turn the user's authorization boundary back into an
    ordinary unfinished item and let a checklist be recorded against an excluded
    target. And the generic fallback for a status never displaces a reason
    somebody actually stated at that same status, or "a newly observed route
    invalidated the method matrix" would become boilerplate.
    """
    if not previous_status or previous_status == DISCOVERY_COMPLETE:
        return True
    if _gap_rank(status) < _gap_rank(previous_status):
        return True
    if status != previous_status:
        return False
    return reason != previous_reason and reason != DISCOVERY_GAP_REASONS.get(status)


def _write_discovery_gap_locked(
    *,
    target: str,
    status: str,
    reason: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    """Put *target*'s row into *status*, unless the row already says something stronger."""
    found = _discovery_row_locked(target)
    result: dict[str, Any] = {"target": target, "status": status, "detail": reason}

    if found is None:
        entry_id = _generate_entry_id()
        if entry_id is None:
            result["recorded"] = False
            result["error"] = f"could not allocate a discovery entry id for {target}"
            return result
        _coverage_storage[entry_id] = _discovery_gap_entry(
            target=target,
            status=status,
            reason=reason,
            conflict="",
            agent_id=agent_id,
            agent_name=agent_name,
        )
        result["recorded"] = True
        result["entry_id"] = entry_id
        return result

    entry_id, row = found
    # The validated state, not the row's own claim: a record that says
    # ``complete`` without the evidence to support it must not be treated as a
    # checklist here either.
    previous_state = state_from_entries([row], target)
    previous_status = str(previous_state["status"])
    # The validated detail, for the same reason as the status. A record that
    # claims completion without supporting it still carries "Discovery
    # checklist completed" as its evidence, and keeping that would publish it
    # under the report's route discovery limitations.
    previous_reason = str(previous_state["detail"])
    conflict = (
        SCOPE_CONFLICT
        if status == "out_of_scope" and recorded_enumeration(row)
        else str(discovery_payload(row).get("conflict", ""))
    )

    if not _supersedes(
        status=status,
        reason=reason,
        previous_status=previous_status,
        previous_reason=previous_reason,
    ):
        result["status"] = previous_status
        result["detail"] = previous_reason or reason
        if conflict:
            result["conflict"] = conflict
        result["recorded"] = True
        result["entry_id"] = entry_id
        result["unchanged"] = True
        return result

    entry = _discovery_gap_entry(
        target=target,
        status=status,
        reason=reason,
        conflict=conflict,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    entry["history"] = superseded_history(row)
    entry["created_at"] = row.get("created_at", entry["created_at"])
    entry["updated_at"] = _now()
    _coverage_storage[entry_id] = entry
    if conflict:
        result["conflict"] = conflict
    result["recorded"] = True
    result["entry_id"] = entry_id
    result["superseded_status"] = previous_status
    return result


def _discovery_gap_entry(
    *,
    target: str,
    status: str,
    reason: str,
    conflict: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    discovery: dict[str, Any] = {"target": target, "status": status}
    if conflict:
        discovery["conflict"] = conflict
    entry: dict[str, Any] = {
        "surface": f"{DISCOVERY_SURFACE}: {target}",
        "risk_area": DISCOVERY_RISK_AREA,
        "outcome": "needs_follow_up",
        "evidence": reason,
        "discovery": discovery,
        "created_at": _now(),
    }
    if agent_id:
        entry["agent_id"] = agent_id
    if agent_name:
        entry["agent_name"] = agent_name
    return entry


def reconcile_discovery(
    *,
    targets: list[str],
    documented_gaps: dict[str, str] | None = None,
    out_of_scope: set[str] | None = None,
    reserve_stopped: bool = False,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    """Bring the ledger in line with what the run can claim for each HTTP target.

    This never refuses and never blocks the caller: a target whose discovery is
    incomplete, for any reason, gets a ``needs_follow_up`` row naming the reason,
    and the report publishes the gap. Making the gap visible is the job; refusing
    the report only costs the customer the findings the run did produce.

    An explicit scope exclusion outranks everything, a checklist a worker
    recorded before the restriction was known included. That checklist moves to
    history and the row is flagged as a conflict, so the report shows both the
    boundary and the fact that evidence was gathered past it.

    Every write is reported back per target, so the caller can say what the
    ledger actually holds instead of assuming its own call landed.
    """
    gaps = documented_gaps or {}
    excluded = out_of_scope or set()
    states: list[dict[str, Any]] = []
    with _coverage_lock:
        for raw in targets:
            target = raw.strip()
            if not target:
                continue
            status = _gap_status(
                target,
                out_of_scope=excluded,
                documented_gaps=gaps,
                reserve_stopped=reserve_stopped,
            )
            if status is None:
                states.append(discovery_state(target))
                continue
            reason = gaps[target] if status == "unavailable" else DISCOVERY_GAP_REASONS[status]
            states.append(
                _write_discovery_gap_locked(
                    target=target,
                    status=status,
                    reason=reason,
                    agent_id=agent_id,
                    agent_name=agent_name,
                )
            )
        _persist_locked()

    summary: dict[str, Any] = {"targets": states}
    incomplete = [s["target"] for s in states if s["status"] != DISCOVERY_COMPLETE]
    if incomplete:
        summary["incomplete_targets"] = incomplete
    conflicts = [s["target"] for s in states if s.get("conflict")]
    if conflicts:
        summary["scope_conflicts"] = conflicts
    failed = [s["error"] for s in states if s.get("error")]
    if failed:
        summary["errors"] = failed
    return summary


def _reopen_discovery_locked(
    *,
    entry_id: str,
    existing: dict[str, Any],
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    """Reopen a discovery row. Closing one is ``record_discovery``'s job alone.

    Letting this path restore ``no_issue_found`` would close the row while its
    structured checklist still described the work the reopening invalidated, and
    the report would publish that checklist beside the conclusion that replaced
    it. So the only move available here is back to ``needs_follow_up``, and it
    takes the stale checklist out of the live row and into history.
    """
    target = discovery_target(existing)
    if discovery_payload(existing).get("status") == "out_of_scope":
        # A scope restriction is a boundary, not an open question, so reopening
        # it would quietly re-admit the enumeration the user forbade.
        return {
            "success": False,
            "error": (
                f"Route enumeration for {target or 'this target'} is outside the "
                "user-authorized scope. That is a fact about the engagement, not an open "
                "item, so it does not reopen. Report it as the gap it is."
            ),
            "entry_id": entry_id,
        }
    normalized = (outcome or "").strip().lower().replace("-", "_").replace(" ", "_")
    if normalized != "needs_follow_up":
        return {
            "success": False,
            "error": (
                f"Discovery completeness for {target or 'this target'} closes only through "
                "record_discovery, which carries the structured evidence. Move this row to "
                "'needs_follow_up' with what invalidated it, then record the corrected "
                "checklist."
            ),
            "entry_id": entry_id,
        }
    if not evidence.strip():
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "evidence is required for outcome 'needs_follow_up' - name what "
                "invalidated the recorded discovery evidence"
            ],
        }

    row: dict[str, Any] = {
        "surface": str(existing.get("surface") or f"{DISCOVERY_SURFACE}: {target}"),
        "risk_area": DISCOVERY_RISK_AREA,
        "outcome": "needs_follow_up",
        "evidence": evidence.strip(),
        "discovery": {"target": target, "status": "unfinished"},
        "created_at": str(existing.get("created_at") or _now()),
        "updated_at": _now(),
        "history": superseded_history(existing),
    }
    if agent_id:
        row["agent_id"] = agent_id
    if agent_name:
        row["agent_name"] = agent_name
    _coverage_storage[entry_id] = row
    _persist_locked()
    previous_outcome = str(existing.get("outcome", ""))
    logger.info("Discovery reopened: id=%s target=%s", entry_id, target)
    return {
        "success": True,
        "entry_id": entry_id,
        "previous_outcome": previous_outcome,
        "outcome": "needs_follow_up",
        "message": (
            f"Discovery completeness for {target} is reopened. The previous checklist is "
            "kept as history and no longer backs the report. Record the corrected "
            "checklist with record_discovery."
        ),
    }


def _update_impl(
    *,
    entry_id: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    key = (entry_id or "").strip()
    with _coverage_lock:
        existing = _coverage_storage.get(key)
        if existing is None:
            return {
                "success": False,
                "error": (
                    f"No coverage entry {entry_id!r}. Call list_coverage to find the "
                    "entry you mean - filter by surface if you only know the name."
                ),
            }
        surface = str(existing.get("surface", ""))
        if surface.strip().casefold() == "class-skip":
            return {
                "success": False,
                "error": (
                    "A class skip is a historical self-report. "
                    "Record later review on its actual surface."
                ),
            }
        if is_discovery_entry(existing):
            return _reopen_discovery_locked(
                entry_id=key,
                existing=existing,
                outcome=outcome,
                evidence=evidence,
                agent_id=agent_id,
                agent_name=agent_name,
            )
        risk_area = str(existing.get("risk_area", ""))
        normalized, errors = _validate(
            surface=surface, risk_area=risk_area, outcome=outcome, evidence=evidence
        )
        if errors:
            return {"success": False, "error": "Validation failed", "errors": errors}

        previous_outcome = str(existing.get("outcome", ""))
        superseded: dict[str, Any] = {
            "outcome": previous_outcome,
            "recorded_at": existing.get("created_at", ""),
        }
        if existing.get("evidence"):
            superseded["evidence"] = existing["evidence"]
        if existing.get("agent_name"):
            superseded["agent_name"] = existing["agent_name"]
        history = existing.get("history")
        existing["history"] = [*history, superseded] if isinstance(history, list) else [superseded]

        existing["outcome"] = normalized
        existing["updated_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        if evidence.strip():
            existing["evidence"] = evidence.strip()
        if agent_id:
            existing["agent_id"] = agent_id
        if agent_name:
            existing["agent_name"] = agent_name
        _persist_locked()
    logger.info(
        "Coverage updated: id=%s %s -> %s surface=%s",
        key,
        previous_outcome,
        normalized,
        surface,
    )
    return {
        "success": True,
        "entry_id": key,
        "previous_outcome": previous_outcome,
        "outcome": normalized,
        "message": (
            f"'{surface}' ({risk_area}) moved from {previous_outcome} to {normalized}. "
            "The previous state is kept as history."
        ),
    }


def _list_impl(
    *, outcome: str | None, surface: str | None, caller_agent_id: str | None
) -> dict[str, Any]:
    normalized_outcome: str | None = None
    if outcome and outcome.strip():
        normalized_outcome = outcome.strip().lower().replace("-", "_").replace(" ", "_")
        if normalized_outcome not in VALID_OUTCOMES:
            return {
                "success": False,
                "error": f"Invalid outcome: {outcome!r}. Must be one of: {list(VALID_OUTCOMES)}",
            }

    entries: list[dict[str, Any]] = []
    for entry in get_coverage_entries():
        if normalized_outcome and entry.get("outcome") != normalized_outcome:
            continue
        if surface and surface.strip().lower() not in str(entry.get("surface", "")).lower():
            continue
        listing = {
            "entry_id": entry.get("entry_id"),
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "outcome": entry.get("outcome", ""),
            "created_at": entry.get("created_at", ""),
        }
        evidence = str(entry.get("evidence", ""))
        if evidence:
            listing["evidence"] = (
                f"{evidence[:_EVIDENCE_PREVIEW_CHARS].rstrip()}..."
                if len(evidence) > _EVIDENCE_PREVIEW_CHARS
                else evidence
            )
        agent_name = entry.get("agent_name")
        if agent_name:
            listing["agent_name"] = agent_name
        history = entry.get("history")
        if isinstance(history, list) and history:
            listing["previous_outcomes"] = [str(h.get("outcome", "")) for h in history]
        if caller_agent_id is not None and entry.get("agent_id") == caller_agent_id:
            listing["by_you"] = True
        entries.append(listing)

    return {
        "success": True,
        "entries": entries,
        "filtered_count": len(entries),
        "total_count": len(_coverage_storage),
        "outcome_counts": outcome_counts(),
    }


@function_tool(timeout=30)
async def record_coverage(
    ctx: RunContextWrapper,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str = "",
) -> str:
    """Record that you reviewed a surface, and how that review closed.

    A scan that only reports findings cannot answer the question every
    client asks: *what did you actually check?* This tool captures that
    negative space. Record an entry whenever you finish assessing a
    surface for a risk — including (especially including) when you found
    nothing.

    Record coverage as you go, not in a batch at the end. Entries are
    shared across every agent in the scan, and the root agent reconciles
    them into the final report.

    Coverage is not append-only bookkeeping: if this surface and risk
    already have an entry — yours or another agent's — this call is
    rejected and returns that entry's id, because two rows for one
    surface leave the report showing a stale conclusion next to its
    replacement. Call ``update_coverage`` on the id it hands you
    instead. Resolving somebody else's ``needs_follow_up`` is exactly
    that case.

    **Outcomes** (pick exactly one):

    - ``reported`` — you confirmed an issue and filed a report for it.
    - ``no_issue_found`` — you tested this properly and found nothing.
    - ``ruled_out`` — you had a specific candidate and disproved it. The
      ``evidence`` must name the control that makes it safe, at a
      location, and confirm it runs on every attacker-reachable path.
      "It looked fine" is not ``ruled_out``.
    - ``not_applicable`` — this risk cannot apply here (e.g. no XML
      parsing on a surface, so no XXE). Say why in ``evidence``.
    - ``needs_follow_up`` — plausible but unresolved: you could not
      confirm it and could not name a control that rules it out. This is
      a legitimate outcome. Use it rather than quietly dropping a
      candidate, and name the gap in ``evidence`` (missing credentials,
      service you could not start, unconfirmed reachability).

    Never use ``no_issue_found`` or ``ruled_out`` to close something you
    were simply unsure about — that is ``needs_follow_up``. Missing
    information is not proof of safety.

    Args:
        surface: What you reviewed — an endpoint, route, parameter,
            file, component, or host (e.g. ``"POST /api/orders/{id}"``,
            ``"src/auth/session.py"``, ``"admin dashboard"``).
        risk_area: What you were testing it for (e.g. ``"IDOR /
            object-level authorization"``, ``"SQL injection"``,
            ``"SSRF"``).
        outcome: One of ``reported`` / ``no_issue_found`` /
            ``ruled_out`` / ``not_applicable`` / ``needs_follow_up``.
        evidence: How you know. Required for ``ruled_out``,
            ``not_applicable``, and ``needs_follow_up``; recommended
            otherwise. Keep it to a sentence or two — name the control,
            the test performed, or the missing piece.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _record_impl,
        surface=surface,
        risk_area=risk_area,
        outcome=outcome,
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def record_discovery(
    ctx: RunContextWrapper,
    target: str,
    wordlist_entries: int,
    gateway_evidence: list[str],
    nested_paths: list[str],
    parameters_tested: list[str],
    method_matrix: list[str],
    static_documents: list[str],
    static_scripts: list[str],
    absent_artifacts: list[str] | None = None,
) -> str:
    """Record the route discovery you performed against one authorized HTTP target.

    Call this once discovery is done. ``gateway_evidence`` names the gateway capture or
    request evidence for the wordlist run. Each other list names the concrete paths,
    parameters, route/method rows, documentation, and scripts you reviewed. Empty
    placeholders are refused, and a wordlist run below 50 entries cannot complete the
    record.

    **This records what you examined. It is not proof that nothing else exists.** A
    finite checklist, however honest, establishes the routes and artifacts you looked
    at and nothing beyond them, so never write the report as though the route space
    were exhausted.

    The record is per target and matched exactly, so each authorized target needs its
    own call. A target with no record is published as a discovery gap; it never blocks
    ``finish_scan``.

    Later work can invalidate a record. Reopen it with
    ``update_coverage(entry_id=..., outcome="needs_follow_up", evidence="<what changed>")``
    and then call this again with the corrected checklist. The previous version is kept
    as history.

    Args:
        target: Exact authorized HTTP target this evidence covers.
        wordlist_entries: Number of distinct wordlist entries sent through the gateway.
        gateway_evidence: Gateway request/capture ids or bounded query evidence for that run.
        nested_paths: Nested paths explicitly enumerated.
        parameters_tested: Query, path, body, header, or cookie parameters exercised.
        method_matrix: Concrete rows such as ``"/api/users: GET, POST, OPTIONS"``.
        static_documents: API documents, robots files, sitemaps, or equivalent reviewed.
        static_scripts: Client scripts or bundles reviewed for routes.
        absent_artifacts: Checklist fields that have nothing to review on this target,
            as ``"<field>: <reason>"`` — for example
            ``"static_scripts: the API serves JSON only and references no client bundle"``.
            Only ``nested_paths``, ``parameters_tested``, ``static_documents``, and
            ``static_scripts`` can be absent, and the reason is published with the
            record. Naming an artifact that does not exist would be the dishonest
            answer; leaving the list empty with no reason reads as work skipped.
    """
    agent_id, agent_name = _caller_identity(ctx)
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    authorized = set(nonempty_strings(inner.get("scan_web_targets")))
    if target.strip() not in authorized:
        return json.dumps(
            {
                "success": False,
                "error": "target must exactly match an authorized web application target",
                "authorized_web_targets": sorted(authorized),
            },
            ensure_ascii=False,
        )
    result = await asyncio.to_thread(
        _record_discovery_impl,
        target=target,
        wordlist_entries=wordlist_entries,
        gateway_evidence=gateway_evidence,
        nested_paths=nested_paths,
        parameters_tested=parameters_tested,
        method_matrix=method_matrix,
        static_documents=static_documents,
        static_scripts=static_scripts,
        absent_artifacts=absent_artifacts,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def update_coverage(
    ctx: RunContextWrapper,
    entry_id: str,
    outcome: str,
    evidence: str = "",
) -> str:
    """Change how an already-recorded surface closed.

    Coverage is shared across the whole agent tree, and a surface's
    state is not final when it is first written. Use this whenever
    later work changes the answer:

    - You picked up someone's ``needs_follow_up`` and resolved it —
      move it to ``reported``, ``ruled_out``, or ``no_issue_found``.
    - You had the credentials or running service the original agent
      lacked, and could finally test it properly.
    - You found the control that rules a candidate out, at a location,
      on every attacker-reachable path.
    - You went the other way: something recorded ``no_issue_found`` or
      ``ruled_out`` turns out to be exploitable, or the control you see
      does not cover the path you found. Move it back.

    The surface and risk area stay fixed — this is the same review,
    reaching a different conclusion. Do not record a fresh entry for a
    surface that already has one; that leaves a stale open item next to
    its own resolution. Find the id with ``list_coverage`` (filter by
    ``surface``), then update it.

    The previous outcome, evidence, and author are kept as history, so
    the ledger still shows that the surface was once open and who
    closed it.

    **Discovery completeness rows are the one exception.** Use this to
    reopen one — ``outcome="needs_follow_up"`` with what invalidated the
    recorded evidence — and then call ``record_discovery`` with the
    corrected checklist. This tool cannot close a discovery row, because
    doing so would leave the invalidated checklist in the report next to
    the conclusion that replaced it.

    Args:
        entry_id: The id of the entry to update, from ``list_coverage``.
        outcome: The new outcome — ``reported`` / ``no_issue_found`` /
            ``ruled_out`` / ``not_applicable`` / ``needs_follow_up``.
        evidence: How you know, now. Required for ``ruled_out``,
            ``not_applicable``, and ``needs_follow_up``. Say what
            changed, not just what you concluded — the reader needs to
            know why this closed differently the second time.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _update_impl,
        entry_id=entry_id,
        outcome=outcome,
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def list_coverage(
    ctx: RunContextWrapper,
    outcome: str | None = None,
    surface: str | None = None,
) -> str:
    """List coverage entries recorded so far in this scan.

    **For the orchestrator / root agent.** Use it to see which surfaces
    have been assessed, spot gaps before finishing, and pull the
    unresolved ``needs_follow_up`` rows into the final report. Leaf
    agents should record their own coverage and get on with testing.

    Returns each entry with its ``surface``, ``risk_area``, ``outcome``,
    evidence preview, and the agent that recorded it, plus
    ``outcome_counts`` across the whole scan.

    Args:
        outcome: Optional filter — one of ``reported`` /
            ``no_issue_found`` / ``ruled_out`` / ``not_applicable`` /
            ``needs_follow_up``. Filter on ``needs_follow_up`` before
            finishing the scan to see what is still open.
        surface: Optional case-insensitive substring filter on the
            surface name.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _list_impl, outcome=outcome, surface=surface, caller_agent_id=caller_agent_id
    )
    return json.dumps(result, ensure_ascii=False, default=str)
