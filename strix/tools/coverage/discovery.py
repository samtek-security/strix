# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Route-discovery vocabulary: the state a target can be in, and how it reads.

Split out from :mod:`strix.tools.coverage.tools` because the report layer needs
these definitions and must not import the agents SDK to get them: ``strix.report``
is imported while the engine's import warm-up thread may be walking that graph,
and two threads entering it from different modules deadlock (see
``tests/test_import_warmup.py``). Everything here is pure — constants, predicates,
and functions over ledger rows that were handed in. The ledger itself, and the
tools that write it, stay in :mod:`strix.tools.coverage.tools`.

The one claim this vocabulary refuses to express is route-space exhaustion. A
checklist, however complete, establishes the routes and artifacts a reviewer
examined and nothing past them.
"""

from __future__ import annotations

from typing import Any


DISCOVERY_SURFACE = "route-space discovery"
DISCOVERY_RISK_AREA = "discovery completeness"

#: A target carries an accepted discovery checklist.
DISCOVERY_COMPLETE = "complete"

#: Why a target carries no accepted checklist, strongest claim first.
#:
#: ``out_of_scope`` leads because it states a fact about the engagement rather
#: than about how far the run got: the user forbade enumeration, so it holds
#: however much evidence a worker gathered before the restriction was known.
#: The rest describe the run, and the more specific reason wins. ``unfinished``
#: is the fallback and never displaces a reason somebody stated.
#: ``invalid`` ranks just under an exclusion: a record that contradicts itself
#: is a stronger statement about this run than any reason describing how far it
#: got, and it must not be quietly replaced by one.
DISCOVERY_GAP_PRECEDENCE: tuple[str, ...] = (
    "out_of_scope",
    "invalid",
    "unavailable",
    "reserve_stopped",
    "unfinished",
)

DISCOVERY_GAP_REASONS: dict[str, str] = {
    "out_of_scope": "Route enumeration was outside the user-authorized scope.",
    "invalid": "The stored discovery record claims completion but does not support it.",
    "unavailable": "The target was unavailable for route discovery.",
    "reserve_stopped": "Discovery remained incomplete when the reporting reserve began.",
    "unfinished": "Discovery evidence was incomplete when the report was finalized.",
}

SCOPE_CONFLICT = (
    "A discovery checklist was recorded for this target before the scope "
    "restriction was declared. It is kept in history and does not support the "
    "report, because enumeration the user forbade cannot be published as coverage."
)

#: Checklist fields a reviewer may declare genuinely absent, with a reason. A
#: JSON-only API serves no client scripts, and naming one that does not exist
#: would be the dishonest answer. The others cannot be absent on a reachable
#: target: the wordlist run itself produces the gateway evidence, and a route
#: space always has at least one route/method row.
DISCOVERY_ABSENTABLE_FIELDS: frozenset[str] = frozenset(
    {"nested_paths", "parameters_tested", "static_documents", "static_scripts"}
)

_CHECKLIST: tuple[tuple[str, str], ...] = (
    ("gateway_evidence", "gateway evidence for the wordlist run is missing"),
    ("nested_paths", "nested paths were not tested"),
    ("parameters_tested", "parameters were not tested"),
    ("method_matrix", "the discovered-route method matrix is missing"),
    ("static_documents", "static documentation was not reviewed"),
    ("static_scripts", "static scripts were not reviewed"),
)

_MINIMUM_WORDLIST_ENTRIES = 50


def nonempty_strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


#: The one target type with a route space of its own. ``build_scope_context``
#: already expands an ``api_spec`` into one of these.
WEB_APPLICATION = "web_application"


def web_target_names(authorized_targets: Any) -> list[str]:
    """The targets route discovery can apply to, in the scan's own spelling.

    Type decides, never the spelling. A repository authorized without a
    workspace subdirectory is named by its remote URL, so a scheme check reads
    it as a live web target and the run would publish a discovery gap against
    the Git host, or accept enumeration evidence for it. Nobody authorized
    either. Every consumer that keys discovery state on a target resolves it
    here, so the finish tool and the coverage artifact owe evidence for the same
    set.
    """
    if not isinstance(authorized_targets, list):
        return []
    names: list[str] = []
    for target in authorized_targets:
        if not isinstance(target, dict) or target.get("type") != WEB_APPLICATION:
            continue
        value = str(target.get("workspace_path") or target.get("value") or "").strip()
        if value and value not in names:
            names.append(value)
    return names


def parse_absent_artifacts(items: list[str] | None) -> tuple[dict[str, str], list[str]]:
    """Parse ``"<field>: <reason>"`` declarations of genuinely absent artifacts."""
    absent: dict[str, str] = {}
    errors: list[str] = []
    for item in items or []:
        field, _, reason = str(item).partition(":")
        field = field.strip()
        reason = reason.strip()
        if field not in DISCOVERY_ABSENTABLE_FIELDS:
            errors.append(
                f"{item!r} does not name a field that can be absent. Use "
                f"'<field>: <reason>' with one of {sorted(DISCOVERY_ABSENTABLE_FIELDS)}"
            )
        elif not reason:
            errors.append(f"declaring {field} absent needs a reason after the colon")
        else:
            absent[field] = reason
    return absent, errors


def checklist_errors(record: Any) -> list[str]:
    """Name every checklist item neither covered nor declared absent with a reason."""
    if not isinstance(record, dict):
        return ["discovery record is missing"]
    errors: list[str] = []
    wordlist_entries = record.get("wordlist_entries")
    if isinstance(wordlist_entries, bool) or not isinstance(wordlist_entries, int):
        errors.append("wordlist_entries must be an integer")
    elif wordlist_entries < _MINIMUM_WORDLIST_ENTRIES:
        errors.append(f"wordlist_entries must be at least {_MINIMUM_WORDLIST_ENTRIES}")
    raw_absent = record.get("absent")
    absent = raw_absent if isinstance(raw_absent, dict) else {}
    for field, message in _CHECKLIST:
        if nonempty_strings(record.get(field)):
            continue
        if field in DISCOVERY_ABSENTABLE_FIELDS and str(absent.get(field, "")).strip():
            continue
        errors.append(message)
    return errors


def discovery_payload(entry: dict[str, Any]) -> dict[str, Any]:
    discovery = entry.get("discovery")
    return discovery if isinstance(discovery, dict) else {}


def discovery_target(entry: dict[str, Any]) -> str:
    return str(discovery_payload(entry).get("target", ""))


def is_discovery_entry(entry: dict[str, Any]) -> bool:
    """Whether *entry* is discovery bookkeeping rather than an assessed security surface."""
    return "discovery" in entry or entry.get("risk_area") == DISCOVERY_RISK_AREA


def checklist_evidence(discovery: dict[str, Any]) -> str:
    """State what the checklist covered, and what it does not establish."""
    counted = "; ".join(
        [
            f"{discovery['wordlist_entries']} wordlist entries through the gateway",
            f"{len(discovery['nested_paths'])} nested paths",
            f"{len(discovery['parameters_tested'])} parameters",
            f"{len(discovery['method_matrix'])} route/method rows",
            f"{len(discovery['static_documents'])} static documents",
            f"{len(discovery['static_scripts'])} static scripts",
        ]
    )
    absent = discovery.get("absent")
    declared = ""
    if isinstance(absent, dict) and absent:
        declared = " Declared absent: " + "; ".join(
            f"{field} ({reason})" for field, reason in sorted(absent.items())
        )
    return (
        f"Discovery checklist completed: {counted}.{declared} This records the routes "
        "and artifacts examined; it does not establish that no undiscovered routes remain."
    )


def superseded_history(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Push *row*'s current state onto its history, keeping its structured evidence."""
    superseded: dict[str, Any] = {
        "outcome": str(row.get("outcome", "")),
        "evidence": str(row.get("evidence", "")),
        "recorded_at": str(row.get("updated_at") or row.get("created_at", "")),
    }
    discovery = row.get("discovery")
    if isinstance(discovery, dict):
        superseded["discovery"] = discovery
    agent_name = row.get("agent_name")
    if agent_name:
        superseded["agent_name"] = agent_name
    history = row.get("history")
    return [*history, superseded] if isinstance(history, list) else [superseded]


def recorded_enumeration(row: dict[str, Any]) -> bool:
    """Whether *row* documents route enumeration, now or before it was reopened.

    Reopening a checklist leaves ``unfinished`` on the row and moves the
    checklist into history. An exclusion arriving afterwards still has to be
    flagged: the ledger documents enumeration the user had forbidden, and after
    a reopen it is the history that proves it.
    """
    if discovery_payload(row).get("status") == DISCOVERY_COMPLETE:
        return True
    history = row.get("history")
    if not isinstance(history, list):
        return False
    return any(
        isinstance(item, dict)
        and isinstance(item.get("discovery"), dict)
        and item["discovery"].get("status") == DISCOVERY_COMPLETE
        for item in history
    )


def row_for_target(entries: list[dict[str, Any]], target: str) -> dict[str, Any] | None:
    """The row holding discovery state for exactly *target*.

    The match is exact. ``/API`` and ``/api`` can address different resources, so
    folding their case here would let the first target's record swallow the
    second's and hide the second target's gap from the report.
    """
    key = target.strip()
    for entry in entries:
        if entry.get("risk_area") == DISCOVERY_RISK_AREA and discovery_target(entry) == key:
            return entry
    return None


def state_from_entries(entries: list[dict[str, Any]], target: str) -> dict[str, Any]:
    """What *entries* let this run honestly say about route discovery for *target*.

    ``status`` is ``complete`` only for an accepted checklist. Everything else is
    a gap the report has to show, and ``detail`` is the line to show.
    """
    key = target.strip()
    entry = row_for_target(entries, key)
    if entry is None:
        return {
            "target": key,
            "status": "missing",
            "detail": f"No discovery evidence was recorded for {key}.",
        }
    discovery = discovery_payload(entry)
    status = str(discovery.get("status") or "")
    claims_complete = status == DISCOVERY_COMPLETE
    errors = checklist_errors(discovery) if claims_complete else []
    valid = claims_complete and entry.get("outcome") == "no_issue_found" and not errors
    state: dict[str, Any] = {
        "target": key,
        "status": status or "unfinished",
        "detail": str(entry.get("evidence") or DISCOVERY_GAP_REASONS["unfinished"]),
    }
    if claims_complete and not valid:
        # Returning the row's own ``complete`` here would suppress the target's
        # gap in reconciliation and in the report, which is the one outcome a
        # ledger this damaged must not produce. Say what is wrong instead.
        state["status"] = "invalid"
        state["detail"] = (
            f"The stored discovery record for {key} claims completion but does not "
            f"support it: {'; '.join(errors) if errors else 'its outcome is not no_issue_found'}."
        )
    if discovery.get("conflict"):
        state["conflict"] = str(discovery["conflict"])
    return state
