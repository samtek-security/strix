# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""``coverage.json`` — the negative space of a scan, with provenance.

A findings list answers "what is wrong". It cannot answer "what did you
check", and in a compliance context that second question is the one that
decides whether a clean result means anything: an auditor reading zero SQL
injection findings cannot tell "tested fourteen endpoints, all parameterized"
apart from "never looked".

This module assembles the artifact that answers it. Two kinds of statement go
in, and they are kept apart on purpose:

- ``agent_reported`` — the coverage ledger (:mod:`strix.tools.coverage.tools`).
  Rich and specific, but it is an agent's account of its own work.
- ``machine_observed`` — facts the runtime recorded regardless of what any
  agent claimed: which agents ran and how they terminated, which skills they
  carried, how many findings were filed, whether the run finished or was cut
  short.

A coverage claim is an attestation, so conflating the two would be the worst
possible failure: a hallucinated "tested and clean" is strictly less honest
than no coverage record at all. Every entry therefore carries its ``source``,
and machine-observed facts contradict rather than confirm — an agent that
carried the ``sql_injection`` skill and recorded nothing about SQL injection
shows up under ``gaps``, and a run that hit its budget ceiling is stamped
``complete: false`` no matter how tidy the ledger looks.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from strix.core.sealed_state import read_snapshot
from strix.report.class_attribution import CLASS_CATALOG, catalog_class_key, classes_for_row
from strix.report.input_pages import input_page_gaps
from strix.report.writer import atomic_write_text
from strix.skills import get_available_skills
from strix.tools.coverage.discovery import (
    DISCOVERY_COMPLETE,
    is_discovery_entry,
    state_from_entries,
)


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

COVERAGE_FILENAME = "coverage.json"
COVERAGE_SCHEMA_VERSION = 1

#: Ledger outcomes rendered for a reader who has never seen our enum.
OUTCOME_LABELS: dict[str, str] = {
    "reported": "Finding reported",
    "no_issue_found": "No issue identified",
    "ruled_out": "Ruled out",
    "not_applicable": "Not applicable",
    "needs_follow_up": "Requires further review",
}

#: What a discovery row's outcome means, kept apart from the security labels.
#: A completed checklist stores ``no_issue_found`` because the ledger has one
#: outcome enum, but "No issue identified" would read to a customer as a
#: security conclusion about a surface nobody assessed.
DISCOVERY_OUTCOME_LABELS: dict[str, str] = {
    "no_issue_found": "Discovery checklist recorded",
    "needs_follow_up": "Discovery incomplete",
}

#: Statuses that mean the agent stopped early rather than finishing its task.
_INCOMPLETE_AGENT_STATUSES = frozenset({"crashed", "stopped", "running", "waiting"})

#: Run statuses that mean the scan itself did not run to completion.
_INCOMPLETE_RUN_STATUSES = frozenset({"failed", "interrupted", "stopped", "running"})

#: Only this skill category names a vulnerability class. ``tooling`` and
#: ``reconnaissance`` skills describe how an agent works, not what it hunts,
#: so holding one implies no coverage obligation.
_RISK_SKILL_CATEGORY = "vulnerabilities"

#: How each vulnerability skill can legitimately appear in a ledger row.
#:
#: Matching a skill to a row is textual, and a skill's filename is not how a
#: pentester writes the class down: an agent carrying ``path_traversal_lfi_rfi``
#: records "Path Traversal", and one carrying ``weak_password_detection``
#: records "weak password policy". A row matches when it contains every word
#: of *any one* phrasing here. Skills absent from this map fall back to their
#: own words, so a new skill is merely matched strictly, never crashed on —
#: but add an entry, because a false gap asserts something untrue in a report.
_SKILL_PHRASINGS: dict[str, tuple[str, ...]] = {
    "agentic_system_security": (
        "agentic",
        "agent tool",
        "mcp",
        "confused deputy",
        "tool invocation",
    ),
    "argument_injection": ("argument injection", "option injection", "argv"),
    "authentication_jwt": ("authentication", "jwt", "session"),
    "broken_function_level_authorization": (
        "function level authorization",
        "authorization",
        "access control",
        "privilege escalation",
    ),
    "browser_security": (
        "browser",
        "postmessage",
        "xs leak",
        "service worker",
        "cross origin state",
    ),
    "business_logic": ("business logic", "logic flaw"),
    "csrf": ("csrf", "cross site request forgery"),
    "header_injection": ("header injection", "host header", "crlf"),
    "http_request_smuggling": ("request smuggling", "desync"),
    "idor": ("idor", "object level authorization", "bola", "direct object reference"),
    "information_disclosure": (
        "information disclosure",
        "information leak",
        "sensitive data",
        "data exposure",
    ),
    "insecure_deserialization": ("deserialization",),
    "insecure_file_uploads": ("file upload",),
    "llm_prompt_injection": ("prompt injection",),
    "mass_assignment": ("mass assignment", "parameter binding"),
    "nosql_injection": ("nosql",),
    "open_redirect": ("redirect",),
    "path_traversal_lfi_rfi": (
        "path traversal",
        "directory traversal",
        "file inclusion",
        "lfi",
        "rfi",
    ),
    "prototype_pollution": ("prototype pollution",),
    "query_language_injection": (
        "query language injection",
        "expression injection",
        "selector injection",
        "filter injection",
        "ldap injection",
        "xpath injection",
        "lucene",
        "odata",
        "jsonpath",
        "jmespath",
        "cypher",
    ),
    "race_conditions": ("race condition", "toctou"),
    "rce": ("rce", "remote code execution", "code execution", "command injection"),
    "semantic_confusion": (
        "semantic confusion",
        "parser differential",
        "normalization",
        "validator sink mismatch",
    ),
    "sql_injection": ("sql injection", "sqli"),
    "ssrf": ("ssrf", "server side request forgery"),
    "ssti": ("ssti", "template injection"),
    "subdomain_takeover": ("subdomain takeover",),
    "weak_password_detection": ("password", "credential", "brute force"),
    "xss": ("xss", "cross site scripting", "script injection"),
    "xxe": ("xxe", "xml external entity", "xml entity"),
}


def read_agent_graph(state_dir: Path) -> dict[str, Any]:
    """Load the coordinator's snapshot, or ``{}`` when it isn't readable.

    The snapshot is the runtime's own record of the agent tree, written on
    every graph mutation. Reading it here (rather than holding a coordinator
    reference) keeps artifact assembly usable from a finished or resumed run,
    where the live coordinator is gone but the file is still on disk.
    """
    path = state_dir / "agents.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(read_snapshot(path))
    except (OSError, json.JSONDecodeError):
        logger.warning("agent graph snapshot at %s is unreadable", path, exc_info=True)
        return {}
    return data if isinstance(data, dict) else {}


def _normalized(text: str) -> str:
    """Lowercase *text* with punctuation flattened to spaces, for matching."""
    return "".join(char if char.isalnum() else " " for char in text.lower())


def _skill_leaf(skill: str) -> str:
    return skill.rsplit("/", maxsplit=1)[-1].strip().lower()


def _risk_skill_names() -> frozenset[str]:
    """Bare names of every skill that denotes a vulnerability class."""
    try:
        entries = get_available_skills().get(_RISK_SKILL_CATEGORY, [])
        return frozenset(entry["name"] for entry in entries if entry.get("name"))
    except OSError:
        logger.warning("could not enumerate skills for coverage gaps", exc_info=True)
        return frozenset()


def agents_from_graph(graph: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten the coordinator snapshot into one record per agent."""
    statuses = graph.get("statuses")
    if not isinstance(statuses, dict):
        return []
    raw_names = graph.get("names")
    names: dict[str, Any] = raw_names if isinstance(raw_names, dict) else {}
    raw_metadata = graph.get("metadata")
    metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
    raw_parents = graph.get("parent_of")
    parents: dict[str, Any] = raw_parents if isinstance(raw_parents, dict) else {}
    # Only an unambiguous root earns the exemption below. A snapshot with no
    # parent links at all makes every agent look parentless, and excusing all
    # of them would silently delete the silent-agent check.
    parentless = [agent_id for agent_id in statuses if not parents.get(agent_id)]
    root_id = parentless[0] if len(parentless) == 1 else None

    agents: list[dict[str, Any]] = []
    for agent_id, status in statuses.items():
        raw_meta = metadata.get(agent_id)
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        raw_skills = meta.get("skills")
        skills: list[Any] = raw_skills if isinstance(raw_skills, list) else []
        agents.append(
            {
                "agent_id": agent_id,
                "agent_name": names.get(agent_id) or agent_id,
                "status": str(status),
                "skills": [str(skill) for skill in skills],
                "task": str(meta.get("task") or ""),
                "is_root": agent_id == root_id,
            }
        )
    agents.sort(key=lambda agent: str(agent["agent_name"]))
    return agents


def _skill_phrasings(skill: str) -> list[list[str]]:
    """Word lists that would each count as a ledger row naming *skill*."""
    phrasings = _SKILL_PHRASINGS.get(skill) or (skill,)
    return [terms for phrase in phrasings if (terms := _normalized(phrase).split())]


def _entry_is_about(entry: dict[str, Any], phrasings: list[list[str]]) -> bool:
    """True when a ledger row plausibly concerns any phrasing of a risk class."""
    haystack = _normalized(f"{entry.get('risk_area', '')} {entry.get('surface', '')}")
    return any(all(term in haystack for term in terms) for terms in phrasings)


def _is_class_skip(entry: dict[str, Any]) -> bool:
    return str(entry.get("surface") or "").strip().casefold() == "class-skip"


_SKILL_CLASS_KEYS = {
    "idor": "bola",
    "broken_function_level_authorization": "bfla",
    "sql_injection": "sqli",
    "nosql_injection": "nosqli",
    "ssrf": "ssrf",
    "xss": "xss",
    "authentication_jwt": "authn",
    "path_traversal_lfi_rfi": "path-traversal",
    "insecure_file_uploads": "file-upload",
}


def skill_coverage_gaps(
    entries: list[dict[str, Any]],
    agents: list[dict[str, Any]],
    reports: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Vulnerability classes an agent was equipped for but never recorded.

    A skill assigned to an agent is a declaration of intent that the runtime
    observed independently of anything the agent later said. When no ledger
    row mentions that class, the class is unaccounted for — which is a very
    different report line from "tested, nothing found".
    """
    risk_skills = _risk_skill_names()
    if not risk_skills:
        return []

    carriers: dict[str, list[str]] = {}
    for agent in agents:
        for skill in agent["skills"]:
            leaf = _skill_leaf(skill)
            if leaf in risk_skills:
                carriers.setdefault(leaf, []).append(str(agent["agent_name"]))

    report_classes = {catalog_class_key(report.get("class_key")) for report in reports}
    gaps: list[dict[str, Any]] = []
    for skill, agent_names in sorted(carriers.items()):
        if (key := _SKILL_CLASS_KEYS.get(skill)) and key in report_classes:
            continue
        phrasings = _skill_phrasings(skill)
        if any(
            not _is_class_skip(entry)
            and (_entry_is_about(entry, phrasings) or (key and key in classes_for_row(entry)))
            for entry in entries
        ):
            continue
        gaps.append(
            {
                "kind": "unrecorded_risk_class",
                "risk_area": skill.replace("_", " "),
                "detail": (
                    f"Agent(s) {', '.join(sorted(set(agent_names)))} were assigned the "
                    f"'{skill}' skill, but no coverage entry records this class being "
                    "assessed. Treat it as unexamined, not as clean."
                ),
            }
        )
    return gaps


def _silent_agent_gaps(
    entries: list[dict[str, Any]], agents: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Agents that ran and recorded nothing at all.

    The root agent is exempt while it has children: it delegates and
    reconciles rather than testing, so flagging it on every clean scan would
    put a permanent false line in the report and teach readers to skip the
    section. A root that ran alone tested alone, and is held to the rule.
    """
    recorded_ids = {str(entry.get("agent_id")) for entry in entries if entry.get("agent_id")}
    delegated = len(agents) > 1
    gaps: list[dict[str, Any]] = []
    for agent in agents:
        if agent["agent_id"] in recorded_ids or (agent["is_root"] and delegated):
            continue
        gaps.append(
            {
                "kind": "agent_recorded_no_coverage",
                "agent_name": agent["agent_name"],
                "detail": (
                    f"{agent['agent_name']} ran (status: {agent['status']}) without "
                    "recording any coverage. Whatever it examined is absent from this "
                    "record."
                ),
            }
        )
    return gaps


def _superseded_class_skip(
    entry: dict[str, Any], entries: list[dict[str, Any]], reports: list[dict[str, Any]]
) -> bool:
    """Whether a later review, or a filed finding, already covered this skipped class."""
    key = entry.get("risk_area")
    reason = entry.get("evidence")
    if not isinstance(key, str) or not isinstance(reason, str):
        return False
    if key not in CLASS_CATALOG or reason not in {
        "self_reported_budget_exhausted",
        "self_reported_agent_not_reached",
        "self_reported_offline_advisory_unavailable",
    }:
        return False
    if reason == "self_reported_offline_advisory_unavailable" and key != "dependency":
        return False
    if key in {catalog_class_key(report.get("class_key")) for report in reports}:
        return True
    reviewed = [
        review
        for review in entries
        if not _is_class_skip(review) and not is_discovery_entry(review)
    ]
    return any(key in classes_for_row(review) for review in reviewed)


def open_class_skips(
    entries: list[dict[str, Any]], reports: list[dict[str, Any]], reasons: frozenset[str]
) -> list[str]:
    """Class keys skipped for one of ``reasons`` that no later review or filed finding covers."""
    return sorted(
        {
            str(entry["risk_area"])
            for entry in entries
            if _is_class_skip(entry)
            and entry.get("risk_area") in CLASS_CATALOG
            and entry.get("evidence") in reasons
            and not _superseded_class_skip(entry, entries, reports)
        }
    )


def _assessed_entries(
    entries: list[dict[str, Any]], reports: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The security surfaces the outcome histogram counts.

    Discovery bookkeeping leaves it, because it assesses no security surface.
    A class skip that a later review covered leaves it too: the unresolved-gap
    list drops that follow-up and SARIF omits its open result, so counting it
    here would make the summary disagree with the report's own open items.
    """
    return [
        entry
        for entry in entries
        if not is_discovery_entry(entry)
        and not (_is_class_skip(entry) and _superseded_class_skip(entry, entries, reports))
    ]


def security_outcome_counts(
    entries: list[dict[str, Any]], reports: list[dict[str, Any]] | None = None
) -> dict[str, int]:
    """The outcome histogram that both the finish response and coverage.json publish.

    One function, because two counters drifted: the artifact dropped a class
    skip a later review had covered while the finish response still counted it,
    so the scan's last word to the agent disagreed with the file the customer
    receives.
    """
    return _outcome_counts(_assessed_entries(entries, list(reports or [])))


def _unresolved_gaps(
    entries: list[dict[str, Any]], reports: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Ledger rows the agents themselves left open."""

    def superseded(entry: dict[str, Any]) -> bool:
        return _superseded_class_skip(entry, entries, reports)

    return [
        {
            "kind": "needs_follow_up",
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "detail": str(entry.get("evidence") or "Left open without a stated reason."),
        }
        for entry in entries
        if entry.get("outcome") == "needs_follow_up"
        and not is_discovery_entry(entry)
        and not (_is_class_skip(entry) and superseded(entry))
    ]


def _authorized_http_targets(run_record: dict[str, Any]) -> list[str]:
    """The HTTP targets this run was authorized against, in the scan's own spelling.

    ``build_scan_targets`` is the one place that spelling is decided, so it is
    read rather than re-derived. It is imported here and not at module scope
    because importing ``strix.report`` must not enter the agents SDK import
    graph; see ``tests/test_import_warmup.py``.
    """
    targets_info = run_record.get("targets_info")
    if not isinstance(targets_info, list):
        return []
    try:
        from strix.core.inputs import build_web_scan_targets

        return build_web_scan_targets({"targets": targets_info})
    except Exception:
        logger.exception("authorized HTTP targets could not be derived from the run record")
        return []


def _discovery_gaps(states: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One gap per HTTP target that carries no accepted discovery checklist.

    Derived from the per-target states rather than taken from the ledger's gap
    rows, because those are only written when ``finish_scan`` runs. A run the
    budget stopped first never reaches that call, and its coverage artifact would
    otherwise carry a general "the scan did not complete" caveat without naming
    which targets have no route-discovery evidence behind them.
    """
    gaps: list[dict[str, Any]] = []
    for state in states:
        target = str(state["target"])
        if state.get("conflict"):
            gaps.append(
                {
                    "kind": "discovery_scope_conflict",
                    "target": target,
                    "detail": str(state["conflict"]),
                }
            )
        if state["status"] == DISCOVERY_COMPLETE:
            continue
        gaps.append(
            {
                "kind": "discovery_incomplete",
                "target": target,
                "status": state["status"],
                "detail": (
                    f"Route discovery for {target} is incomplete, so no statement about "
                    f"its route coverage is supported. {state['detail']}"
                ),
            }
        )
    return gaps


def _completeness(
    run_record: dict[str, Any],
    agents: list[dict[str, Any]],
    exit_reason: str | None,
) -> dict[str, Any]:
    """Whether this record can be read as a complete account of the scan.

    Any of these makes it partial, and the caveats say which: the run did not
    reach ``completed``, an agent was still live or died when the scan ended,
    or the run stopped for a reason other than the root agent deciding it was
    done (budget ceilings are the common case).
    """
    status = str(run_record.get("status") or "unknown")
    caveats: list[str] = []

    if status in _INCOMPLETE_RUN_STATUSES:
        caveats.append(
            f"The scan ended with status '{status}' rather than completing, so coverage "
            "reflects only the work finished before it stopped."
        )
    unfinished = [agent for agent in agents if agent["status"] in _INCOMPLETE_AGENT_STATUSES]
    if unfinished:
        names = ", ".join(sorted(str(agent["agent_name"]) for agent in unfinished))
        caveats.append(
            f"{len(unfinished)} agent(s) did not finish cleanly ({names}); any surface they "
            "held is under-covered."
        )
    if exit_reason and exit_reason not in {"finished_by_tool", "completed"}:
        caveats.append(
            f"The run terminated via '{exit_reason}' rather than the root agent finishing, "
            "so remaining scope was not reached."
        )

    return {
        "complete": not caveats,
        "scan_status": status,
        "exit_reason": exit_reason,
        "caveats": caveats,
    }


def _outcome_label(entry: dict[str, Any]) -> str:
    outcome = str(entry.get("outcome", ""))
    if is_discovery_entry(entry):
        return DISCOVERY_OUTCOME_LABELS.get(outcome, "Discovery bookkeeping")
    return OUTCOME_LABELS.get(outcome, "")


def _outcome_counts(entries: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        outcome = str(entry.get("outcome", ""))
        counts[outcome] = counts.get(outcome, 0) + 1
    return {label: counts[label] for label in OUTCOME_LABELS if label in counts}


def build_coverage_document(
    *,
    run_record: dict[str, Any],
    entries: list[dict[str, Any]],
    agent_graph: dict[str, Any],
    vulnerability_reports: list[dict[str, Any]],
    exit_reason: str | None = None,
) -> dict[str, Any]:
    """Assemble the ``coverage.json`` document."""
    agents = agents_from_graph(agent_graph)
    skills_exercised = sorted(
        {_skill_leaf(skill) for agent in agents for skill in agent["skills"] if skill}
    )

    ledger = [
        {
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "outcome": entry.get("outcome", ""),
            "outcome_label": _outcome_label(entry),
            "evidence": entry.get("evidence", ""),
            "recorded_by": entry.get("agent_name", ""),
            "recorded_at": entry.get("created_at", ""),
            "updated_at": entry.get("updated_at", ""),
            "previous_outcomes": [
                str(previous.get("outcome", ""))
                for previous in entry.get("history", [])
                if isinstance(previous, dict)
            ],
            "source": "agent_reported",
            **(
                {"discovery": entry["discovery"]}
                if isinstance(entry.get("discovery"), dict)
                else {}
            ),
        }
        for entry in entries
    ]

    reviewed = [
        entry for entry in entries if not _is_class_skip(entry) and not is_discovery_entry(entry)
    ]
    assessed = _assessed_entries(entries, list(vulnerability_reports))
    discovery = [
        state_from_entries(entries, target) for target in _authorized_http_targets(run_record)
    ]
    gaps = [
        *_unresolved_gaps(entries, vulnerability_reports),
        *_discovery_gaps(discovery),
        *skill_coverage_gaps(reviewed, agents, vulnerability_reports),
        *_silent_agent_gaps(reviewed, agents),
        *input_page_gaps(run_record),
    ]

    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "run_id": run_record.get("run_id"),
        "run_name": run_record.get("run_name"),
        "scope": {
            "targets": run_record.get("targets_info") or [],
            "scan_mode": run_record.get("scan_mode"),
            "scope_mode": run_record.get("scope_mode"),
            "diff_scope": run_record.get("diff_scope"),
            "instruction": run_record.get("instruction") or "",
        },
        "summary": {
            "surfaces_reviewed": len(reviewed),
            "outcomes": _outcome_counts(assessed),  # same rule as the finish response
            "findings_filed": len(vulnerability_reports),
            "gaps": len(gaps),
        },
        "machine_observed": {
            "agents": agents,
            "skills_exercised": skills_exercised,
            "findings_filed": len(vulnerability_reports),
            "source": "runtime",
        },
        "completeness": _completeness(run_record, agents, exit_reason),
        "discovery": discovery,
        "entries": ledger,
        "gaps": gaps,
    }


def write_coverage(run_dir: Path, document: dict[str, Any]) -> Path:
    """Write ``coverage.json`` into the run directory and return its path."""
    path = run_dir / COVERAGE_FILENAME
    atomic_write_text(path, json.dumps(document, ensure_ascii=False, indent=2, default=str))
    logger.info(
        "Saved coverage record to: %s (%d surface(s), %d gap(s))",
        path,
        len(document.get("entries", [])),
        len(document.get("gaps", [])),
    )
    return path
