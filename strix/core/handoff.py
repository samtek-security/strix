# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The fixed summary of an agent's recorded work that a replacement agent starts from.

The handoff is built from the agent's recorded state only: its todos, its coverage
entries and the reports it filed. It is built the same way on every handoff, whatever
ended the agent. It never selects, trims or rewrites anything because a model provider
refused it: the transcript is not read at all, and every recorded item is listed as it
was recorded.
"""

from __future__ import annotations

from typing import Any

from strix.report.state import get_global_report_state
from strix.tools.coverage.tools import get_coverage_entries
from strix.tools.todo.tools import agent_todos


def agent_handoff(agent_id: str) -> dict[str, Any]:
    """What ``agent_id`` recorded: todos, coverage entries and filed report ids."""
    todos = [
        {
            "todo_id": todo.get("todo_id"),
            "title": todo.get("title"),
            "status": todo.get("status"),
            "priority": todo.get("priority"),
        }
        for todo in agent_todos(agent_id)
    ]
    coverage = [
        {
            "entry_id": entry.get("entry_id"),
            "surface": entry.get("surface"),
            "risk_area": entry.get("risk_area"),
            "outcome": entry.get("outcome"),
        }
        for entry in get_coverage_entries()
        if entry.get("agent_id") == agent_id
    ]
    reports: list[dict[str, Any]] = []
    state = get_global_report_state()
    if state is not None:
        seen: set[str] = set()
        for report in state.get_existing_vulnerabilities():
            report_id = str(report.get("id") or "")
            if report.get("agent_id") != agent_id or not report_id or report_id in seen:
                continue
            seen.add(report_id)
            reports.append(
                {
                    "report_id": report_id,
                    "severity": report.get("severity"),
                    "title": report.get("title"),
                }
            )
    return {"agent_id": agent_id, "todos": todos, "coverage": coverage, "reports": reports}


def render_handoff(handoff: dict[str, Any]) -> str:
    """The handoff as text for a replacement agent's opening task."""
    lines = [f"[Handoff from {handoff['agent_id']}] Work that agent recorded before it ended."]
    lines.append("Todos:")
    lines.extend(
        f"- {t['todo_id']} [{t['status']}, {t['priority']}] {t['title']}" for t in handoff["todos"]
    )
    if not handoff["todos"]:
        lines.append("- none recorded")
    lines.append("Coverage entries:")
    lines.extend(
        f"- {c['entry_id']} [{c['outcome']}] {c['surface']} / {c['risk_area']}"
        for c in handoff["coverage"]
    )
    if not handoff["coverage"]:
        lines.append("- none recorded")
    lines.append("Filed reports:")
    lines.extend(
        f"- {r['report_id']} [{str(r['severity'] or '').upper()}] {r['title']}"
        for r in handoff["reports"]
    )
    if not handoff["reports"]:
        lines.append("- none filed")
    lines.append(
        "Continue the pending todos. Check list_coverage and list_reports before repeating "
        "covered work."
    )
    return "\n".join(lines)
