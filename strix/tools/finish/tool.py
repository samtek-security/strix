# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""``finish_scan`` — root-agent termination + executive report persistence."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.core.agents import coordinator_from_context
from strix.core.holds import HOLD_LIMIT, may_hold
from strix.core.hooks import ROOT_WIND_DOWN_FRACTION
from strix.core.pacing import describe, early_in_scan, scan_progress
from strix.report.input_pages import RUN_RECORD_KEY, input_page_limitations
from strix.tools.coverage.discovery import DISCOVERY_COMPLETE


if TYPE_CHECKING:
    from strix.core.agents import AgentCoordinator


logger = logging.getLogger(__name__)


def _web_targets(inner: dict[str, Any]) -> list[str]:
    """The authorized targets with a route space, as the scan spells them."""
    from strix.tools.coverage.discovery import nonempty_strings

    return nonempty_strings(inner.get("scan_web_targets"))


_GAP_DELIMITER = ": "


def _documented_discovery_gaps(
    targets: list[str], items: list[str] | None
) -> tuple[dict[str, str], list[str]]:
    """Split ``"<target>: <reason>"`` entries against exact authorized targets.

    The delimiter includes the space. On a bare colon,
    ``https://example.test:8443: offline`` splits at the port, so a gap stated
    for the ported target would be published against the unported one. Returns
    the gaps and the entries that matched nothing, tracked per entry: a mistyped
    target has to be reported, not inferred from another entry's prefix.
    """
    gaps: dict[str, str] = {}
    ignored: list[str] = []
    for item in items or []:
        text = str(item).strip()
        if not text:
            continue
        match: tuple[str, str] | None = None
        for target in sorted(targets, key=len, reverse=True):
            prefix = f"{target}{_GAP_DELIMITER}"
            reason = text[len(prefix) :].strip() if text.startswith(prefix) else ""
            if reason:
                match = (target, reason)
                break
        if match is None:
            ignored.append(text)
        else:
            gaps[match[0]] = match[1]
    return gaps, ignored


def _declared_out_of_scope(
    targets: list[str], items: list[str] | None
) -> tuple[set[str], list[str]]:
    """An exclusion names one authorized target exactly, and nothing else."""
    known = set(targets)
    declared: set[str] = set()
    ignored: list[str] = []
    for item in items or []:
        text = str(item).strip()
        if not text:
            continue
        if text in known:
            declared.add(text)
        else:
            ignored.append(text)
    return declared, ignored


def _reconcile_discovery(
    *,
    inner: dict[str, Any],
    coordinator: AgentCoordinator | None,
    agent_id: Any,
    discovery_gaps: list[str] | None,
    discovery_out_of_scope: list[str] | None,
) -> dict[str, Any] | None:
    """Publish the discovery state of every authorized HTTP target, then report it back.

    The gate's job is to make a gap visible, never to withhold the report: a
    customer loses nothing by reading "discovery incomplete on this target" and
    loses the whole engagement's findings if the report is refused instead.
    """
    targets = _web_targets(inner)
    if inner.get("coverage_tools") is not True or not targets:
        return None

    from strix.tools.coverage.tools import reconcile_discovery

    documented, ignored_gaps = _documented_discovery_gaps(targets, discovery_gaps)
    out_of_scope, ignored_exclusions = _declared_out_of_scope(targets, discovery_out_of_scope)
    summary = reconcile_discovery(
        targets=targets,
        documented_gaps=documented,
        out_of_scope=out_of_scope,
        reserve_stopped=coordinator is not None and coordinator.reserve_stopped,
        agent_id=str(agent_id) if agent_id is not None else None,
        agent_name="Root Agent",
    )

    ignored = ignored_gaps + ignored_exclusions
    if ignored:
        summary["ignored_entries"] = ignored
        summary["ignored_warning"] = (
            f"{len(ignored)} discovery entr(ies) named no authorized target and were not "
            "applied. A gap reads '<target>: <reason>' and an exclusion names the target "
            "alone, each spelled exactly as it was authorized."
        )
    return summary


def _discovery_limitations(discovery: dict[str, Any] | None) -> str:
    """The limitations block appended to the methodology that gets persisted.

    The tool response's warning reaches an agent that has already written its
    prose and is about to stop, so it cannot change the report. Only text passed
    through ``update_scan_final_fields`` reaches the customer's report, which is
    where a target without route-discovery evidence has to be named: whether the
    agent happened to mention it is not a sound basis for the reader's trust.
    """
    states = (discovery or {}).get("targets") or []
    incomplete = [state for state in states if state.get("status") != DISCOVERY_COMPLETE]
    if not incomplete:
        return ""
    lines = [
        "",
        "",
        "## Route discovery limitations",
        "",
        "Route discovery did not complete for the in-scope targets below, so this "
        "report does not establish how much of any of their route spaces was "
        "examined. The recorded reason follows each target.",
        "",
    ]
    for state in incomplete:
        detail = str(state.get("detail", "")).strip()
        conflict = str(state.get("conflict", "")).strip()
        if conflict:
            detail = f"{detail} {conflict}".strip()
        lines.append(f"- `{state.get('target', '')}` - {detail}")
    return "\n".join(lines)


def _report_section_errors(
    *,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
) -> list[str]:
    """The report fields a finished scan cannot be published without."""
    return [
        message
        for value, message in (
            (executive_summary, "Executive summary cannot be empty"),
            (methodology, "Methodology cannot be empty"),
            (technical_analysis, "Technical analysis cannot be empty"),
            (recommendations, "Recommendations cannot be empty"),
        )
        if not value.strip()
    ]


def _do_finish(
    *,
    parent_id: str | None,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    agent_graph: dict[str, Any],
    limitations: str = "",
) -> dict[str, Any]:
    if parent_id is not None:
        return {
            "success": False,
            "error": (
                "This tool can only be used by the root/main agent. "
                "If you are a subagent, use agent_finish instead"
            ),
        }

    errors = _report_section_errors(
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
    )
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; scan results not persisted")
            return {
                "success": True,
                "scan_completed": True,
                "message": "Scan completed (not persisted)",
                "warning": "Results could not be persisted - report state unavailable",
            }
        report_state.update_scan_final_fields(
            executive_summary=executive_summary.strip(),
            # Appended after validation, so the limitations can never stand in for
            # a methodology the agent did not write.
            methodology=methodology.strip() + limitations,
            technical_analysis=technical_analysis.strip(),
            recommendations=recommendations.strip(),
        )
        reports = report_state.get_existing_vulnerabilities()
        vuln_count = len(reports)
        coverage_summary = _coverage_summary(agent_graph, reports)
    except (ImportError, AttributeError) as e:
        logger.exception("finish_scan persistence failed")
        return {"success": False, "error": f"Failed to complete scan: {e!s}"}
    else:
        logger.info(
            "finish_scan: completed scan with %d vulnerability report(s)",
            vuln_count,
        )
        result: dict[str, Any] = {
            "success": True,
            "scan_completed": True,
            "message": "Scan completed successfully",
            "vulnerabilities_found": vuln_count,
        }
        if untested := (report_state.run_record.get(RUN_RECORD_KEY) or {}).get("untested"):
            result["untested_input_pages"] = len(untested)
        result.update(coverage_summary)
        return result


async def _record_scan_end(coordinator: AgentCoordinator | None) -> None:
    """Record why a finished scan ended: a scan-wide stop that landed first, else the tool.

    The reason is chosen on the event loop, where stops are raised, and only after the report
    is written, so a stop cannot land between the choice and the report being complete.
    """
    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return
    if report_state.scan_ended_exit_reason is None:
        reason = "finished_by_tool"
        if coordinator is not None and coordinator.budget_stopped:
            reason = coordinator.stop_reason or "budget_exceeded"
        report_state.scan_ended_exit_reason = reason
    await asyncio.to_thread(report_state.record_scan_end)


# Self-reported skips that say only that the class was not started. An unavailable
# offline advisory is a stated blocker and is not here.
_UNSTARTED_SKIPS = frozenset({"self_reported_agent_not_reached", "self_reported_budget_exhausted"})


def _early_finish_refusal(inner: dict[str, Any]) -> dict[str, Any] | None:
    """Why the root may not finish yet: planned classes skipped unstarted while budget remains.

    A skip clears when a review of the class lands on its own surface or a finding is
    filed for it, so a class that truly cannot be tested closes by recording that blocker.
    """
    progress = early_in_scan(inner)
    if progress is None:
        return None
    from strix.report.coverage import open_class_skips
    from strix.report.state import get_global_report_state
    from strix.tools.coverage.tools import assessed_entries

    report_state = get_global_report_state()
    reports = report_state.get_existing_vulnerabilities() if report_state is not None else []
    skipped = open_class_skips(assessed_entries(), reports, _UNSTARTED_SKIPS)
    if not skipped or not may_hold("unstarted_classes", work=",".join(sorted(skipped))):
        return None
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            f"Cannot finish yet: {', '.join(skipped)} recorded as skipped without being "
            f"started, and the scan has used only {describe(progress)}. Dispatch a "
            "specialist for each with create_agent and its class_key. If a class truly "
            "cannot be tested, record_coverage on its actual surface, with risk_area "
            "beginning with the class key and evidence naming the blocker; that row "
            "replaces the skip. Finishing with unstarted skips is allowed once spend or "
            f"elapsed time reaches {round(100 * ROOT_WIND_DOWN_FRACTION)}%."
        ),
        "skipped_classes": skipped,
        "scan_progress": {name: round(used, 3) for name, used in progress.items()},
    }


#: How many pages without a result a held run is told of at a time.
_INPUT_PAGES_NAMED = 20


async def _fetched_input_pages(ctx: RunContextWrapper) -> dict[str, Any] | None:
    """The proxy's list of fetched pages that take input. None when this proxy keeps none.

    ``pages`` is None when it keeps one and could not be asked, which is not an empty list.
    """
    from strix.tools.proxy.tools import resolve_proxy_client

    client = await resolve_proxy_client(ctx)
    ask = getattr(client, "input_pages", None)
    if ask is None:
        return None
    try:
        found: dict[str, Any] = await ask()
    except Exception:
        logger.exception("finish_scan: the proxy did not list the pages that take input")
        return {"pages": None}
    return found


def _why_untested(inner: dict[str, Any], holds: int) -> tuple[str, str]:
    progress = scan_progress(inner)
    spent = {name: used for name, used in progress.items() if used >= ROOT_WIND_DOWN_FRACTION}
    if spent:
        return "limit_reached", f"no result was recorded, and the scan had used {describe(spent)}"
    asked = f", although the scan was held {holds} time(s) for it" if holds else ""
    return "no_result", f"no result and no reason was recorded{asked}"


# What the host's report counts as checked: a row's outcome, and a candidate that was judged. A
# finding was filed, so it always counts.
_CHECKED = ("reported", "no_issue_found", "ruled_out")
_ACCESS_CHECKED = "only the access was checked"
_NOTHING_TESTED = "no test here was finished"
_NO_VERDICT = "queued, no verdict yet"
_VERDICTS = ("exploited", "lead", "false_positive")


def _concluded(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row.get("outcome") in _CHECKED]


def _judged(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The candidates somebody tried. One still queued, or merged into another, says nothing yet."""
    return [item for item in candidates if item.get("status") in _VERDICTS]


def _why_rows(
    pages: list[dict[str, Any]], marks: dict[str, str], code: str, reason: str
) -> list[dict[str, Any]]:
    """The record's rows. A page that only results about access name says what they came to."""
    from strix.report.input_pages import describe_page, with_reasons

    said = {
        _ACCESS_CHECKED: f"{_ACCESS_CHECKED}, no input test",
        _NOTHING_TESTED: _NOTHING_TESTED,
        _NO_VERDICT: _NO_VERDICT,
    }
    # A run at its limit says that too.
    limit = f", and {reason.partition(', and ')[2]}" if code == "limit_reached" else ""
    return [
        {**row, "reason": said[marks[describe_page(row)]] + limit}
        if row["code"] == code and describe_page(row) in marks
        else row
        for row in with_reasons(pages, code, reason)
    ]


def _only_about_access(result: dict[str, Any]) -> bool:
    """The host's rule, and "no" where it fails: a result it cannot read must not hold the scan."""
    from strix.report import input_pages

    try:
        return bool(input_pages.only_about_access(result))
    except Exception:
        logger.exception("finish_scan: the access rule could not read a result")
        return False


def _settle_input_pages(
    inner: dict[str, Any], fetched: dict[str, Any] | None
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Why the root may not finish yet, if so, and otherwise what the report says of these pages."""
    from strix.report.input_pages import (
        describe_page,
        list_note,
        merge_lists,
        pages_without_result,
    )
    from strix.report.state import get_global_report_state
    from strix.tools.coverage.tools import assessed_entries
    from strix.tools.exploitation.tool import queued_candidates

    report_state = get_global_report_state()
    if fetched is None or report_state is None:
        return None, {}
    previous = report_state.run_record.get(RUN_RECORD_KEY)
    previous = previous if isinstance(previous, dict) else {}
    holds, lists = previous.get("holds", 0), previous.get("lists") or {}
    if fetched.get("pages") is None:
        note = "The pages that take input could not be listed, so untested ones are not named."
        record: dict[str, Any] = {"holds": holds, "lists": lists, "untested": [], "note": note}
        report_state.run_record[RUN_RECORD_KEY] = record
        return None, record

    lists, fetched = merge_lists(lists, fetched, resumed=inner.get("resumed") is True)
    findings = report_state.get_existing_vulnerabilities()
    queued = queued_candidates(findings)
    # As the host's report: a candidate counts once it was judged.
    results = (assessed_entries(), findings, _judged(queued))
    about_input = [[item for item in found if not _only_about_access(item)] for found in results]
    untested = pages_without_result(fetched, *about_input)
    # Pages that only results about who may reach them name: checked for that, or not tested at all.
    rows = _concluded(results[0])
    unnamed = {describe_page(page) for page in pages_without_result(fetched, *results)}
    unchecked = {
        describe_page(page) for page in pages_without_result(fetched, rows, findings, results[2])
    }
    marks = {
        name: _NOTHING_TESTED if name in unchecked else _ACCESS_CHECKED
        for name in {describe_page(page) for page in untested} - unnamed
    }
    untried = {describe_page(page) for page in untested} - {
        describe_page(page) for page in pages_without_result(fetched, [], [], queued)
    }
    # A page only a queued suspicion names: said alike to the agent and in the record.
    marks = dict.fromkeys(untried, _NO_VERDICT) | marks
    # A result without a host needs no second test where only one listed host has the route.
    open_pages = [p for p in untested if not p.get("excluded") and p.get("unnamed") != "likely"]
    progress = early_in_scan(inner)
    if open_pages and progress is not None and may_hold("input_pages", already=holds):
        report_state.run_record[RUN_RECORD_KEY] = {
            "holds": holds + 1,
            "lists": lists,
            "untested": _why_rows(untested, marks, *_why_untested(inner, holds + 1)),
        }
        report_state.save_run_data()
        said = [marks.get(describe_page(page)) for page in open_pages]
        checked = said.count(_ACCESS_CHECKED)
        named = [
            describe_page(page) + (f" ({mark})" if mark else "")
            for page, mark in zip(open_pages[:_INPUT_PAGES_NAMED], said, strict=False)
        ]
        return {
            "success": False,
            "scan_completed": False,
            "error": (
                f"Cannot finish yet: {len(open_pages)} fetched page(s) take input and have no "
                "coverage entry, finding or "
                + (
                    "tried candidate about their input"
                    if any(said)
                    else "queued candidate naming their address"
                )
                + ", and the scan "
                f"has used only {describe(progress)}. Give each to an agent, or call "
                "record_coverage with its full address in surface and why it was not tested in "
                f"evidence. After {HOLD_LIMIT} refusals the scan may finish, and what is "
                "still open is reported as having no result. If one of them was tested and only "
                "its host was left out, record the result again with the full address."
                + (
                    f" On {checked} of them only the access was checked: an input test is missing. "
                    "A page with nothing to test is settled by recording that, with risk_area "
                    "about its input and the reason in evidence."
                    if checked
                    else ""
                )
            ),
            "untested_pages": named,
            "untested_pages_not_shown": len(open_pages) - len(named),
        }, {}
    record = {
        "holds": holds,
        "lists": lists,
        "untested": _why_rows(untested, marks, *_why_untested(inner, holds)),
        "note": list_note(fetched),
    }
    report_state.run_record[RUN_RECORD_KEY] = record
    return None, record


async def _open_work(
    ctx: RunContextWrapper, inner: dict[str, Any]
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """The refusal over classes or pages still open, if any, and the record of the pages."""
    from strix.tools.exploitation.tool import filing_refusal

    # Every agent's: the scan's end is the last chance to file what any of them saw.
    if unfiled := filing_refusal(ctx, "finish the scan", None):
        return {"success": False, "error": unfiled}, {}
    if (early := _early_finish_refusal(inner)) is not None:
        return early, {}
    return await asyncio.to_thread(_settle_input_pages, inner, await _fetched_input_pages(ctx))


def _coverage_summary(
    agent_graph: dict[str, Any], reports: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Coverage counts, unresolved surfaces, and gaps the runtime can see.

    Discovery rows are left out of every count here. They say which routes were
    looked for, never whether anything reachable was tested, so counting one as
    a clean outcome would let a run that recorded discovery and nothing else
    read back as a clean security assessment. Their own state travels in the
    response's ``discovery`` block.

    The gap list is derived from the agent graph rather than from the ledger,
    so it catches the failure the ledger cannot: a risk class an agent was
    equipped for and never accounted for. Surfacing it here — in the response
    to the call that ends the scan — is the last point at which the root agent
    can still dispatch work or record the class as unresolved instead of
    letting the report imply it was clean.
    """
    from strix.report.coverage import (
        _unresolved_gaps,
        agents_from_graph,
        security_outcome_counts,
        skill_coverage_gaps,
    )
    from strix.tools.coverage.tools import assessed_entries

    entries = assessed_entries()
    if not entries:
        return {
            "coverage_recorded": 0,
            "coverage_warning": (
                "No coverage was recorded for this scan. The report cannot show which "
                "surfaces were reviewed and cleared — only what was found. Use "
                "record_coverage during testing so future scans can report negative space."
            ),
        }

    reports = reports or []
    summary: dict[str, Any] = {
        "coverage_recorded": len(entries),
        "coverage_outcomes": security_outcome_counts(entries, reports),
    }
    unresolved = _unresolved_gaps(entries, reports)
    if unresolved:
        summary["coverage_warning"] = (
            f"{len(unresolved)} surface(s) closed as 'needs_follow_up' and remain "
            "unresolved. These should be represented in the report as areas requiring "
            "further review rather than omitted."
        )
        summary["unresolved_surfaces"] = [
            {"surface": e.get("surface", ""), "risk_area": e.get("risk_area", "")}
            for e in unresolved
        ]

    gaps = skill_coverage_gaps(entries, agents_from_graph(agent_graph), reports)
    if gaps:
        summary["coverage_gaps"] = [gap["detail"] for gap in gaps]
        summary["coverage_gap_warning"] = (
            f"{len(gaps)} risk class(es) assigned to agents have no coverage entry and "
            "will be published as unexamined. Record them (or a needs_follow_up row) "
            "before the report goes out."
        )
    return summary


@function_tool(timeout=60)
async def finish_scan(
    ctx: RunContextWrapper,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    discovery_gaps: list[str] | None = None,
    discovery_out_of_scope: list[str] | None = None,
) -> str:
    """Finalize the scan — persist the customer-facing report.

    **Root-agent only.** Subagents must call ``agent_finish`` from the
    multi-agent graph tools instead. Calling this finalizes everything:

    1. Verifies you are the root agent.
    2. Writes the four narrative sections to the scan record.
    3. Marks the scan completed and stops execution.

    **This is a terminal action, not a status probe.** Whatever you pass
    is persisted VERBATIM as the final, customer-facing report and then
    execution stops. There is no draft mode and no second chance: never
    submit placeholder, provisional, or "checking if done" text in any
    field, and never call ``finish_scan`` to poll whether subagents are
    done (use ``view_agent_graph`` / ``wait_for_agents`` for that).
    Call it exactly ONCE, only when every field holds genuine, finished
    assessment prose.

    **Pre-flight checklist (mandatory — do not skip):**

    1. **Call ``view_agent_graph`` first.** Inspect every entry in the
       summary. If ANY agent is in ``running`` / ``waiting`` state,
       you MUST NOT call ``finish_scan`` yet —
       wrap them up first via ``send_message_to_agent`` (ask them to
       finish), ``wait_for_agents`` (block until their report
       arrives), or ``stop_agent`` (graceful cancel). Only ``completed``
       / ``crashed`` / ``stopped`` agents are safe to leave behind.
       Calling ``finish_scan`` while children are alive orphans their
       work and produces an incomplete report.
    2. It's a good idea to call ``list_reports`` before finishing to
       review every finding filed in this scan (use ``get_report`` for
       full detail on any of them) so your ``executive_summary`` /
       ``technical_analysis`` are grounded in what was actually reported
       — don't invent or omit findings. All vulnerabilities you found are
       filed via ``create_vulnerability_report`` — or, for known-CVE
       dependency findings, ``create_dependency_report`` (un-reported
       findings are not tracked and not credited). A dependency CVE
       already filed via ``create_dependency_report`` counts as reported;
       it does NOT need re-filing here and does NOT block finishing.
    3. Don't double-report — one report per distinct vulnerability.
    4. **Attack-chaining gate.** Do NOT finish until you have genuinely
       considered chaining the confirmed findings into higher-impact,
       end-to-end attack paths and tested every plausibly-related
       combination. You may rule out combinations you can confidently
       call unrelated — note why instead of padding chains. Any
       validated chain must already be filed via
       ``create_vulnerability_report`` — a demonstrated end-to-end chain
       is a PoC-backed vulnerability, so it uses that tool even when one
       link is a dependency CVE (the standalone CVE stays in its own
       ``create_dependency_report``) — and surfaced prominently in
       ``executive_summary`` / ``technical_analysis``. Finding no real
       chain after a serious attempt is acceptable; skipping the
       chaining reasoning, or ignoring a plausibly-related combination,
       is not.
    5. **Discovery and coverage reconciliation.** Complete the gateway-backed
       wordlist, nested-path, parameter, method-matrix, and static-document/
       script review for each authorized HTTP target and call
       ``record_discovery`` with concrete evidence. A completed checklist
       reports what you examined; it never establishes that no undiscovered
       routes remain, so do not write the report as though the route space were
       exhausted. A target without a checklist is published as a discovery gap
       and does not stop this tool. Then call ``list_coverage`` and check
       what was actually assessed against the surfaces you enumerated
       during reconnaissance. Every surface you dispatched work on
       should have a coverage entry; anything still open should be a
       ``needs_follow_up`` row, not a silent omission. If a significant
       surface has no entry at all, dispatch an agent to cover it or
       record it as ``needs_follow_up`` before finishing. The response
       from this tool reports coverage counts and any unresolved rows.
    6. **No early exit on unstarted classes.** While spend and elapsed
       time are both under the point where the runtime starts the
       wind-down, this tool refuses to finish over a planned class
       recorded as a ``class-skip`` that was not reached or not budgeted.
       Dispatch that class, or record its real blocker on its own surface.

    **Calling this multiple times overwrites the previous report.**
    Make the single call comprehensive.

    **Report output rules** (this content may be rendered into generated
    reports):

    - Never mention internal infrastructure: no local/absolute paths
      (``/workspace/...``), no agent names, no sandbox/orchestrator/
      tooling references, no system prompts, no model-internal errors.
      Never leak internal identifiers (proxy request IDs, internal
      vulnerability report IDs, or any system-generated IDs) into any
      field.
    - Tone: formal, third-person, objective, concise. This is a
      consultant deliverable, not an engineering log.
    - Each section has a specific role:

        - ``executive_summary`` — for non-technical leadership. Risk
          posture, business impact (data exposure / compliance /
          reputation), notable criticals, overarching remediation
          theme.
        - ``methodology`` — frameworks followed (OWASP WSTG, PTES,
          OSSTMM, NIST), engagement type (black/gray/white box), scope
          and constraints, categories of testing performed. **No**
          internal execution detail.
        - ``technical_analysis`` — consolidated findings overview with
          severity model and systemic root causes. Reference individual
          vuln reports for repro steps; don't duplicate raw evidence.
        - ``recommendations`` — prioritized actions grouped by urgency
          (Immediate / Short-term / Medium-term), each with concrete
          remediation steps. End with retest/validation guidance.

    - **Formatting — use markdown in every field.** These fields may be
      rendered into generated reports, so structure them clearly: use
      ``**bold**`` for labels/emphasis, ``inline code`` for
      identifiers/paths/parameters, bullet or numbered lists for
      enumerations, and fenced code blocks (```` ```language ````) for
      any code/payload excerpts. Never emit one flat wall of prose or
      leave code unformatted.
    - **Each field is a section body, not a document.** The report adds
      the section title ("Executive Summary", "Methodology", ...) itself,
      so do NOT start a field with a heading such as ``# Executive
      Summary`` — it would print twice. Sub-headings (``##``) inside a
      field are fine.
    - If **zero** vulnerabilities were found, say so plainly and
      characterize the posture positively; ``technical_analysis`` should
      summarize the areas tested and confirm no issues, and
      ``recommendations`` should focus on general hardening.

    Example (abbreviated — mirror this structure, not the wording)::

        executive_summary:
            An external assessment of the **Acme Customer Portal**
            identified multiple weaknesses that could lead to
            unauthorized access to customer data.

            **Overall risk posture:** Elevated.

            **Key findings**
            - Confirmed SSRF in a URL-preview feature reaching internal
              network ranges.
            - Broken tenant isolation enabling cross-tenant data access.

            **Business impact**
            - Potential exposure of customer records across tenants.

        methodology:
            Conducted per the **OWASP WSTG**.

            **Engagement type:** Gray-box external test.
            **Scope:** `https://app.acme.example`, `.../api/v1/`.

            **Activities:** recon, authn/session review, authorization
            and tenant-isolation testing, input/SSRF testing.

        technical_analysis:
            **Severity model** reflects exploitability x impact.

            1. **SSRF in URL preview** (Critical) — insufficient
               destination validation; reaches link-local addresses.
            2. **Broken tenant isolation** (High) — object identifiers
               accepted without ownership checks.

            **Systemic themes:** authorization enforced inconsistently;
            no deny-by-default egress policy.

        recommendations:
            **Immediate**
            1. Remediate SSRF: enforce a destination allowlist,
               deny-by-default, re-validate on every redirect hop.

            **Short-term**
            2. Centralize authorization with deny-by-default middleware.

            **Retest & validation:** re-test immediate items to confirm
            SSRF and tenant-isolation controls hold.

    Args:
        executive_summary: Business-level summary for leadership.
        methodology: Frameworks, scope, and approach.
        technical_analysis: Consolidated findings + systemic themes.
        recommendations: Prioritized, actionable remediation.
        discovery_gaps: Reasons live discovery could not be completed, each beginning with the
            exact authorized target followed by a colon and the reason. Use only when a target
            remained unavailable. Each entry is published as an unresolved gap and supports no
            statement about the route space.
        discovery_out_of_scope: Exact authorized HTTP targets for which the user's scope forbids
            route enumeration. This outranks any discovery evidence already recorded for that
            target: the evidence moves to history and the report flags the conflict, because
            enumeration the user forbade cannot be published as coverage.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    parent_id = inner.get("parent_id")
    registered_root = (
        coordinator is not None
        and isinstance(me, str)
        and me in coordinator.parent_of
        and coordinator.parent_of[me] is None
    )
    if parent_id is None and not registered_root:
        # Unless the caller is a root its coordinator knows, the active-children check is
        # skipped and set_status marks nothing, so a success would leave the run in progress.
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": (
                    "Cannot finish scan: this agent is not a root registered with a coordinator, "
                    "so its children cannot be checked and the scan cannot be marked completed"
                ),
            },
            ensure_ascii=False,
            default=str,
        )
    if coordinator is not None and parent_id is None and me is not None:
        active_agents = await coordinator.active_agents_except(me)
        if active_agents and coordinator.reserve_stopped:
            active_agents = []
    else:
        active_agents = []

    if active_agents:
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": (
                    "Cannot finish scan while child agents are still active. "
                    "Wait for completion, send them finish instructions, or stop them first"
                ),
                "active_agents": active_agents,
            },
            ensure_ascii=False,
            default=str,
        )

    # The ledger is only touched once the report itself is publishable. A
    # rejected call that had already written its discovery reasons would leave
    # the final evidence changed by a report that was never accepted.
    section_errors = _report_section_errors(
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
    )
    if parent_id is None and section_errors:
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": "Validation failed",
                "errors": section_errors,
            },
            ensure_ascii=False,
            default=str,
        )
    refusal, input_pages = await _open_work(ctx, inner) if parent_id is None else (None, {})
    if refusal is not None:
        return json.dumps(refusal, ensure_ascii=False, default=str)

    discovery = (
        await asyncio.to_thread(
            _reconcile_discovery,
            inner=inner,
            coordinator=coordinator,
            agent_id=me,
            discovery_gaps=discovery_gaps,
            discovery_out_of_scope=discovery_out_of_scope,
        )
        if parent_id is None
        else None
    )

    result = await asyncio.to_thread(
        _do_finish,
        parent_id=parent_id,
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
        agent_graph=await coordinator.snapshot() if coordinator is not None else {},
        limitations=_discovery_limitations(discovery) + input_page_limitations(input_pages),
    )
    if discovery is not None:
        result["discovery"] = discovery
        incomplete = discovery.get("incomplete_targets") or []
        if incomplete:
            result["discovery_warning"] = (
                f"{len(incomplete)} HTTP target(s) carry no accepted discovery checklist and "
                "are published as discovery gaps. The report must present them as gaps, not "
                "as completed discovery, and must not state that the route space was exhausted."
            )
    if result.get("success") and result.get("scan_completed"):
        await _record_scan_end(coordinator)
    if (
        result.get("success")
        and result.get("scan_completed")
        and coordinator is not None
        and isinstance(me, str)
    ):
        await coordinator.set_status(me, "completed")
    return json.dumps(result, ensure_ascii=False, default=str)
