# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Reporting tools — file vuln findings (with dedup + CVSS) and read them back.

``create_vulnerability_report`` / ``create_dependency_report`` file findings;
``list_reports`` / ``get_report`` let any agent (notably the root orchestrator)
review what's been filed so far across the whole scan.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import weakref
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix.report.origin import origin_of
from strix.report.proof import is_validated, lead_count
from strix.tools.nullish import clean_optional
from strix.tools.proxy.tools import existing_request_ids
from strix.tools.reporting.proof_signal import (
    UNNAMED_WARNING,
    no_baseline_warning,
    normalize_auth_role,
    normalize_proof_signal,
    observed_proof_signal,
)


if TYPE_CHECKING:
    from collections.abc import Callable

    from strix.report.state import ReportState


logger = logging.getLogger(__name__)


_CVSS_VALID = {
    "attack_vector": ["N", "A", "L", "P"],
    "attack_complexity": ["L", "H"],
    "privileges_required": ["N", "L", "H"],
    "user_interaction": ["N", "R"],
    "scope": ["U", "C"],
    "confidentiality": ["N", "L", "H"],
    "integrity": ["N", "L", "H"],
    "availability": ["N", "L", "H"],
}


_CODE_LOCATION_FIELDS = (
    "repo",
    "file",
    "start_line",
    "end_line",
    "snippet",
    "label",
    "fix_before",
    "fix_after",
)


_REPO_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}(?:/[A-Za-z0-9._-]{1,100})?$")


def _valid_repo_name(repo: str) -> bool:
    return bool(_REPO_NAME.match(repo)) and all(seg.strip(".") for seg in repo.split("/"))


def _validate_file_path(path: str) -> str | None:
    if not path or not path.strip():
        return "file path cannot be empty"
    p = PurePosixPath(path)
    if p.is_absolute():
        return f"file path must be relative, got absolute: '{path}'"
    if ".." in p.parts:
        return f"file path must not contain '..': '{path}'"
    return None


def _normalize_code_locations(
    raw: list[dict[str, Any]] | None,
) -> list[dict[str, Any]] | None:
    if not raw:
        return None
    cleaned: list[dict[str, Any]] = []
    for loc in raw:
        normalized: dict[str, Any] = {}
        for field in _CODE_LOCATION_FIELDS:
            if field not in loc or loc[field] is None:
                continue
            value = loc[field]
            if field in ("start_line", "end_line"):
                try:
                    normalized[field] = int(value)
                except (TypeError, ValueError):
                    continue
            else:
                text = (
                    str(value).strip("\n")
                    if field in ("snippet", "fix_before", "fix_after")
                    else str(value).strip()
                )
                if text:
                    normalized[field] = text
        if normalized.get("file") and normalized.get("start_line") is not None:
            cleaned.append(normalized)
    return cleaned or None


def _validate_code_locations(locations: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for i, loc in enumerate(locations):
        path_err = _validate_file_path(loc.get("file", ""))
        if path_err:
            errors.append(f"code_locations[{i}]: {path_err}")
        repo = loc.get("repo")
        if repo is not None and not _valid_repo_name(repo):
            errors.append(
                f"code_locations[{i}]: repo must be 'owner/name' (or a bare repository name), "
                f"got '{repo}'"
            )
        start = loc.get("start_line")
        if not isinstance(start, int) or start < 1:
            errors.append(f"code_locations[{i}]: start_line must be a positive integer")
        end = loc.get("end_line")
        if end is None:
            errors.append(f"code_locations[{i}]: end_line is required")
        elif not isinstance(end, int) or end < 1:
            errors.append(f"code_locations[{i}]: end_line must be a positive integer")
        elif isinstance(start, int) and end < start:
            errors.append(f"code_locations[{i}]: end_line ({end}) must be >= start_line ({start})")
    return errors


def _extract_cve(cve: str) -> str:
    match = re.search(r"CVE-\d{4}-\d{4,}", cve)
    return match.group(0) if match else cve.strip()


def _validate_cve(cve: str) -> str | None:
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
        return f"invalid CVE format: '{cve}' (expected 'CVE-YYYY-NNNNN')"
    return None


def _extract_cwe(cwe: str) -> str:
    match = re.search(r"CWE-\d+", cwe)
    return match.group(0) if match else cwe.strip()


def _validate_cwe(cwe: str) -> str | None:
    # Recon reads at most ten significant digits.
    if not re.fullmatch(r"CWE-0*[1-9][0-9]{0,9}", cwe):
        return f"invalid CWE format: '{cwe}' (expected 'CWE-NNN')"
    return None


def _calculate_cvss(breakdown: dict[str, str]) -> tuple[float, str, str]:
    from cvss import CVSS3

    vector = (
        f"CVSS:3.1/AV:{breakdown['attack_vector']}/AC:{breakdown['attack_complexity']}/"
        f"PR:{breakdown['privileges_required']}/UI:{breakdown['user_interaction']}/"
        f"S:{breakdown['scope']}/C:{breakdown['confidentiality']}/"
        f"I:{breakdown['integrity']}/A:{breakdown['availability']}"
    )

    try:
        cvss = CVSS3(vector)
        score = cvss.scores()[0]
        base_severity = cvss.severities()[0].lower()
    except Exception as exc:
        msg = f"Failed to calculate CVSS for validated vector: {vector}"
        raise ValueError(msg) from exc

    severity = "info" if base_severity == "none" else base_severity
    return score, severity, vector


_REQUIRED_FIELDS = {
    "title": "Title cannot be empty",
    "description": "Description cannot be empty",
    "impact": "Impact cannot be empty",
    "target": "Target cannot be empty",
    "technical_analysis": "Technical analysis cannot be empty",
    "poc_description": "PoC description cannot be empty",
    "poc_script_code": "PoC script/code is REQUIRED - provide the actual exploit/payload",
    "remediation_steps": "Remediation steps cannot be empty",
    "evidence": "Evidence cannot be empty - provide concrete proof of the finding",
    "assumptions": "Assumptions cannot be empty - state exploitability prerequisites",
}

_VALID_FIX_EFFORT = frozenset({"trivial", "low", "medium", "high"})
_VALID_CONFIDENCE = frozenset({"high", "medium", "low"})
# Set only by the exploitation queue's promote_finding; create_vulnerability_report never
# passes one, so a report without it keeps resolving by its evidence on the recon side.
_VALID_PROOF_STATUS = frozenset({"exploited", "lead"})
_MAX_HTTP_EXCHANGE_IDS = 10
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_MAX_HTTP_EXCHANGE_ID_CHARS = 128
# Under contained egress the trusted gateway, not Caido, records the traffic and
# names each exchange ``gw-<instance>-<uuid4 hex>``.
_GATEWAY_CAPTURE_ID = re.compile(r"gw-[A-Za-z0-9._-]{1,64}-[0-9a-f]{32}")


def _validate_required_text(fields: dict[str, str]) -> list[str]:
    """Report every ``_REQUIRED_FIELDS`` entry that arrived blank."""
    return [
        msg for name, msg in _REQUIRED_FIELDS.items() if not str(fields.get(name) or "").strip()
    ]


def _normalize_http_exchange_ids(raw: Any) -> tuple[list[str] | None, list[str]]:
    """Return distinct proxy exchange ids in their original order."""
    if raw is None:
        return None, []
    if not isinstance(raw, list):
        return None, ["http_exchange_ids must be a list of proxy request ids"]

    normalized: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    for index, value in enumerate(raw):
        if not isinstance(value, str):
            errors.append(f"http_exchange_ids[{index}] must be a string")
            continue
        request_id = value.strip()
        if not request_id:
            errors.append(f"http_exchange_ids[{index}] cannot be empty")
            continue
        if len(request_id) > _MAX_HTTP_EXCHANGE_ID_CHARS:
            errors.append(
                f"http_exchange_ids[{index}] must be {_MAX_HTTP_EXCHANGE_ID_CHARS} "
                "characters or fewer"
            )
            continue
        if any(ord(char) < 0x21 or ord(char) > 0x7E for char in request_id):
            errors.append(f"http_exchange_ids[{index}] must contain only visible ASCII characters")
            continue
        if not request_id.isdigit() and not _GATEWAY_CAPTURE_ID.fullmatch(request_id):
            errors.append(
                f"http_exchange_ids[{index}] must be a numeric proxy request id "
                "or a gateway capture id"
            )
            continue
        if request_id not in seen:
            seen.add(request_id)
            normalized.append(request_id)
            if len(normalized) > _MAX_HTTP_EXCHANGE_IDS:
                errors.append(
                    f"http_exchange_ids can contain at most "
                    f"{_MAX_HTTP_EXCHANGE_IDS} distinct request ids"
                )
                break
    return normalized, errors


_HTTP_EXCHANGE_UNVERIFIED_WARNING = (
    "http_exchange_ids were stored without verification because the proxy project did "
    "not respond in time. Ids that do not exist in the project will not render as evidence."
)

_HTTP_EXCHANGE_UNCITED_WARNING = (
    "This report filed as a lead because it cited no http_exchange_ids. Citing the captured "
    "exchange that shows the proof in http_exchange_ids lets it validate."
)


async def _verify_http_exchange_ids(
    ctx: RunContextWrapper,
    raw: Any,
) -> tuple[list[str] | None, list[str], str | None]:
    """Verify proxy exchange IDs against the current Caido project.

    IDs the project does not know are rejected. When the proxy itself cannot be
    queried the IDs are kept and a warning is returned instead: a slow or
    unreachable proxy must never strip evidence from a finding, and consumers
    resolve each id against the recorded traffic before rendering it.
    """
    request_ids, errors = _normalize_http_exchange_ids(raw)
    if request_ids is None or errors or not request_ids:
        return request_ids, errors, None

    try:
        existing_ids = await existing_request_ids(ctx, request_ids)
    except Exception:  # noqa: BLE001
        logger.warning(
            "Could not verify HTTP exchange IDs against the current Caido project",
            exc_info=True,
        )
        return request_ids, [], _HTTP_EXCHANGE_UNVERIFIED_WARNING

    missing_ids = [request_id for request_id in request_ids if request_id not in existing_ids]
    if missing_ids:
        return (
            None,
            [
                "http_exchange_ids do not exist in the current proxy project: "
                + ", ".join(missing_ids)
            ],
            None,
        )
    return request_ids, [], None


async def _assess_direct_report_proof(
    ctx: RunContextWrapper, raw_ids: Any
) -> tuple[list[str] | None, dict[str, Any], str | None]:
    """Hold a directly filed report to the proof bar ``promote_finding`` applies.

    Returns ``(ids, proof_fields, warning)``. The decision is ``assess_proof_with_integrity``, the
    same function the exploitation queue calls: one verified id is enough here, anything else files
    as a lead with the reason recorded. Syntactically invalid ids are rejected by the caller first.
    """
    from strix.tools.exploitation.tool import (
        NO_EXCHANGE_SOURCE_REASON,
        assess_proof_with_integrity,
    )

    cited, _ = _normalize_http_exchange_ids(raw_ids)
    ids, status, reason, source, sha, captured_at = await assess_proof_with_integrity(
        ctx, list(cited or []), require_all=False
    )
    fields: dict[str, Any] = {"proof_status": status}
    if sha:
        fields["capture_integrity_sha256"] = sha
    if captured_at:
        fields["captured_at"] = captured_at
    if reason:
        fields["proof_status_reason"] = reason
    if source:
        fields["proof_source"] = source
    if reason == NO_EXCHANGE_SOURCE_REASON:
        # Nothing could check the ids, which is not the same as the ids being wrong. Keep them
        # on the lead: they are what tells a dynamic claim from a static finding downstream.
        return cited or None, fields, None
    if status == "lead" and not cited:
        # Filing refuses neither this report nor an id the agent never had, and nothing here
        # attaches an exchange on the agent's behalf: that risks citing the wrong one and
        # over-crediting a lead the agent still has to prove. The warning is the only nudge —
        # name the parameter and what citing the right exchange would do.
        return ids, fields, _HTTP_EXCHANGE_UNCITED_WARNING
    warning = _HTTP_EXCHANGE_UNVERIFIED_WARNING if status == "lead" and ids else None
    return ids, fields, warning


# Fields that carry or describe the proof behind a report. A revision that changes
# one of them on a proven report has to pass the exchange check again.
_PROOF_BEARING_FIELDS = (
    "evidence",
    "target",
    "endpoint",
    "method",
    "poc_description",
    "poc_script_code",
    "http_exchange_ids",
)

# What a promoted report stores from the capture itself.
_CAPTURE_BOUND_FIELDS = ("evidence", "target", "endpoint", "method")

PROOF_INVALIDATED_PREFIX = "proof_invalidated:"
_EXCHANGE_SOURCE_DOWN = "could not be queried"


_PROOF_UPDATE_LOCKS: weakref.WeakKeyDictionary[Any, dict[str, asyncio.Lock]] = (
    weakref.WeakKeyDictionary()
)


def _proof_update_lock(report_id: str) -> asyncio.Lock:
    """One lock per report and event loop keeps each proof check with its write.

    Two agents revising the same proven report would otherwise each check their own
    version of the ids and evidence, and the second write could land on a combination
    nobody checked.
    """
    loop = asyncio.get_running_loop()
    locks = _PROOF_UPDATE_LOCKS.setdefault(loop, {})
    return locks.setdefault(report_id.strip(), asyncio.Lock())


class _ProofUnavailableError(Exception):
    """The exchange source did not answer, so the proof check has no verdict yet."""


class _PromotedTriggerMovedError(Exception):
    """A revision keeps a promoted report's ids but moves its trigger out of first place."""


def _stored_report(report_id: str) -> dict[str, Any] | None:
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    if state is None:
        return None
    return next((r for r in state.get_existing_vulnerabilities() if r.get("id") == report_id), None)


def _replaces(report: dict[str, Any], fields: dict[str, Any], name: str) -> bool:
    """Whether a revision carries a value for ``name`` that differs from the stored one."""
    value = fields.get(name)
    if value is None:
        return False
    if isinstance(value, str):
        # The same placeholders the update itself ignores ("null", "none", blank).
        cleaned = clean_optional(value)
        if cleaned is None:
            return False
        value = cleaned
    if name == "http_exchange_ids":
        return list(value) != list(report.get(name) or [])
    return bool(value != report.get(name))


def _touches_proof(report: dict[str, Any], fields: dict[str, Any]) -> bool:
    """Whether a revision replaces something a proven report's proof rests on."""
    return any(_replaces(report, fields, name) for name in _PROOF_BEARING_FIELDS)


def _is_promoted_proof(report: dict[str, Any]) -> bool:
    origin = report.get("proof_origin")
    if origin is not None:
        return bool(origin == "promotion")
    merges = [
        entry
        for entry in report.get("update_history") or []
        if isinstance(entry, dict) and entry.get("kind") == "proof_merge"
    ]
    if merges:
        return bool(merges[-1].get("merged_from_queue_item"))
    return bool(report.get("queue_item_id"))


async def _verified_supplemental_ids(
    ctx: RunContextWrapper, cited: list[str], required: list[str]
) -> list[str]:
    from strix.tools.exploitation.tool import NO_EXCHANGE_SOURCE_REASON, assess_proof_with_integrity

    retained = []
    for exchange_id in cited:
        if exchange_id in required:
            retained.append(exchange_id)
            continue
        ids, status, reason, _, _, _ = await assess_proof_with_integrity(
            ctx, [exchange_id], require_all=False
        )
        if reason and (_EXCHANGE_SOURCE_DOWN in reason or reason == NO_EXCHANGE_SOURCE_REASON):
            raise _ProofUnavailableError(reason)
        if status == "exploited":
            retained.extend(ids or [])
    return retained


def _proof_demotion(
    reason: str | None, verified: list[str] | None, promoted: bool, required: list[str]
) -> dict[str, Any]:
    demotion: dict[str, Any] = {
        "proof_status": "lead",
        "proof_status_reason": f"{PROOF_INVALIDATED_PREFIX} {reason or ''}".strip(),
    }
    if reason and "capture integrity could not be verified" in reason:
        if promoted and required and required[0] not in (verified or []):
            demotion["http_exchange_ids"] = []
        else:
            demotion["http_exchange_ids"] = list(verified or [])
    return demotion


async def _revalidate_proof(  # noqa: PLR0911
    ctx: RunContextWrapper, report_id: str, fields: dict[str, Any]
) -> dict[str, Any]:
    """Proof fields to write with a revision of a proven report.

    Returns ``{}`` when the report is not proven or the revision leaves its proof
    alone. Otherwise the same exchange check that filed the report runs again over
    the ids the revised report will carry. The report keeps ``exploited`` only when
    that check passes, and demotes to ``lead`` with the reason recorded. Proof text
    in ``evidence`` never counts: only ``http_exchange_ids`` can prove a report.
    """
    report = _stored_report(report_id)
    if report is None or report.get("proof_status") != "exploited":
        return {}
    if not _touches_proof(report, fields):
        return {}

    promoted = _is_promoted_proof(report)
    if promoted and any(_replaces(report, fields, name) for name in _CAPTURE_BOUND_FIELDS):
        # A promoted report's evidence is the captured exchange itself. Agent text in its
        # place is no longer bound to the capture, and nothing can rebind it here.
        return {
            "proof_status": "lead",
            "proof_status_reason": (
                f"{PROOF_INVALIDATED_PREFIX} the captured evidence of a promoted "
                "report was replaced"
            ),
        }

    raw = fields.get("http_exchange_ids")
    stored = list(report.get("http_exchange_ids") or [])
    ids = raw if raw is not None else stored
    normalized = _normalize_http_exchange_ids(ids)[0] or []
    original = report.get("promotion_exchange_ids")
    required = list(original) if isinstance(original, list) else stored
    moved = required and set(required) <= set(normalized) and normalized[:1] != required[:1]
    if promoted and moved:
        # Only the order changed. Refuse it rather than demote: the proof still stands, and an
        # agent tidying its citations must not cost a proven finding (#4480).
        raise _PromotedTriggerMovedError(required[0])
    if promoted and (not set(required) <= set(normalized) or normalized[:1] != required[:1]):
        # The stored evidence belongs to the original trigger and control exchanges.
        return {
            "proof_status": "lead",
            "proof_status_reason": (
                f"{PROOF_INVALIDATED_PREFIX} a promoted report must keep its original exchange ids"
            ),
        }
    from strix.tools.exploitation.tool import (
        NO_EXCHANGE_SOURCE_REASON,
        assess_proof_with_integrity,
    )

    cited, _ = _normalize_http_exchange_ids(ids)
    if not cited:
        # Nothing left to check: a definite failure, whatever the exchange source is doing.
        return {
            "proof_status": "lead",
            "proof_status_reason": f"{PROOF_INVALIDATED_PREFIX} no exchange id remains",
        }
    # A promoted report was filed on trigger plus control, so every id must still verify.
    verified, status, reason, source, sha, stamp = await assess_proof_with_integrity(
        ctx, required if promoted else list(cited or []), require_all=promoted
    )
    if status == "exploited":
        # The hash and capture time describe the capture now cited, not the one replaced.
        kept: dict[str, Any] = {
            "proof_source": source,
            "capture_integrity_sha256": sha,
            "captured_at": stamp,
        }
        if promoted:
            retained = await _verified_supplemental_ids(ctx, cited, required)
            if retained != cited:
                kept["http_exchange_ids"] = retained
        if not promoted and verified and list(verified) != list(cited):
            # A capture that failed its hash must not stay linked as evidence beside one that
            # passed, as at filing.
            kept["http_exchange_ids"] = list(verified)
        return {key: value for key, value in kept.items() if value}
    if reason and (_EXCHANGE_SOURCE_DOWN in reason or reason == NO_EXCHANGE_SOURCE_REASON):
        # No answer, or no source at all, is not a failed check. Refuse the update so a
        # retry can still prove it.
        raise _ProofUnavailableError(reason)
    return _proof_demotion(reason, verified, promoted, required)


def _with_warning(result: dict[str, Any], warning: str | None) -> dict[str, Any]:
    if warning and result.get("success"):
        result["warning"] = warning
    return result


def _validate_cvss_breakdown(breakdown: Any) -> list[str]:
    """Check the 8 CVSS metrics are all present with legal values."""
    if not isinstance(breakdown, dict) or not breakdown:
        return ["cvss_breakdown: must be an object with the 8 CVSS metrics"]
    return [
        f"Invalid {name}: {breakdown.get(name)}. Must be one of: {valid}"
        for name, valid in _CVSS_VALID.items()
        if breakdown.get(name) not in valid
    ]


def _validate_identifiers(
    cve: str | None, cwe: str | None
) -> tuple[str | None, str | None, list[str]]:
    """Normalize and validate the optional CVE / CWE identifiers."""
    errors: list[str] = []
    if cve:
        cve = _extract_cve(cve)
        cve_err = _validate_cve(cve)
        if cve_err:
            errors.append(cve_err)
    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)
    return cve, cwe, errors


def _validate_weakness(cwe: str | None, no_cwe_reason: str | None) -> tuple[str | None, list[str]]:
    """A new report names its CWE, or says why no CWE describes it.

    Returns ``(reason, errors)``. A named CWE wins, so the reason is then dropped.
    """
    if str(cwe or "").strip():
        return None, []
    reason = str(no_cwe_reason or "").strip()
    if reason:
        return reason, []
    return None, [
        "cwe is required: give the most specific CWE-NNN for this weakness. Only if no CWE "
        "describes it, leave cwe out and say why in no_cwe_reason. Never guess an id."
    ]


def _validate_analysis_fields(
    *,
    counterevidence: str,
    confidence: str,
    confidence_rationale: str | None,
    severity_change_conditions: str,
) -> list[str]:
    """Validate the counterevidence / confidence closure metadata."""
    errors: list[str] = []
    if not str(counterevidence or "").strip():
        errors.append(
            "Counterevidence cannot be empty - state the strongest evidence against "
            "this finding, or what you checked and found none (e.g. 'no input "
            "validation, WAF, or authorization check found on this path')"
        )
    if not str(severity_change_conditions or "").strip():
        errors.append(
            "severity_change_conditions cannot be empty - state the one concrete piece "
            "of evidence that would raise or lower the severity"
        )
    if confidence not in _VALID_CONFIDENCE:
        errors.append(
            f"Invalid confidence: {confidence!r}. Must be one of: {sorted(_VALID_CONFIDENCE)}"
        )
    elif confidence != "high" and not str(confidence_rationale or "").strip():
        errors.append(
            "confidence_rationale is required when confidence is not 'high' - name the "
            "gap (e.g. static-only trace, unconfirmed reachability, no runtime access)"
        )
    return errors


def _validate_fix_verification(
    locations: list[dict[str, Any]] | None,
    fix_verification: str | None,
) -> list[str]:
    """Require a verification statement whenever an applyable fix is proposed."""
    if not locations or not any(loc.get("fix_after") for loc in locations):
        return []
    if str(fix_verification or "").strip():
        return []
    return [
        "fix_verification is REQUIRED when any code_location carries a 'fix_after' - "
        "a suggestion a reviewer can click to apply must be verified first. State, in "
        "order: (1) security closure - re-trace the source->sink path through the "
        "PATCHED code and say why it is now blocked; (2) bypass review - re-read the "
        "diff without your original rationale and name the equivalent sinks, sibling "
        "call sites, and alternate malicious input classes you checked; (3) preserved "
        "behavior - the legitimate inputs, APIs, and error semantics that still work; "
        "(4) how each was checked (executed vs. reasoned), naming any unrun check as "
        "an explicit gap. If you cannot make these statements, drop 'fix_after' and "
        "leave the location informational."
    ]


def _finding_class_of(report: dict[str, Any]) -> str:
    """Resolve the class of a stored finding.

    A finding filed before ``finding_class`` was persisted still carries the
    metadata of its class. A record with dependency metadata is a dependency
    finding even when the field is absent, so read the metadata before falling
    back to dynamic.
    """
    declared = str(report.get("finding_class") or "").lower()
    if declared:
        return declared
    if report.get("dependency_metadata"):
        return "dependency_cve"
    return "dynamic"


_UPDATE_TEXT_FIELDS = (
    "title",
    "description",
    "impact",
    "target",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "remediation_steps",
    "evidence",
    "assumptions",
    "counterevidence",
    "confidence_rationale",
    "severity_change_conditions",
    "endpoint",
    "method",
    "fix_verification",
    "fix_pr_body",
    "contextual_cvss_reasoning",
)


def _collect_update_changes(  # noqa: PLR0912, PLR0915
    fields: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Validate the fields a revision replaces and return them with any errors."""
    errors: list[str] = []
    changes: dict[str, Any] = {}

    for name in _UPDATE_TEXT_FIELDS:
        value = clean_optional(fields.get(name))
        if value is not None:
            changes[name] = value

    confidence = clean_optional(fields.get("confidence"))
    if confidence is not None:
        confidence = confidence.lower()
        if confidence not in _VALID_CONFIDENCE:
            errors.append(
                f"Invalid confidence: {confidence!r}. Must be one of: {sorted(_VALID_CONFIDENCE)}"
            )
        else:
            changes["confidence"] = confidence

    fix_effort = clean_optional(fields.get("fix_effort"))
    if fix_effort is not None:
        fix_effort = fix_effort.lower()
        if fix_effort not in _VALID_FIX_EFFORT:
            errors.append(
                f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
            )
        else:
            changes["fix_effort"] = fix_effort

    breakdown = fields.get("cvss_breakdown")
    if breakdown is not None:
        breakdown_errors = _validate_cvss_breakdown(breakdown)
        errors.extend(breakdown_errors)
        if not breakdown_errors:
            try:
                cvss_score, severity, _vector = _calculate_cvss(breakdown)
            except ValueError as exc:
                errors.append(str(exc))
            else:
                # The rating belongs to the vector, so a revised vector carries
                # its own score and severity rather than leaving the old ones.
                changes["cvss_breakdown"] = breakdown
                changes["cvss"] = cvss_score
                changes["severity"] = severity

    raw_locations = fields.get("code_locations")
    locations = _normalize_code_locations(raw_locations)
    if locations:
        errors.extend(_validate_code_locations(locations))
        errors.extend(_validate_fix_verification(locations, changes.get("fix_verification")))
        changes["code_locations"] = locations
    elif raw_locations:
        errors.append(
            "code_locations were dropped as unusable - every location needs a relative "
            "'file' and an integer 'start_line'"
        )

    cve, cwe, identifier_errors = _validate_identifiers(
        clean_optional(fields.get("cve")), clean_optional(fields.get("cwe"))
    )
    errors.extend(identifier_errors)
    if cve:
        changes["cve"] = cve
    if cwe:
        changes["cwe"] = cwe

    raw_http_exchange_ids = fields.get("http_exchange_ids")
    http_exchange_ids, http_exchange_errors = _normalize_http_exchange_ids(raw_http_exchange_ids)
    errors.extend(http_exchange_errors)
    if raw_http_exchange_ids is not None and not http_exchange_errors:
        changes["http_exchange_ids"] = http_exchange_ids or []

    proof_signal, signal_errors = normalize_proof_signal(fields.get("proof_signal"))
    auth_role, role_errors = normalize_auth_role(fields.get("auth_role"))
    errors.extend(signal_errors + role_errors)
    if proof_signal:
        changes["proof_signal"] = proof_signal
    if auth_role:
        changes["auth_role"] = auth_role
    if fields.get("authz_bypass") is not None:
        changes["authz_bypass"] = bool(fields["authz_bypass"])
    if not proof_signal and not signal_errors and ({"auth_role", "authz_bypass"} & set(changes)):
        errors.append("auth_role and authz_bypass are only written together with proof_signal")

    return changes, errors


# Evidence that only a dynamic finding carries. A dependency finding describes a
# package, not a request against an endpoint.
_DYNAMIC_ONLY_UPDATE_FIELDS = (
    "endpoint",
    "method",
    "poc_description",
    "poc_script_code",
    "http_exchange_ids",
    "proof_signal",
    "auth_role",
    "authz_bypass",
)

# A dependency finding is rated in the context of the codebase that pins it, and
# that rating is only shown with the reasoning behind it.
_DEPENDENCY_ONLY_UPDATE_FIELDS = ("contextual_cvss_reasoning",)


def _reject_cross_class_revision(
    report_id: str,
    matched_class: str,
    offending: list[str],
) -> dict[str, Any]:
    logger.info(
        "Revision of %s carries fields (%s) a %s finding does not hold; rejecting",
        report_id,
        ", ".join(offending),
        matched_class,
    )
    return {
        "success": False,
        "error": (
            f"Report '{report_id}' is a {matched_class} finding, so it cannot carry "
            f"{', '.join(offending)}. File your proof as its own vulnerability report "
            "instead of writing it onto this one."
        ),
        "report_id": report_id,
        "finding_class": matched_class,
        "rejected_fields": offending,
    }


def _rate_dependency_revision(
    report_id: str,
    matched: dict[str, Any],
    changes: dict[str, Any],
) -> dict[str, Any] | None:
    """Turn a replacement ``cvss_breakdown`` into the contextual rating of a dependency.

    A dependency record keeps its rating as ``cvss``/``severity`` plus the
    contextual breakdown, vector and reasoning inside ``dependency_metadata``.
    The package identity in that metadata is copied over untouched. A new
    breakdown needs its own reasoning. The reasoning alone can be corrected
    when the record already carries the breakdown it explains.
    """
    breakdown = changes.pop("cvss_breakdown", None)
    reasoning = changes.pop("contextual_cvss_reasoning", None)
    if breakdown is None and reasoning is None:
        return None

    metadata = dict(matched.get("dependency_metadata") or {})
    if breakdown is None and not metadata.get("contextual_cvss_breakdown"):
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "cvss_breakdown is required: this dependency finding carries no "
                "contextual rating yet, so contextual_cvss_reasoning has nothing to explain"
            ],
            "report_id": report_id,
        }
    if reasoning is None:
        return {
            "success": False,
            "error": "Validation failed",
            "errors": [
                "contextual_cvss_reasoning is required: a dependency finding is re-rated "
                "with the cvss_breakdown observed in this codebase together with the "
                "reasoning a reader can check"
            ],
            "report_id": report_id,
        }

    if breakdown is not None:
        score, _severity, vector = _calculate_cvss(breakdown)
        metadata["contextual_cvss_breakdown"] = breakdown
        metadata["contextual_cvss_score"] = score
        metadata["contextual_cvss_vector"] = vector
    metadata["contextual_cvss_reasoning"] = reasoning[:_MAX_CONTEXTUAL_REASONING_CHARS]
    changes["dependency_metadata"] = metadata
    return None


def _fit_revision_to_class(
    report_state: ReportState,
    report_id: str,
    changes: dict[str, Any],
) -> dict[str, Any] | None:
    """Keep a revision inside the class of the finding it names.

    A finding keeps its class and the metadata that belongs to it. Writing an
    exploit onto a dependency record would leave it carrying a package pin next
    to a request against an endpoint, so the proof belongs in its own dynamic
    finding instead. A dependency finding is still re-rated, through the
    contextual CVSS it was filed with.
    """
    matched = next(
        (r for r in report_state.get_existing_vulnerabilities() if r.get("id") == report_id),
        None,
    )
    if matched is None:
        return None

    matched_class = _finding_class_of(matched)
    foreign = (
        _DEPENDENCY_ONLY_UPDATE_FIELDS
        if matched_class == "dynamic"
        else _DYNAMIC_ONLY_UPDATE_FIELDS
    )
    offending = [name for name in foreign if name in changes]
    if offending:
        return _reject_cross_class_revision(report_id, matched_class, offending)
    if matched_class == "dynamic":
        replay = [k for k in ("proof_signal", "auth_role", "authz_bypass") if k in changes]
        if replay and matched.get("proof_status") != "exploited":
            return {
                "success": False,
                "error": (
                    f"Report '{report_id}' is not a proven finding, so it cannot carry "
                    f"{', '.join(replay)}."
                ),
                "report_id": report_id,
                "rejected_fields": replay,
            }
        return None
    return _rate_dependency_revision(report_id, matched, changes)


def _read_revision(
    report_id: str, update_reason: str, fields: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Return the changes a revision asks for, or the reason it cannot be acted on."""
    if not report_id or not str(update_reason or "").strip():
        missing = "report_id" if not report_id else "update_reason"
        return {}, {
            "success": False,
            "error": (
                f"{missing} cannot be empty - name the report you are revising and state "
                "what you learned that it does not yet carry"
            ),
        }

    changes, errors = _collect_update_changes(fields)
    if errors:
        return {}, {"success": False, "error": "Validation failed", "errors": errors}
    if not changes:
        return {}, {
            "success": False,
            "error": "No fields to update - pass at least one field you want to replace",
        }
    return changes, None


def _report_by_id(report_id: str) -> dict[str, Any]:
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    reports = state.vulnerability_reports if state is not None else []
    return next((r for r in reports if r.get("id") == report_id), {})


async def _capture_added_proof(
    _ctx: RunContextWrapper, report_id: str, added: list[str], versions: dict[str, int]
) -> None:
    """Record each exchange an update newly cites as unavailable, without fetching it.

    The update's checks before the save can use most of its 60-second call, so a fetch here
    could time out a change that already landed. An existing entry is never replaced: on a
    resumed run it may stand for an evidence link the host has already stored.
    """
    from strix.report.state import get_global_report_state

    state = get_global_report_state()
    if state is None:
        return

    def valid(exchange_id: str) -> bool:
        report = _report_by_id(report_id)
        return bool(
            report.get("proof_status") == "exploited"
            and exchange_id in (report.get("http_exchange_ids") or [])
            and state._citation_versions.get((report_id, exchange_id), 0) == versions[exchange_id]
        )

    for exchange_id in added:
        with state._revision_lock:
            if valid(exchange_id) and exchange_id not in state.proof_captures.get(report_id, {}):
                state.keep_proof_capture(
                    report_id, exchange_id, {"unavailable": "the exchange could not be fetched"}
                )


def _do_update(
    *,
    report_id: str,
    update_reason: str,
    fields: dict[str, Any],
    proof: dict[str, Any] | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
    signal_checked_against: tuple[str, int] | None = None,
    proof_checked_revision: int | None = None,
    on_saved: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Apply an agent's own revision to a report it can name.

    Editing a finding is its own operation and the only way a filed finding
    changes. Deduplication never reaches this path: it only decides whether a
    new candidate is a finding already on file. ``on_saved`` reads the saved
    report before any other revision or merge can land on it.
    """
    report_id = (report_id or "").strip()
    changes, rejection = _read_revision(report_id, update_reason, fields)
    if rejection is not None:
        return rejection

    from strix.report.state import ReportRevisionRollbackError, get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
        }

    class_error = _fit_revision_to_class(report_state, report_id, changes)
    if class_error is not None:
        return class_error
    if proof:
        # Written with the revision, so a demotion never trails the content it judges.
        changes.update(proof)

    with report_state._revision_lock:
        try:
            updated = report_state.update_vulnerability_report(
                report_id,
                changes,
                update_reason=update_reason,
                updated_by_agent_id=agent_id,
                updated_by_agent_name=agent_name,
                signal_checked_against=signal_checked_against,
                proof_checked_revision=proof_checked_revision,
            )
        except Exception as e:
            logger.exception("update_vulnerability_report persistence failed")
            if isinstance(e, ReportRevisionRollbackError):
                error = f"Failed to revise report '{report_id}': {e!s}; inspect and retry."
            else:
                error = (
                    f"Failed to revise report '{report_id}': {e!s}. "
                    "The report still carries its previous content; retry the update."
                )
            return {"success": False, "error": error, "report_id": report_id}
        if updated is not None and on_saved is not None:
            on_saved(updated)
    if updated is None:
        known = [r.get("id") for r in report_state.get_existing_vulnerabilities()]
        if report_id not in known:
            error = f"Report with id '{report_id}' not found"
        else:
            error = f"Report '{report_id}' already says this - nothing in your update changes it"
        return {"success": False, "error": error, "report_id": report_id}

    if proof and proof.get("proof_status") == "lead":
        # The report is already demoted. The queue follows, and reads reconcile it again if a
        # crash lands between the two writes.
        from strix.tools.exploitation.tool import reconcile_queue_with_reports

        reconcile_queue_with_reports()

    logger.info(
        "Vulnerability report %s revised by its author: severity=%s cvss=%s fields=%s",
        report_id,
        updated.get("severity"),
        updated.get("cvss"),
        ", ".join(sorted(changes)),
    )
    return {
        "success": True,
        "action": "updated",
        "message": f"Report '{report_id}' now carries your revision. Do not file it again.",
        "report_id": report_id,
        "updated_fields": sorted(changes),
        "severity": updated.get("severity"),
        "cvss_score": updated.get("cvss"),
        "proof_status": updated.get("proof_status"),
    }


def _do_delete(
    *,
    report_id: str,
    delete_reason: str,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    """Withdraw a report an agent filed and has since disproved.

    Deletion is for a finding that is not a vulnerability at all. A finding
    that is real but weaker than filed is revised, not deleted.
    """
    report_id = (report_id or "").strip()
    delete_reason = (delete_reason or "").strip()
    if not report_id or not delete_reason:
        missing = "report_id" if not report_id else "delete_reason"
        return {
            "success": False,
            "error": (
                f"{missing} cannot be empty - name the report you are withdrawing and state "
                "what disproved it"
            ),
        }

    from strix.report.state import ReportRollbackError, get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
        }

    try:
        deleted = report_state.delete_vulnerability_report(
            report_id,
            delete_reason=delete_reason,
            deleted_by_agent_id=agent_id,
            deleted_by_agent_name=agent_name,
        )
    except Exception as e:
        logger.exception("delete_vulnerability_report persistence failed")
        if isinstance(e, ReportRollbackError):
            outcome = (
                f"{e.cause!s}. The report is still on file, but its on-disk indexes could "
                "not be rewritten and may be stale until the next report is saved"
            )
        else:
            outcome = f"{e!s}. The report is still on file"
        return {
            "success": False,
            "error": f"Failed to delete report '{report_id}': {outcome}; retry the deletion.",
            "report_id": report_id,
        }
    if deleted is None:
        return {
            "success": False,
            "error": f"Report with id '{report_id}' not found",
            "report_id": report_id,
        }

    logger.info(
        "Vulnerability report %s deleted by %s (reason_len=%d)",
        report_id,
        agent_id or "an agent",
        len(delete_reason),
    )
    return {
        "success": True,
        "action": "deleted",
        "message": (
            f"Report '{report_id}' ({deleted.get('title')}) is withdrawn and no longer "
            "counts as a finding of this scan. Do not file it again unless new evidence "
            "proves it."
        ),
        "report_id": report_id,
        "title": deleted.get("title"),
        "severity": deleted.get("severity"),
        "proof_status": deleted.get("proof_status"),
    }


def _proof_is_stronger(candidate_status: str | None, matched: dict[str, Any]) -> bool:
    """Only a verified proof beats a report that is not already verified."""
    # A report filed directly carries no status, and its exchange ids may be unchecked
    # (a proxy timeout keeps them). The merge history keeps what the proof replaced.
    return candidate_status == "exploited" and matched.get("proof_status") != "exploited"


def _same_identity(
    candidate: dict[str, Any],
    cwe: str | None,
    matched: dict[str, Any],
    endpoint_as_written: str | None = None,
) -> bool:
    """Deterministic identity check that gates a proof merge.

    The duplicate judgment is a model call, so a merge also needs the same endpoint,
    method and weakness class, and the same target. Paths keep their case, since
    they can be case-sensitive. Both targets must be URLs with the same origin, so a
    promotion that omits its target (and defaults it to the endpoint) files as new
    instead of merging across hosts. A field missing on either side
    fails closed. ``endpoint_as_written`` is the endpoint before the host added the query of the
    capture; the matched report may carry either.
    """
    endpoint = str(candidate.get("endpoint") or "").strip()
    method = str(candidate.get("method") or "").strip().upper()
    weakness = str(cwe or "").strip().upper()
    if not (endpoint and method and weakness):
        return False
    if (
        str(matched.get("endpoint") or "").strip()
        not in {endpoint, (endpoint_as_written or endpoint).strip()}
        or method != str(matched.get("method") or "").strip().upper()
        or weakness != str(matched.get("cwe") or "").strip().upper()
    ):
        return False
    mine = origin_of(candidate.get("target"))
    return mine is not None and mine == origin_of(matched.get("target"))


def _same_claimed_request(proof: dict[str, Any], matched: dict[str, Any]) -> bool:
    """Whether a promotion's receipt claim may join the matched report.

    Endpoints are compared after redaction, so two requests can share a displayed endpoint. A
    claim joins only a report whose own claim states the same path and query; otherwise the
    promotion files on its own rather than lend its receipt to another request.
    """
    claim = proof.get("request_digests")
    if not isinstance(claim, dict):
        return True
    theirs = matched.get("request_digests")
    return isinstance(theirs, dict) and all(
        claim.get(k) is not None and claim.get(k) == theirs.get(k) for k in ("path", "query")
    )


def _merge_stronger_proof(
    report_state: Any,
    existing: list[dict[str, Any]],
    duplicate_id: str,
    report_fields: dict[str, Any],
    *,
    proof: dict[str, Any],
    endpoint_as_written: str | None = None,
    queue_item_id: str | None,
    agent_id: str | None,
    agent_name: str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve a model-matched duplicate that carries a stronger proof.

    Returns ``(result, None)`` after merging the proof into the matched report,
    ``(None, id)`` when the identity differs so the caller files the report as new
    and links the suspect, and ``(None, None)`` when the duplicate stays rejected.
    """
    matched = next((r for r in existing if r.get("id") == duplicate_id), None)
    if matched is None or not _proof_is_stronger(proof.get("proof_status"), matched):
        return None, None
    if proof.get("proof_source") == "gateway_capture" and not (
        proof.get("capture_integrity_sha256") and proof.get("captured_at")
    ):
        return None, None
    for _ in range(3):
        with report_state._revision_lock:
            current = next(
                (r for r in report_state.vulnerability_reports if r.get("id") == duplicate_id), None
            )
            if current is None or not _proof_is_stronger(proof.get("proof_status"), current):
                conflict = {"success": False, "retriable": True, "error": "Report changed; retry."}
                return conflict, None
            if not _same_identity(
                report_fields, report_fields.get("cwe"), current, endpoint_as_written
            ) or not _same_claimed_request(proof, current):
                return None, duplicate_id
            merged = report_state.merge_proof_into_report(
                duplicate_id,
                proof,
                merged_from_queue_item=queue_item_id,
                merged_by_agent_id=agent_id,
                merged_by_agent_name=agent_name,
                expected_revision=len(current.get("update_history") or []),
            )
        if merged is not None:
            break
    if merged is None:
        return {"success": False, "retriable": True, "error": "Report changed; retry filing."}, None
    return {
        "success": True,
        "message": f"Stronger proof merged into existing report '{duplicate_id}'",
        "report_id": duplicate_id,
        "merged_into": duplicate_id,
        "severity": merged.get("severity"),
        "proof_status": merged.get("proof_status"),
    }, None


def _attribute_rejected(report_state: Any, duplicate_id: str, agent_id: Any) -> None:
    """The rejected filing still found the class, so name it on the report that stands for it."""
    class_key = report_state.agent_class_keys.get(str(agent_id))
    if class_key:
        report_state.attribute_report(duplicate_id, class_key)


def _capture_claim_errors(request_digests: Any, evidence_source: Any) -> list[str]:
    """A promotion's capture claim: digests of the endpoint, and the mark that its request evidence
    is the cited capture's own bytes. The host states the digests, never the agent."""
    errors = []
    if request_digests is not None and not (
        isinstance(request_digests, dict)
        and set(request_digests) == {"path", "query", "capture_id"}
        and all(_SHA256_HEX.fullmatch(str(request_digests[k])) for k in ("path", "query"))
        and isinstance(request_digests["capture_id"], str)
        and 0 < len(request_digests["capture_id"]) <= 200
    ):
        errors.append(
            "request_digests must map path and query to 64 lowercase hex characters "
            "and name the proving capture_id"
        )
    if evidence_source not in (None, "gateway_capture"):
        errors.append("evidence_source must be gateway_capture when set")
    return errors


async def _do_create(  # noqa: PLR0911, PLR0915
    *,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_breakdown: dict[str, str],
    endpoint: str | None,
    method: str | None,
    cve: str | None,
    cwe: str | None,
    code_locations: list[dict[str, Any]] | None,
    no_cwe_reason: str | None = None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    proof_signal: dict[str, Any] | None = None,
    auth_role: str | None = None,
    authz_bypass: bool | None = None,
    proof_status: str | None = None,
    proof_status_reason: str | None = None,
    proof_source: str | None = None,
    capture_integrity_sha256: str | None = None,
    captured_at: str | None = None,
    request_digests: dict[str, str] | None = None,
    evidence_source: str | None = None,
    endpoint_as_written: str | None = None,
    queue_item_id: str | None = None,
    promotion_exchange_ids: list[str] | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = _validate_required_text(
        {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "remediation_steps": remediation_steps,
            "evidence": evidence,
            "assumptions": assumptions,
        }
    )

    confidence = (confidence or "").strip().lower()
    errors.extend(
        _validate_analysis_fields(
            counterevidence=counterevidence,
            confidence=confidence,
            confidence_rationale=confidence_rationale,
            severity_change_conditions=severity_change_conditions,
        )
    )

    fix_effort = (fix_effort or "").strip().lower()
    if fix_effort not in _VALID_FIX_EFFORT:
        errors.append(
            f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
        )

    errors.extend(_validate_cvss_breakdown(cvss_breakdown))

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    errors.extend(_validate_fix_verification(parsed_locations, fix_verification))
    cve, cwe, identifier_errors = _validate_identifiers(cve, cwe)
    errors.extend(identifier_errors)
    no_cwe_reason, weakness_errors = _validate_weakness(cwe, no_cwe_reason)
    errors.extend(weakness_errors)
    normalized_http_exchange_ids, http_exchange_errors = _normalize_http_exchange_ids(
        http_exchange_ids
    )
    errors.extend(http_exchange_errors)
    proof_signal, signal_errors = normalize_proof_signal(proof_signal)
    auth_role, role_errors = normalize_auth_role(auth_role)
    errors.extend(signal_errors + role_errors)
    # A lead's signal was never observed through a verified proof, so a retest must not clear
    # the finding on its absence. Unset keys are not stored.
    kept = proof_status == "exploited" and proof_signal is not None
    replay_fields: dict[str, Any] = {
        "proof_signal": proof_signal if kept else None,
        "auth_role": auth_role if kept else None,
        "authz_bypass": True if kept and authz_bypass else None,
    }
    if capture_integrity_sha256 is not None and not _SHA256_HEX.fullmatch(capture_integrity_sha256):
        errors.append("capture_integrity_sha256 must be 64 lowercase hex characters")
    errors.extend(_capture_claim_errors(request_digests, evidence_source))
    if proof_status is not None and proof_status not in _VALID_PROOF_STATUS:
        errors.append(
            f"Invalid proof_status: {proof_status!r}. Must be one of: {sorted(_VALID_PROOF_STATUS)}"
        )

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        cvss_score, severity, _vector = _calculate_cvss(cvss_breakdown)
    except ValueError as exc:
        return {"success": False, "error": "Validation failed", "errors": [str(exc)]}

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; vulnerability report not persisted")
            return {
                "success": True,
                "message": f"Vulnerability report '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        from strix.report.dedupe import check_duplicate

        existing = report_state.get_existing_vulnerabilities()
        candidate = {
            "title": title,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "endpoint": endpoint,
            "method": method,
        }
        report_fields: dict[str, Any] = {
            "title": title,
            "description": description,
            "severity": severity,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "remediation_steps": remediation_steps,
            "evidence": evidence,
            "assumptions": assumptions,
            "counterevidence": counterevidence,
            "confidence": confidence,
            "confidence_rationale": confidence_rationale,
            "severity_change_conditions": severity_change_conditions,
            "fix_effort": fix_effort,
            "cvss": cvss_score,
            "cvss_breakdown": cvss_breakdown,
            "endpoint": endpoint,
            "method": method,
            "cve": cve,
            "cwe": cwe,
            "no_cwe_reason": no_cwe_reason,
            "code_locations": parsed_locations,
            "fix_verification": fix_verification,
            "fix_pr_body": fix_pr_body,
            "http_exchange_ids": normalized_http_exchange_ids,
            **replay_fields,
        }

        dedupe = await check_duplicate(candidate, existing)
        suspected_duplicate_of: str | None = None
        if dedupe.get("is_duplicate"):
            merged_result, suspected_duplicate_of = _merge_stronger_proof(
                report_state,
                existing,
                str(dedupe.get("duplicate_id") or ""),
                report_fields,
                proof={
                    "proof_status": proof_status,
                    "proof_status_reason": proof_status_reason,
                    "proof_source": proof_source,
                    "http_exchange_ids": normalized_http_exchange_ids,
                    "evidence": evidence,
                    "poc_description": poc_description,
                    "poc_script_code": poc_script_code,
                    "confidence": confidence,
                    "confidence_rationale": confidence_rationale,
                    "counterevidence": counterevidence,
                    "assumptions": assumptions,
                    "capture_integrity_sha256": capture_integrity_sha256,
                    "captured_at": captured_at,
                    "request_digests": request_digests,
                    "evidence_source": evidence_source,
                    **replay_fields,
                },
                endpoint_as_written=endpoint_as_written,
                queue_item_id=queue_item_id,
                agent_id=agent_id if isinstance(agent_id, str) else None,
                agent_name=agent_name if isinstance(agent_name, str) else None,
            )
            if merged_result is not None:
                return merged_result
        if dedupe.get("is_duplicate") and suspected_duplicate_of is None:
            duplicate_id = str(dedupe.get("duplicate_id") or "")
            # A promotion is attributed by its queue item, whose class comes before the caller's.
            _attribute_rejected(report_state, duplicate_id, None if queue_item_id else agent_id)
            duplicate_title = next(
                (r.get("title", "Unknown") for r in existing if r.get("id") == duplicate_id),
                "",
            )
            return {
                "success": False,
                "error": (
                    f"Potential duplicate of '{duplicate_title}' "
                    f"(id={duplicate_id[:8]}...) — do not re-report the same vulnerability"
                ),
                "duplicate_of": duplicate_id,
                "duplicate_title": duplicate_title,
                "confidence": dedupe.get("confidence", 0.0),
                "reason": dedupe.get("reason", ""),
            }

        report_id = report_state.add_vulnerability_report(
            **report_fields,
            proof_status=proof_status,
            proof_status_reason=proof_status_reason,
            proof_source=proof_source,
            capture_integrity_sha256=capture_integrity_sha256,
            captured_at=captured_at,
            request_digests=request_digests,
            evidence_source=evidence_source,
            queue_item_id=queue_item_id,
            promotion_exchange_ids=promotion_exchange_ids,
            suspected_duplicate_of=suspected_duplicate_of,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
    except Exception as e:
        logger.exception("create_vulnerability_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to create vulnerability report: {e!s}. "
                "The finding was not stored; file it again."
            ),
        }
    else:
        logger.info(
            "Vulnerability report created: id=%s severity=%s cvss=%.1f title_len=%d",
            report_id,
            severity,
            cvss_score,
            len(title),
        )
        return {
            "success": True,
            "message": f"Vulnerability report '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cvss_score": cvss_score,
            # A downgraded report is a lead: the card must not show its severity as validated.
            "proof_status": proof_status,
        }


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


@function_tool(timeout=180, strict_mode=False)
async def create_vulnerability_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_breakdown: dict[str, str],
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    proof_signal: dict[str, Any] | None = None,
    auth_role: str | None = None,
    authz_bypass: bool | None = None,
    no_cwe_reason: str | None = None,
) -> str:
    """File a vulnerability report — one report per fully-verified finding.

    **When to file**: you have a concrete vulnerability with a working
    proof-of-concept and you're 100% sure it's a real issue.

    **When NOT to file**:

    - General security observations without a specific vulnerability.
    - Suspicions you haven't confirmed with a PoC.
    - Tracking multiple vulnerabilities at once — one report per vuln.
    - Re-reporting something you (or another agent) already filed.
    - Known-CVE dependency / supply-chain findings that can't be
      dynamically PoC'd — a vulnerable dependency version pinned in a
      lockfile/manifest that matches a published advisory. File those
      with ``create_dependency_report`` instead, never with this tool.

    **Reporting and severity gate**:

    - A reachable endpoint, unusual response, weak configuration, or
      reconnaissance artifact is not by itself a vulnerability. File a
      report only when the PoC demonstrates an unauthorized security
      consequence or a realistic, fully validated path to one.
    - Score only the reasonable final impact supported by the PoC. Do
      not score speculative pivots or consequences that require another
      unverified vulnerability.
    - Network reachability and missing authentication affect
      exploitability; neither creates Confidentiality, Integrity, or
      Availability impact by itself.
    - Public metadata, internal-looking names or addresses, software
      versions, intended client-side code, and source maps without
      secrets or restricted source normally have ``C:N``.
    - Configuration and transport observations require a realistic
      attacker-controlled exploit and direct security impact. Client
      errors, compatibility issues, fingerprinting, and attack-surface
      discovery alone should not be filed as vulnerabilities.
    - Before filing, verify that the impact narrative, PoC, and every
      non-None CVSS impact metric describe the same demonstrated
      consequence. When evidence is incomplete, lower the metric or
      continue validation; never choose a higher value "to be safe."

    Automatic LLM-based **deduplication** rejects reports that describe
    the same root cause on the same asset as an existing report. If you
    get a ``duplicate_of`` response, do NOT retry — move on to other
    areas. When you have learned something a filed finding does not yet
    carry, revise that finding with ``update_vulnerability_report``
    instead of filing this report again.

    **Counterevidence pass (required before filing)**: actively build the
    strongest case that this finding is NOT exploitable, or less severe
    than you think — then record the result in ``counterevidence``, set
    ``confidence`` honestly, and state what would move the severity in
    ``severity_change_conditions``. These three fields are mandatory and
    validated. A finding you could not execute is at best
    ``confidence: medium``, with the gap named in
    ``confidence_rationale``.

    **Report output rules** (this content may be rendered into generated
    reports):

    - No internal/system details: never mention paths like
      ``/workspace``, internal tools, agents, sandboxes, models, system
      prompts, internal errors / stack traces, or tester environment.
      Never leak internal identifiers (proxy request IDs, internal
      report IDs) into any field.
    - Tone: formal, objective, third-person, vendor-neutral, concise.
      Avoid internal-guidance headings like "QUICK", "Approach", or
      "Techniques" that read like an engineering runbook rather than a
      client deliverable.
    - **Use markdown in every text field**: ``**bold**`` for emphasis,
      ``inline code`` for identifiers/values/parameters, and
      language-tagged fenced code blocks for any code/payload/HTTP
      excerpt. Never leave code bare/unformatted. When referencing a
      file, annotate the opening fence with
      ``title=app.py startLineNumber=42 endLineNumber=50`` after the language.
    - Field discipline: ``poc_description`` is steps only — NO code (all
      code goes in ``poc_script_code``); ``remediation_steps`` is prose
      only — NO code/diffs (code fixes go in ``code_locations``).
    - Numbered steps allowed only in PoC and Remediation sections.
    - Avoid hedging language; be precise and non-vague.
    - Follow a standard pentest report structure across the fields:
      (1) overview (``description``), (2) severity & CVSS vector
      (``cvss_breakdown``), (3) affected asset(s) (``target`` /
      ``endpoint``), (4) technical details (``technical_analysis``),
      (5) proof of concept (``poc_description`` + ``poc_script_code``),
      (6) impact (``impact``), (7) evidence (``evidence``), and
      (8) remediation (``remediation_steps``).

    **White-box requirement**: when source is available, you MUST
    populate ``code_locations``. See the ``code_locations`` arg below
    for the full rules around ``fix_before`` / ``fix_after``,
    multi-part fixes, and informational-vs-actionable entries.

    **CVSS breakdown** is an object with all 8 metrics (each a single
    uppercase letter):

    - ``attack_vector``: ``N`` (Network), ``A`` (Adjacent), ``L``
      (Local), ``P`` (Physical)
    - ``attack_complexity``: ``L`` / ``H``
    - ``privileges_required``: ``N`` / ``L`` / ``H``
    - ``user_interaction``: ``N`` / ``R``
    - ``scope``: ``U`` (Unchanged) / ``C`` (Changed)
    - ``confidentiality`` / ``integrity`` / ``availability``: ``N`` /
      ``L`` / ``H``

    Derive the vector from the demonstrated attack, not the finding
    category or a scanner/template severity:

    - ``C:L`` requires actual access to some restricted information.
      Reconnaissance value alone is ``C:N``. ``C:H`` requires total
      disclosure or limited disclosure with a direct serious impact,
      such as a usable administrator credential or private key.
    - ``I:L`` requires demonstrated unauthorized, limited modification;
      ``I:H`` requires total or directly serious modification. Otherwise
      use ``I:N``.
    - ``A:L`` requires demonstrated performance degradation or service
      interruption; ``A:H`` requires complete or directly serious
      denial of the affected service. Otherwise use ``A:N``.
    - Use ``S:C`` only when exploitation demonstrably crosses into a
      component governed by a different security authority. A separate
      backend, downstream effect, or third-party name is insufficient.

    Example::

        {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "N",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "H",
            "availability": "H"
        }

    **CVSS calibration** — score the weakness you actually proved, not a
    hypothetical worst case. Most over-rating comes from these mistakes:

    - **Don't presuppose a separate compromise.** If exploitation
      requires the attacker to already hold a victim secret (a stolen
      session cookie/token, a leaked one-time link, intercepted traffic),
      that acquisition is not free. Do not score it as
      ``privileges_required:N`` with ``attack_complexity:L`` as if
      directly reachable, and do not rate a replay-of-captured-secret
      issue High/Critical unless the *same* finding demonstrates a
      concrete way to obtain that secret. Issues like a session that
      survives logout or a replayable link are session-management /
      defense-in-depth weaknesses — usually Low/Medium on their own.
    - **Reserve ``H`` impact for demonstrated broad impact.** ``C:H`` /
      ``I:H`` require proof of wide or systemic read/write. A single
      user's data, a read-only information leak, or merely confirming
      that an account / domain / software version *exists* (enumeration)
      is ``C:L`` (often ``I:N``) — not ``C:H``.
    - **Model required position and interaction honestly.** An
      adversary-in-the-middle prerequisite (e.g. cleartext transmission)
      or a required victim action is not guaranteed — reflect it in
      ``attack_complexity`` / ``user_interaction`` instead of assuming the
      ideal condition always holds.

    **CVE / CWE rules**: pass the bare ID only (``CVE-2024-1234``,
    ``CWE-89``) — no name, no parenthetical. Never invent an ID.
    Pass ``cve`` only when certain of it: verify with ``web_search``,
    else omit it. ``cwe`` is required. If unsure which fits, use
    ``web_search`` and pass the closest CWE you have verified describes
    the weakness; do not leave it out for lack of an exact match. Only
    when no CWE describes the weakness, omit ``cwe`` and say why in
    ``no_cwe_reason``. Always prefer the most specific child CWE over
    a broad parent (CWE-89 not CWE-74; CWE-78 not CWE-77). Do NOT use
    broad/parent CWEs like CWE-74, CWE-20, CWE-200, CWE-284, or
    CWE-693.

    Common CWE references (use the ID only — names are listed here
    just for your lookup):

    - **Injection**: CWE-79 XSS, CWE-89 SQLi, CWE-78 OS Command
      Injection, CWE-94 Code Injection, CWE-77 Command Injection.
    - **Auth / Access**: CWE-287 Improper Authentication, CWE-862
      Missing Authorization, CWE-863 Incorrect Authorization, CWE-306
      Missing Auth for Critical Function, CWE-639 Authz Bypass via
      User-Controlled Key.
    - **Web**: CWE-352 CSRF, CWE-918 SSRF, CWE-601 Open Redirect,
      CWE-434 Unrestricted File Upload.
    - **Memory**: CWE-787 OOB Write, CWE-125 OOB Read, CWE-416 UAF,
      CWE-120 Classic Buffer Overflow.
    - **Data**: CWE-502 Deserialization of Untrusted Data, CWE-22
      Path Traversal, CWE-611 XXE.
    - **Crypto / Config**: CWE-798 Hard-coded Credentials, CWE-327
      Broken / Risky Crypto, CWE-311 Missing Encryption, CWE-916 Weak
      Password Hashing.

    Example (abbreviated — mirror this structure)::

        title: "Reflected XSS in /search q parameter"
        description:
            The **`q`** parameter of `/search` reflects user input into
            the HTML response without encoding, allowing script
            injection.
        technical_analysis:
            The handler interpolates `q` directly into the page body:

            ```python title=views.py startLineNumber=42 endLineNumber=44
            html = f"<h2>Results for {q}</h2>"
            return HttpResponse(html)
            ```

            No output encoding is applied, so `<script>` executes.
        poc_description:
            1. Navigate to `/search?q=<payload>`.
            2. Observe the payload executes in the victim's browser.
        poc_script_code:
            ```
            GET /search?q=<script>alert(document.domain)</script>
            ```
        evidence:
            Response echoes the payload verbatim:

            ```html
            <h2>Results for <script>alert(document.domain)</script></h2>
            ```
        assumptions:
            Assumes a victim can be induced to open a crafted link.
        remediation_steps:
            Context-encode all user input rendered into HTML; prefer the
            template engine's auto-escaping over string interpolation.
        counterevidence:
            No output encoding, CSP, or WAF observed on this response;
            payload executed in a current browser. The parameter is
            reflected on an unauthenticated route, so no privileged
            position is required.
        confidence: "high"
        severity_change_conditions:
            A restrictive CSP that blocks inline script execution would
            reduce impact and lower the severity.
        fix_effort: "low"

    Nice to have: for code findings, if the checkout has git history, a quick
    ``git blame`` (quote the paths) on the vulnerable line is worth weaving into
    ``technical_analysis`` — who last touched it, when, and in which commit, as
    part of the prose, not a separate section. Skip it if the line is
    uncommitted or the command fails.

    Args:
        title: Specific finding title (e.g.
            ``"SQL Injection in /api/users login parameter"``). Don't
            include the CVE number in the title.
        description: Concise, non-technical TL;DR of the vulnerability
            (1-3 sentences) — it appears first in the report. Deep
            technical detail and root-cause analysis belong in
            ``technical_analysis``, not here.
        impact: The unauthorized result demonstrated by the PoC, the
            affected data or operation, and its scope. Keep plausible
            but unverified follow-on risks separate; do not use them to
            set CVSS metrics.
        target: Affected URL / domain / repository.
        technical_analysis: The mechanism and root cause.
        poc_description: Step-by-step reproduction (steps only, no code).
        poc_script_code: Working PoC (Python preferred).
        remediation_steps: Specific, actionable fix (prose, no code).
        evidence: Concrete proof the issue is real and exploitable —
            request/response excerpts, observed behavior, tool output.
            Use fenced code blocks; no internal identifiers/paths.
        assumptions: Short note on the assumptions/prerequisites that
            make this finding impactful or exploitable (e.g. "assumes an
            authenticated low-privilege user").
        counterevidence: REQUIRED. The strongest case *against* this
            finding, after actively looking for it — the guard you might
            have missed, the deployment constraint, the precondition. If
            you genuinely found nothing, say what you checked (e.g. "no
            input validation, WAF, or authorization check found on this
            path; tested authenticated and unauthenticated"), not just
            "none". A generic trust claim ("the framework escapes this")
            is not counterevidence unless you confirmed that specific
            call in this context.
        confidence: REQUIRED. Your calibrated confidence that this is a
            real, exploitable issue: ``high`` (working PoC against the
            live target, or a complete reachable source→sink trace),
            ``medium`` (strong static evidence you could not fully
            execute), or ``low`` (plausible with a material unresolved
            gap). Do not inflate — an accurate ``medium`` is more useful
            than a ``high`` that fails triage.
        confidence_rationale: Required when ``confidence`` is not
            ``high``. Name the specific gap (e.g. "static-only trace,
            could not stand up the service to reproduce"; "reachability
            of this route from unauthenticated traffic unconfirmed").
        severity_change_conditions: REQUIRED. One concrete sentence on
            what single piece of additional evidence would raise or
            lower the severity (e.g. "confirmation this route is exposed
            to unauthenticated internet traffic would raise this to
            critical").
        fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``.
        cvss_breakdown: 8-metric object per the format above.
        endpoint: API path / Git path (e.g. ``/api/login``).
        method: HTTP method when relevant.
        cve: ``CVE-YYYY-NNNNN`` if certain, else omit.
        cwe: ``CWE-NNN`` (most specific child). Required unless
            ``no_cwe_reason`` says why no CWE describes the weakness.
            Never guess an id.
        no_cwe_reason: Only when ``cwe`` is omitted: one sentence on why
            no CWE describes this weakness.
        code_locations: White-box findings — list of location objects.
        http_exchange_ids: Proxy request IDs that prove this finding.
            Copy these IDs from ``list_requests`` or ``view_request``.
            For a finding validated over HTTP, capture and inspect the
            supporting exchanges and include their IDs here before filing.
            Include relevant baseline/control requests as well as the exploit.
            Omit only when the finding has no captured HTTP evidence (for
            example a static-only code finding). Never invent IDs or drop
            them to bypass a verification error; retry the capture instead.
            If the result carries a ``warning`` that the IDs were not
            stored, the finding is filed without them: attach them with
            ``update_vulnerability_report`` once the proxy responds.
            Keep IDs out of ``evidence`` and all other report text.
            The report files as proven only when at least one ID verifies
            against this run's exchange source. With no ID, an ID the
            source does not know, or no source to check against, it files
            as a lead and the report records why. Proof text alone never
            makes a report proven.

            **How ``fix_before`` / ``fix_after`` work**: they're used as
            literal GitHub/GitLab PR suggestion blocks. When a reviewer
            accepts the suggestion, the platform replaces the **exact
            lines from ``start_line`` to ``end_line``** with
            ``fix_after``. Therefore:

            1. ``fix_before`` must be a **VERBATIM** copy of the source
               at those lines — same whitespace, indentation, line
               breaks. If it doesn't match character-for-character, the
               suggestion will corrupt the code when accepted.
            2. ``fix_after`` is the COMPLETE replacement for that
               entire block (may be more or fewer lines).
            3. ``start_line`` / ``end_line`` must precisely cover the
               lines in ``fix_before`` — no more, no less.

            **Multi-part fixes**: many fixes touch multiple
            non-contiguous parts of a file (e.g. add an import at the
            top AND change code lower down). Since each
            ``fix_before`` / ``fix_after`` pair covers ONE contiguous
            block, create **separate location entries** for each
            non-contiguous part. Use ``label`` to describe each part's
            role (``"Add escape helper import"``, ``"Sanitize input
            before SQL"``). Order primary fix first, supporting
            changes (imports, config) after.

            **Informational vs actionable**:
            - With ``fix_before`` / ``fix_after``: actionable fix
              (renders as a PR suggestion block).
            - Without them: informational context (e.g. showing the
              source of tainted data, or a sink that doesn't need
              direct editing).

            **Per-location fields**:
            - ``repo`` (optional): the repository ``file`` is relative to, as
              ``owner/name``. Give it whenever the engagement has more than
              one repository: two repositories can hold the same path, and a
              location that names none is only trusted when exactly one
              repository holds that file and line range.
            - ``file`` (REQUIRED): path **relative** to repo root. No
              leading slash, no ``..``, no ``/workspace/`` prefix.
              Right: ``"src/db/queries.ts"``. Wrong:
              ``"/workspace/repo/src/db/queries.ts"``, ``"./src/x.py"``,
              ``"../../etc/passwd"``.
            - ``start_line`` (REQUIRED): 1-based; positive integer.
              Verify against the actual file — do NOT guess.
            - ``end_line`` (REQUIRED): 1-based; ``>= start_line``.
              Only equal to ``start_line`` when the block truly is one
              line.
            - ``snippet`` (optional): verbatim source at this range.
            - ``label`` (optional): short role description; especially
              important for multi-part fixes.
            - ``fix_before`` (optional): verbatim copy of the
              vulnerable code, lines ``start_line``-``end_line``.
            - ``fix_after`` (optional): complete replacement for that
              block; syntactically valid.

            **Common mistakes to avoid**:
            - Guessing line numbers instead of reading the file.
            - Paraphrasing / reformatting code in ``fix_before``.
            - Setting ``start_line == end_line`` when the vulnerable
              code spans multiple lines.
            - Bundling an import addition and a far-away code change
              into one location — split them.
            - Padding ``fix_before`` with surrounding context lines
              that aren't part of the fix.
            - Duplicating the same change across multiple locations.
        fix_verification: REQUIRED whenever any ``code_locations`` entry
            carries a ``fix_after``. A reviewer can apply that
            suggestion with one click, so an unverified fix ships
            straight into the codebase. Before writing this field, work
            the gates **in order** and never trade an earlier one for a
            later one:

            1. **Security closure** — re-trace the source → sink path
               through the *patched* code and state why it is now
               blocked. Re-run the PoC against the fix if you can.
            2. **Bypass review** — re-read the diff *without* leaning on
               the rationale that produced it. Name the sibling call
               sites, equivalent sinks, and alternate malicious input
               classes you checked, and try at least one.
            3. **Preserved behavior** — name the legitimate inputs,
               public APIs, and error semantics that must keep working,
               and confirm the patch leaves them intact. A fix that
               breaks the feature is not a fix.
            4. **Repository checks** — run the narrowest relevant
               syntax / type / lint / test check that covers the
               changed lines.

            Then write what you did: the commands you ran and their
            results, and every gate you could only reason about rather
            than execute, marked explicitly as a gap. Do not claim a
            gate passed because it looks right. If a gate fails, revise
            the patch or drop ``fix_after`` and leave the location
            informational — never compensate for a failed security
            closure with a smaller diff or extra prose.

            Also use this field to record the narrowest-complete-change
            judgement: prefer the smallest repository-native fix that
            fully enforces the invariant, using existing helpers, with
            no unrelated refactors folded in.
        fix_pr_body: Optional. When source is available and you have a
            concrete fix, a markdown PR-description body proposing the
            fix (summary + rationale). Prose/markdown only — the code
            change itself belongs in ``code_locations``. Omit for
            black-box findings.
        proof_signal: ``auth_role`` and ``authz_bypass`` are kept only
            with it, and all three only when the report files as proven. What in the response to the
            proving request shows the EFFECT. Without it a proven finding stays a lead, and a later
            retest cannot tell whether it is still there. Give it for any finding proven by one HTTP
            request: something the target had to work out or look up, that the request itself does
            not carry. A reflection alone shows no effect. An object with one or more of these
            checks, all of which must hold for the finding to reproduce:
            ``{"body_marker": "text in the response body"}``,
            ``{"reflection": "payload echoed back unescaped"}``,
            ``{"header": {"name": "X-Debug", "contains": "stack"}}``
            (``contains`` is optional), or
            ``{"timing": {"delay_ms": 5000, "baseline_ms": 120,
            "tolerance_ms": 1000}}``. Pick something a fixed endpoint
            would not return. Never put a credential, token or personal
            data in it; omit the field when only such a value would prove
            the finding. Cite the proving exchange first in
            ``http_exchange_ids``: the signal is stored only when that
            captured response shows it.
        auth_role: The role the proving request was authenticated as
            (for example ``"member"``). Omit for an unauthenticated proof.
        authz_bypass: Never for a bypass whose proving response is itself a
            401 or 403. True when the finding is an authorization bypass, so
            that a later 401 or 403 means it is fixed.
    """
    _, http_exchange_errors = _normalize_http_exchange_ids(http_exchange_ids)
    if http_exchange_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": http_exchange_errors,
            },
            ensure_ascii=False,
            default=str,
        )
    cited, _ = _normalize_http_exchange_ids(http_exchange_ids)
    http_exchange_ids, proof_fields, http_exchange_warning = await _assess_direct_report_proof(
        ctx, http_exchange_ids
    )
    from strix.tools.exploitation.browser_proof import requires_browser_proof  # noqa: PLC0415
    from strix.tools.exploitation.tool import _caller_class_key  # noqa: PLC0415

    browser_warning = None
    # The caller's class, as the report is attributed: an XSS specialist's report is held to the
    # proof whatever its title names.
    if proof_fields.get("proof_status") == "exploited" and requires_browser_proof(
        ctx, _caller_class_key(ctx), cwe, title
    ):
        # A direct report cannot carry a browser execution proof, and an exploited one would close
        # the queued candidate that can as its duplicate (recon#4425). Filed as a lead instead, so
        # that candidate's proved promotion is not refused as a duplicate of it.
        proof_fields = {
            **proof_fields,
            "proof_status": "lead",
            "proof_status_reason": "proof_check_failed: an XSS report is exploited only through a "
            "browser execution proof",
        }
        browser_warning = (
            "Filed as a lead: an XSS finding is exploited only through a browser execution proof. "
            "Queue the candidate, run prepare_browser_xss_proof and observe_browser_xss_proof, then "
            "promote it; the proved promotion files the exploited finding."
        )
    signal_warning = None
    if proof_fields.get("proof_status") == "exploited":
        proving = cited[0] if cited and cited[0] in (http_exchange_ids or []) else None
        proof_signal, authz_bypass, signal_warning = await observed_proof_signal(
            ctx, proof_signal, proving, authz_bypass
        )
        signal_warning = signal_warning or (None if proof_signal else UNNAMED_WARNING)
        if proving and len(set(http_exchange_ids or [])) < 2:
            missing = no_baseline_warning([proving])
            signal_warning = f"{signal_warning} {missing}" if signal_warning else missing

    agent_id, agent_name = _caller_identity(ctx)

    result = await _do_create(
        **proof_fields,
        title=title,
        description=description,
        impact=impact,
        target=target,
        technical_analysis=technical_analysis,
        poc_description=poc_description,
        poc_script_code=poc_script_code,
        remediation_steps=remediation_steps,
        evidence=evidence,
        assumptions=assumptions,
        counterevidence=counterevidence,
        confidence=confidence,
        confidence_rationale=confidence_rationale,
        severity_change_conditions=severity_change_conditions,
        fix_effort=fix_effort,
        cvss_breakdown=cvss_breakdown,
        endpoint=endpoint,
        method=method,
        cve=cve,
        cwe=cwe,
        no_cwe_reason=no_cwe_reason,
        code_locations=code_locations,
        http_exchange_ids=http_exchange_ids,
        fix_verification=fix_verification,
        fix_pr_body=fix_pr_body,
        proof_signal=proof_signal,
        auth_role=auth_role,
        authz_bypass=authz_bypass,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    if result.get("success") and proof_fields.get("proof_status") == "exploited":
        from strix.tools.exploitation.tool import keep_proof_captures

        await keep_proof_captures(ctx, result.get("report_id"), http_exchange_ids or [])
    # result may already carry its own warning (e.g. "could not be persisted" when report state
    # is unavailable, _do_create above); keep it first so a citation nudge never hides a real
    # persistence failure. Only _do_create's persisted-success return carries report_id: without
    # one there is no filed lead yet for the citation guidance to describe, so it is dropped
    # rather than contradict a result that is already telling the caller nothing was saved.
    if not result.get("report_id"):
        http_exchange_warning = browser_warning = None
    warnings = " ".join(
        w for w in (result.get("warning"), http_exchange_warning, signal_warning, browser_warning) if w
    )
    return json.dumps(_with_warning(result, warnings), ensure_ascii=False, default=str)


async def _check_revised_signal(
    ctx: RunContextWrapper,
    report_id: str,
    proof_signal: dict[str, Any] | None,
    http_exchange_ids: list[str] | None,
    authz_bypass: bool | None,
) -> tuple[tuple[str, int] | None, dict[str, Any] | None]:
    """Check a revised signal against the proving exchange of a proven report.

    Returns ``(checked, rejection)``. ``checked`` is the exchange id and the report's revision
    count before any wait; the write refuses a signal if either has moved.
    """
    from strix.report.state import get_global_report_state
    from strix.tools.exploitation.tool import _exchange_source, _fetch_capture_integrity

    report_state = get_global_report_state()
    reports = report_state.get_existing_vulnerabilities() if report_state else []
    matched = next((r for r in reports if r.get("id") == (report_id or "").strip()), None)
    # Any other report is refused by the revision itself.
    if not proof_signal or matched is None or matched.get("proof_status") != "exploited":
        return None, None
    ids = matched.get("http_exchange_ids") if http_exchange_ids is None else http_exchange_ids
    proving = ids[0] if ids else None
    revision = len(matched.get("update_history") or [])
    _, _, warning = await observed_proof_signal(ctx, proof_signal, proving, authz_bypass)
    # A replaced exchange has not been through the filing's integrity check.
    if warning is None and proving and _exchange_source(proving) == "gateway_capture":
        _, _, intact = await _fetch_capture_integrity(ctx, proving)
        if not intact:
            warning = "proof_signal was not stored: capture integrity could not be verified."
    if warning is None:
        return (str(proving), revision), None
    return None, {
        "success": False,
        "error": f"{warning} Nothing was revised.",
        "report_id": report_id,
    }


@function_tool(timeout=60, strict_mode=False)
async def update_vulnerability_report(
    ctx: RunContextWrapper,
    report_id: str,
    update_reason: str,
    title: str | None = None,
    description: str | None = None,
    impact: str | None = None,
    target: str | None = None,
    technical_analysis: str | None = None,
    poc_description: str | None = None,
    poc_script_code: str | None = None,
    remediation_steps: str | None = None,
    evidence: str | None = None,
    assumptions: str | None = None,
    counterevidence: str | None = None,
    confidence: str | None = None,
    confidence_rationale: str | None = None,
    severity_change_conditions: str | None = None,
    fix_effort: str | None = None,
    cvss_breakdown: dict[str, str] | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    contextual_cvss_reasoning: str | None = None,
    proof_signal: dict[str, Any] | None = None,
    auth_role: str | None = None,
    authz_bypass: bool | None = None,
) -> str:
    """Revise a vulnerability report that is already filed, keeping its id.

    Use this when you learn something a filed finding does not yet carry:

    - You built the working exploit after filing the finding on static
      evidence, so the PoC and the confidence change.
    - You chained the finding with another one and the real impact is
      higher, so the impact narrative and the CVSS vector change.
    - Further testing narrowed or weakened the finding, so the severity
      must come down.
    - Counterevidence, remediation, or a code location was wrong or
      incomplete.

    This is not deduplication. You do not need a duplicate verdict to
    revise your own finding, and you must not file a second report for a
    finding you can revise. Call ``list_reports`` or ``get_report`` first
    to find the id and read what the report already says.

    Pass only the fields you want to replace. Every other field stays as
    it is. Reporting rules of ``create_vulnerability_report`` apply to
    every field you pass, including the markdown and tone rules.

    Notes on specific fields:

    - ``cvss_breakdown`` replaces the whole vector. The score and the
      severity are recalculated from it, so pass all 8 metrics. On a
      dependency finding it replaces the contextual rating and needs
      ``contextual_cvss_reasoning`` with it. Pass the reasoning alone to
      correct only the explanation of the rating already on file.
    - A dependency finding never carries ``endpoint``, ``method`` or a PoC.
      File a proven exploit of the package as its own report.
    - A field that only explains another field is dropped when the field
      it explains changes and you pass no replacement. Pass
      ``confidence_rationale`` with a new ``confidence``, and
      ``severity_change_conditions`` with a new ``cvss_breakdown``.
    - ``code_locations`` replaces the whole list. A location carrying
      ``fix_after`` needs ``fix_verification``.

    The report keeps its id, its original author, and its filing time. The
    revision is recorded in the report as update history, so state the
    reason plainly.

    Args:
        report_id: Id of the report to revise (format ``vuln-NNNN``).
        update_reason: What you learned that the report does not yet
            carry, in one or two sentences.
        title: Replacement title.
        description: Replacement overview.
        impact: Replacement impact narrative.
        target: Replacement affected asset.
        technical_analysis: Replacement technical details.
        poc_description: Replacement PoC steps (no code).
        poc_script_code: Replacement exploit script or payload.
        remediation_steps: Replacement remediation prose (no code).
        evidence: Replacement evidence.
        assumptions: Replacement exploitability prerequisites.
        counterevidence: Replacement case against the finding.
        confidence: ``high`` / ``medium`` / ``low``.
        confidence_rationale: The gap behind a confidence below ``high``.
        severity_change_conditions: What would move the severity now.
        fix_effort: ``trivial`` / ``low`` / ``medium`` / ``high``.
        cvss_breakdown: All 8 CVSS metrics. Replaces the score and the
            severity too.
        endpoint: Replacement endpoint.
        method: Replacement HTTP method.
        cve: Replacement CVE id.
        cwe: Replacement CWE id.
        code_locations: Replacement code locations.
        http_exchange_ids: Replacement proxy request ids. Pass an empty
            list to remove all linked exchanges. On a proven report, changing
            the ids, the evidence, the target, the endpoint, the method or
            the PoC runs the exchange check again, and the report drops to a
            lead when no cited id verifies.
        fix_verification: Verification statement for an applyable fix.
        fix_pr_body: Replacement fix PR body.
        contextual_cvss_reasoning: Dependency findings only. What you
            observed in this codebase that justifies the contextual
            ``cvss_breakdown``.
        proof_signal: Replacement retest signal, in the shape
            ``create_vulnerability_report`` takes. Proven findings only.
            Changing the target, endpoint, method, PoC, evidence or the
            cited exchanges (appending ids is fine) drops the stored
            signal, ``auth_role`` and ``authz_bypass`` unless you pass a
            signal here. Writing a signal replaces all three, so pass the
            role and the flag again if they still apply.
        auth_role: Role the proving request ran as. Only with
            ``proof_signal``; omit for an unauthenticated proof.
        authz_bypass: Whether the finding is an authorization bypass. Only
            with ``proof_signal``; not when the proving response is a 401 or
            403.
    """
    (
        http_exchange_ids,
        http_exchange_errors,
        http_exchange_warning,
    ) = await _verify_http_exchange_ids(ctx, http_exchange_ids)
    if http_exchange_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": http_exchange_errors,
            },
            ensure_ascii=False,
            default=str,
        )

    fields = {
        "title": title,
        "description": description,
        "impact": impact,
        "target": target,
        "technical_analysis": technical_analysis,
        "poc_description": poc_description,
        "poc_script_code": poc_script_code,
        "remediation_steps": remediation_steps,
        "evidence": evidence,
        "assumptions": assumptions,
        "counterevidence": counterevidence,
        "confidence": confidence,
        "confidence_rationale": confidence_rationale,
        "severity_change_conditions": severity_change_conditions,
        "fix_effort": fix_effort,
        "cvss_breakdown": cvss_breakdown,
        "endpoint": endpoint,
        "method": method,
        "cve": cve,
        "cwe": cwe,
        "code_locations": code_locations,
        "http_exchange_ids": http_exchange_ids,
        "fix_verification": fix_verification,
        "fix_pr_body": fix_pr_body,
        "contextual_cvss_reasoning": contextual_cvss_reasoning,
        "proof_signal": proof_signal,
        "auth_role": auth_role,
        "authz_bypass": authz_bypass,
    }
    if http_exchange_warning and all(value is None for value in fields.values()):
        return json.dumps(
            {"success": False, "error": http_exchange_warning, "report_id": report_id},
            ensure_ascii=False,
            default=str,
        )

    async with _proof_update_lock(report_id or ""):
        from strix.report.state import get_global_report_state

        state = get_global_report_state()
        revision = None
        cited_before: list[str] = []
        if state is not None:
            # One read: the update applies only at this revision, so these are the citations
            # it replaces.
            with state._revision_lock:
                report = _stored_report((report_id or "").strip())
                if report is not None:
                    revision = len(report.get("update_history") or [])
                    cited_before = list(report.get("http_exchange_ids") or [])
        checked, rejection = await _check_revised_signal(
            ctx, report_id, proof_signal, http_exchange_ids, authz_bypass
        )
        if rejection is not None:
            return json.dumps(rejection, ensure_ascii=False, default=str)
        try:
            proof = await _revalidate_proof(ctx, (report_id or "").strip(), fields)
        except _ProofUnavailableError:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        "The exchange source did not answer, so this update could not be checked "
                        "against the report's proof. The report is unchanged; retry the update."
                    ),
                    "report_id": report_id,
                },
                ensure_ascii=False,
            )
        except _PromotedTriggerMovedError as moved:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"This report was promoted on exchange {moved.args[0]}, which must stay "
                        "first in http_exchange_ids. The report is unchanged and still proven; "
                        "resend the update with that id first."
                    ),
                    "report_id": report_id,
                },
                ensure_ascii=False,
            )

        agent_id, agent_name = _caller_identity(ctx)
        pending: list[str] = []
        versions: dict[str, int] = {}

        def retain_from(saved_report: dict[str, Any]) -> None:
            # Runs under the write's lock, so a merge cannot land between the write and this read.
            nonlocal pending, versions
            if state is None:
                return
            cited_after = list(saved_report.get("http_exchange_ids") or [])
            pending = [item for item in cited_after if item not in cited_before]
            versions = {
                item: state._citation_versions.get((saved_report["id"], item), 0)
                for item in pending
            }

        result = await asyncio.to_thread(
            _do_update,
            signal_checked_against=checked,
            proof_checked_revision=revision,
            report_id=report_id,
            update_reason=update_reason,
            fields=fields,
            proof=proof,
            agent_id=agent_id,
            agent_name=agent_name,
            on_saved=retain_from,
        )
        if not result.get("success"):
            pending = []
    if pending:
        await _capture_added_proof(ctx, report_id, pending, versions)
    return json.dumps(_with_warning(result, http_exchange_warning), ensure_ascii=False, default=str)


@function_tool(timeout=60)
async def delete_vulnerability_report(
    ctx: RunContextWrapper,
    report_id: str,
    delete_reason: str,
) -> str:
    """Withdraw a vulnerability report that later testing disproved.

    Use this when a finding you filed turns out not to be a vulnerability
    at all: the exploit only worked because of a mistake in your own test
    setup (a mixed-up session, a self-inflicted state change, a misread
    response), the behaviour is documented and intended, or the control
    you believed was missing is in fact enforced. The report is removed
    from the scan; it does not stay behind as a zero-severity entry.

    Do NOT use this for a finding that is real but weaker than filed —
    revise it with ``update_vulnerability_report`` so the severity, the
    impact and the counterevidence come down together. Do NOT rewrite a
    report into a "retracted" or "false positive" note either: delete it.

    Only withdraw a report you have re-tested yourself, whoever filed it.
    Call ``get_report`` first to read what it claims, then state in
    ``delete_reason`` exactly what disproved it, so the scan history shows
    who withdrew the finding and why. A withdrawn report cannot be restored; if new
    evidence later proves the issue, file it again.

    Args:
        report_id: Id of the report to withdraw (format ``vuln-NNNN``).
        delete_reason: What disproved the finding, in one or two
            sentences.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _do_delete,
        report_id=report_id,
        delete_reason=delete_reason,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


_DEP_SEVERITY_FROM_CVSS = {
    (9.0, 10.0): "critical",
    (7.0, 9.0): "high",
    (4.0, 7.0): "medium",
    (0.0, 4.0): "low",
}


def _dependency_severity(advisory_cvss: float | None) -> tuple[float, str]:
    if advisory_cvss is None:
        return 0.0, "info"
    score = max(0.0, min(10.0, advisory_cvss))
    for (lo, hi), label in _DEP_SEVERITY_FROM_CVSS.items():
        if lo <= score < hi or (hi == 10.0 and score == 10.0):
            return score, label
    return score, "none"


_VALID_REACHABILITY = frozenset(
    {
        "not_imported",
        "imported",
        "vulnerable_symbol_used",
        "reachable_call_path",
        "unknown",
    }
)


def _validate_manifest_path(manifest_path: str | None) -> str | None:
    """Return an error message when manifest_path is missing or unsafe."""
    path = (manifest_path or "").strip()
    if not path:
        return (
            "manifest_path is required: pass the repo-relative path of the "
            "lockfile/manifest where the vulnerable version was observed "
            "(trivy's Target, e.g. 'package-lock.json' or "
            "'services/api/pom.xml'). It binds the finding to its exact file "
            "so remediation can target the right repository."
        )
    if path.startswith("/") or "\\" in path or path.split("/")[0].endswith(":"):
        return f"manifest_path must be a relative path within the repository, got {path!r}"
    segments = path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        return f"manifest_path must not contain empty, '.', or '..' segments, got {path!r}"
    return None


_MAX_CONTEXTUAL_REASONING_CHARS = 2000


def _validate_contextual_cvss(
    breakdown: dict[str, str] | None,
    reasoning: str | None,
) -> list[str]:
    errors: list[str] = []
    if not breakdown:
        errors.append(
            "contextual_cvss_breakdown is required: rate the CVE in this codebase with "
            "all 8 CVSS v3.1 metrics (attack_vector, attack_complexity, "
            "privileges_required, user_interaction, scope, confidentiality, integrity, "
            "availability). When your trace does not change the published rating, repeat "
            "the advisory's own metrics and adjust only what the usage level proves - a "
            "package the code never imports is normally N on all three impact metrics."
        )
    else:
        for name, valid in _CVSS_VALID.items():
            value = breakdown.get(name)
            if value not in valid:
                errors.append(
                    f"Invalid contextual_cvss_breakdown {name}: {value}. Must be one of: {valid}"
                )
    if not (reasoning or "").strip():
        errors.append(
            "contextual_cvss_reasoning is required: state what you observed in this "
            "codebase that justifies the contextual rating. A contextual score with "
            "no reasoning is not shown."
        )
    return errors


def _validate_advisory_cvss(advisory_cvss: float | None) -> str | None:
    if advisory_cvss is None:
        return (
            "advisory_cvss is required: read the published advisory base score "
            "(0.0-10.0) off the advisory (trivy CVSS / NVD / GHSA). It is the "
            "published reference the finding is rated against — do not omit it "
            "or the finding cannot be rated."
        )
    if not 0.0 <= advisory_cvss <= 10.0:
        return f"advisory_cvss must be between 0.0 and 10.0, got {advisory_cvss}"
    return None


def _resolve_dependency_rating(
    advisory_cvss: float | None,
    contextual_cvss_breakdown: dict[str, str] | None,
) -> tuple[float | None, str, float | None, str | None]:
    """Rate the finding.

    A contextual breakdown works exactly like a normal finding's
    ``cvss_breakdown``: the agent supplies the 8 metrics as observed in this
    codebase and the score/vector are computed from them. When provided it
    rates the finding; the advisory score stays as the published reference.
    """
    if contextual_cvss_breakdown:
        score, severity, vector = _calculate_cvss(contextual_cvss_breakdown)
        return score, severity, score, vector
    score, severity = _dependency_severity(advisory_cvss)
    return score, severity, None, None


def _build_dependency_metadata(
    *,
    package_name: str,
    installed_version: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    advisory_cvss: float | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_score: float | None = None,
    contextual_cvss_vector: str | None = None,
    contextual_cvss_reasoning: str | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "package_name": package_name.strip(),
        "installed_version": installed_version.strip(),
    }
    if advisory_cvss is not None:
        metadata["advisory_cvss"] = advisory_cvss
    if package_ecosystem and package_ecosystem.strip():
        metadata["package_ecosystem"] = package_ecosystem.strip()
    if manifest_path and manifest_path.strip():
        metadata["manifest_path"] = manifest_path.strip()
    if fixed_version and fixed_version.strip():
        metadata["fixed_version"] = fixed_version.strip()
    if introduced_by and introduced_by.strip():
        metadata["introduced_by"] = introduced_by.strip()
    if dependency_path and dependency_path.strip():
        metadata["dependency_path"] = dependency_path.strip()
    if reachability and reachability.strip():
        metadata["reachability"] = reachability.strip()
        if reachability_evidence and reachability_evidence.strip():
            metadata["reachability_evidence"] = reachability_evidence.strip()
    # Contextual CVSS is only meaningful as the full breakdown, its computed
    # score/vector, and the reasoning a reader can check — an incomplete set
    # is dropped.
    reasoning = str(contextual_cvss_reasoning or "").strip()
    if (
        contextual_cvss_breakdown
        and contextual_cvss_score is not None
        and contextual_cvss_vector
        and reasoning
    ):
        metadata["contextual_cvss_breakdown"] = contextual_cvss_breakdown
        metadata["contextual_cvss_score"] = contextual_cvss_score
        metadata["contextual_cvss_vector"] = contextual_cvss_vector
        metadata["contextual_cvss_reasoning"] = reasoning[:_MAX_CONTEXTUAL_REASONING_CHARS]
    return metadata


_REACHABILITY_EVIDENCE_LABELS = {
    "not_imported": "not imported by application code",
    "imported": "imported by application code; affected API usage unconfirmed",
    "vulnerable_symbol_used": "the advisory's affected API is used in application code",
    "reachable_call_path": (
        "a call path from application code to the vulnerable function was proven"
    ),
}


def _build_dependency_evidence(
    *,
    cve: str,
    package_name: str,
    installed_version: str,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
) -> str:
    evidence = (
        f"**Advisory evidence:** `{cve}` applies to `{package_name}` "
        f"at installed version `{installed_version}`."
    )
    if fixed_version and fixed_version.strip():
        evidence += f" The advisory is fixed in `{fixed_version.strip()}`."
    if introduced_by and introduced_by.strip():
        evidence += (
            f"\n\n**Transitive dependency:** introduced by the direct "
            f"dependency `{introduced_by.strip()}`."
        )
    if dependency_path and dependency_path.strip():
        evidence += f"\n\n**Dependency chain:** `{dependency_path.strip()}`"
    label = _REACHABILITY_EVIDENCE_LABELS.get((reachability or "").strip().lower())
    if label:
        evidence += f"\n\n**Usage analysis:** {label}."
        if reachability_evidence and reachability_evidence.strip():
            evidence += f" {reachability_evidence.strip()}"
    return evidence


async def _do_create_dependency(  # noqa: PLR0912, PLR0915
    *,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    cwe: str | None,
    advisory_cvss: float | None,
    technical_analysis: str | None,
    fix_effort: str,
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    manifest_path: str | None = None,
    reachability: str = "unknown",
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    no_cwe_reason: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    required = {
        "title": title,
        "description": description,
        "target": target,
        "package_name": package_name,
        "installed_version": installed_version,
        "package_ecosystem": package_ecosystem,
        "impact": impact,
        "remediation_steps": remediation_steps,
        "assumptions": assumptions,
    }
    for name, value in required.items():
        if not str(value or "").strip():
            errors.append(f"{name} cannot be empty")

    parsed_cve = _extract_cve(cve or "")
    cve_err = _validate_cve(parsed_cve)
    if cve_err:
        errors.append(cve_err)

    if cwe:
        cwe = _extract_cwe(cwe)
        cwe_err = _validate_cwe(cwe)
        if cwe_err:
            errors.append(cwe_err)
    no_cwe_reason, weakness_errors = _validate_weakness(cwe, no_cwe_reason)
    errors.extend(weakness_errors)

    fix_effort = (fix_effort or "").strip().lower()
    if fix_effort not in _VALID_FIX_EFFORT:
        errors.append(
            f"Invalid fix_effort: {fix_effort!r}. Must be one of: {sorted(_VALID_FIX_EFFORT)}"
        )

    manifest_err = _validate_manifest_path(manifest_path)
    if manifest_err:
        errors.append(manifest_err)

    parsed_locations = _normalize_code_locations(code_locations)
    if parsed_locations:
        errors.extend(_validate_code_locations(parsed_locations))
    elif code_locations:
        errors.append(
            "code_locations were dropped as unusable - every location needs a relative "
            "'file' and an integer 'start_line'"
        )
    errors.extend(_validate_fix_verification(parsed_locations, fix_verification))

    reachability = (reachability or "unknown").strip().lower()
    if reachability not in _VALID_REACHABILITY:
        errors.append(
            f"Invalid reachability: {reachability!r}. Must be one of: {sorted(_VALID_REACHABILITY)}"
        )
    elif not (reachability_evidence or "").strip():
        errors.append(
            "reachability_evidence is required: cite the concrete proof (import "
            "file:line, matched symbol usage, or govulncheck call path), or, for "
            "'unknown', say what you searched and why the result is inconclusive. "
            "Never claim a reachability level without evidence."
        )

    errors.extend(_validate_contextual_cvss(contextual_cvss_breakdown, contextual_cvss_reasoning))

    advisory_err = _validate_advisory_cvss(advisory_cvss)
    if advisory_err:
        errors.append(advisory_err)

    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        cvss_score, severity, contextual_score, contextual_vector = _resolve_dependency_rating(
            advisory_cvss, contextual_cvss_breakdown
        )
    except ValueError as exc:
        return {"success": False, "error": "Validation failed", "errors": [str(exc)]}
    dependency_metadata = _build_dependency_metadata(
        package_name=package_name,
        installed_version=installed_version,
        package_ecosystem=package_ecosystem,
        fixed_version=fixed_version,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        manifest_path=manifest_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
        advisory_cvss=advisory_cvss,
        contextual_cvss_breakdown=contextual_cvss_breakdown,
        contextual_cvss_score=contextual_score,
        contextual_cvss_vector=contextual_vector,
        contextual_cvss_reasoning=contextual_cvss_reasoning,
    )
    evidence = _build_dependency_evidence(
        cve=parsed_cve,
        package_name=package_name.strip(),
        installed_version=installed_version.strip(),
        fixed_version=fixed_version,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
    )

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; dependency report not persisted")
            return {
                "success": True,
                "message": f"Dependency finding '{title}' created (not persisted)",
                "warning": "Report could not be persisted - report state unavailable",
            }

        from strix.report.dedupe import check_duplicate

        existing = report_state.get_existing_vulnerabilities()
        candidate = {
            "title": title,
            "description": description,
            "target": target,
            "cve": parsed_cve,
            "dependency_metadata": dependency_metadata,
            "technical_analysis": technical_analysis,
        }
        dedupe = await check_duplicate(candidate, existing)
        if dedupe.get("is_duplicate"):
            duplicate_id = dedupe.get("duplicate_id", "")
            _attribute_rejected(report_state, duplicate_id, agent_id)
            return {
                "success": False,
                "error": (
                    f"Potential duplicate (id={duplicate_id[:8]}...) — "
                    "do not re-report the same dependency finding"
                ),
                "duplicate_of": duplicate_id,
                "confidence": dedupe.get("confidence", 0.0),
                "reason": dedupe.get("reason", ""),
            }

        report_id = report_state.add_vulnerability_report(
            title=title,
            description=description,
            severity=severity,
            impact=impact,
            target=target,
            technical_analysis=technical_analysis,
            remediation_steps=remediation_steps,
            evidence=evidence,
            assumptions=assumptions,
            fix_effort=fix_effort,
            cvss=cvss_score if advisory_cvss is not None else None,
            cve=parsed_cve,
            cwe=cwe,
            no_cwe_reason=no_cwe_reason,
            code_locations=parsed_locations,
            fix_verification=fix_verification,
            finding_class="dependency_cve",
            dependency_metadata=dependency_metadata,
            agent_id=agent_id if isinstance(agent_id, str) else None,
            agent_name=agent_name if isinstance(agent_name, str) else None,
        )
    except Exception as e:
        logger.exception("create_dependency_report persistence failed")
        return {
            "success": False,
            "error": (
                f"Failed to create dependency report: {e!s}. "
                "The finding was not stored; file it again."
            ),
        }
    else:
        logger.info(
            "Dependency report created: id=%s package_len=%d severity=%s",
            report_id,
            len(package_name),
            severity,
        )
        return {
            "success": True,
            "message": f"Dependency finding '{title}' created successfully",
            "report_id": report_id,
            "severity": severity,
            "cve": parsed_cve,
        }


@function_tool(timeout=180, strict_mode=False)
async def create_dependency_report(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    advisory_cvss: float,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str,
    manifest_path: str | None = None,
    fixed_version: str | None = None,
    cwe: str | None = None,
    technical_analysis: str | None = None,
    fix_effort: str = "low",
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    reachability: str = "unknown",
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    no_cwe_reason: str | None = None,
) -> str:
    """File a known-CVE dependency (SCA) finding — one report per CVE x package.

    Use this instead of ``create_vulnerability_report`` when the finding
    is a **known-CVE supply-chain issue**: a vulnerable third-party
    package/version identified from a lockfile, manifest, or SBOM. Unlike
    a dynamic finding, you do NOT need to trigger the vulnerability with a
    live PoC — a verified advisory + the affected installed version is the
    evidence.

    **When to file**:

    - A dependency is pinned to a version covered by a published CVE.
    - You have verified the CVE ID and the installed version falls in the
      affected range (use ``web_search`` if unsure).

    **When NOT to file**:

    - Dynamically-proven vulnerabilities → use
      ``create_vulnerability_report`` (``finding_class`` dynamic).
    - Outdated-but-not-vulnerable dependencies with no CVE.
    - Re-reporting the same CVE/package already filed.

    **Reachability**: do NOT silently downgrade or suppress a finding
    because the vulnerable code path may be unreachable — report it, and
    record what the usage analysis showed via the structured
    ``reachability`` + ``reachability_evidence`` fields (see the
    dependency-cve-scanning skill for the analysis procedure). The level
    is an evidence ladder, never an exploitability verdict:

    - ``not_imported`` — the package is never imported/required by
      application code (strongest de-prioritization signal; still not
      proof of safety — dynamic loading, reflection, or framework wiring
      can evade static search).
    - ``imported`` — application code imports the package, but usage of
      the advisory's affected API was not confirmed.
    - ``vulnerable_symbol_used`` — the advisory's affected
      function/class/API appears in application code.
    - ``reachable_call_path`` — a call-graph tool (e.g. ``govulncheck``)
      proved a path from application code to the vulnerable function.
    - ``unknown`` — usage analysis was not performed or was inconclusive.

    Severity comes from ``contextual_cvss_breakdown`` when you provide one
    (computed exactly like a normal finding's ``cvss_breakdown``), otherwise
    from ``advisory_cvss``. The reachability level alone never changes the
    rating, only prioritization.

    **Formatting**: use markdown in text fields (``**bold**``, ``inline
    code`` for package/version identifiers, fenced code blocks for
    manifest excerpts). No internal paths/tooling/agent references.

    Args:
        title: e.g. ``"CVE-2024-1234 in lodash 4.17.20 (prototype pollution)"``.
        description: What the CVE is and why the pinned version is affected.
        target: Affected repository / project / manifest.
        cve: ``CVE-YYYY-NNNNN`` — required and must be verified.
        package_name: Affected package name (e.g. ``lodash``).
        installed_version: The version currently pinned/installed.
        impact: What the CVE enables; business risk in this context.
        remediation_steps: How to fix (usually upgrade to a fixed version).
        assumptions: Exploitability/reachability assumptions & confidence.
        package_ecosystem: e.g. ``npm`` / ``pypi`` / ``maven`` / ``go``.
        fixed_version: First non-vulnerable version, if known.
        cwe: ``CWE-NNN`` (most specific), from the advisory. If it names
            none, pass the closest CWE you have verified describes the
            weakness. Required unless ``no_cwe_reason`` says why none does.
            Never invent an id.
        no_cwe_reason: Only when ``cwe`` is omitted: one sentence on why
            no CWE describes the weakness.
        advisory_cvss: **Required.** Published advisory base score
            (0.0-10.0) — read it off the advisory (trivy CVSS / NVD / GHSA).
            It is the published reference the finding is rated against and
            rates the finding whenever you give no contextual breakdown, so
            it must be the real published value; do not guess or omit it.
        technical_analysis: Optional deeper mechanism/root-cause detail.
        fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``
            (dependency upgrades are usually ``trivial``/``low``).
        introduced_by: For a **transitive** dependency, the direct
            dependency (from the project's own manifest) that pulls the
            vulnerable package in, as ``name@version`` (e.g.
            ``express@4.18.1``). Omit when the vulnerable package is
            itself a direct dependency.
        dependency_path: The resolution chain from the direct dependency
            to the vulnerable package, joined with `` > `` (e.g.
            ``express@4.18.1 > body-parser@1.20.0 > qs@6.10.2``). Omit
            for direct dependencies.
        manifest_path: **Required.** The repo-relative path of the
            lockfile/manifest where the vulnerable version was observed —
            trivy's ``Target`` (e.g. ``package-lock.json``,
            ``services/api/pom.xml``). Strip any scan-workspace or repo
            checkout directory prefix so the path is relative to the
            repository root. This binds the finding to its exact file so
            remediation can target the right repository.
        reachability: Usage-evidence level from static analysis — one of
            ``not_imported`` / ``imported`` / ``vulnerable_symbol_used`` /
            ``reachable_call_path`` / ``unknown``. Claim only what the
            evidence proves; when in doubt use ``unknown``.
        reachability_evidence: **Required.** The concrete proof for the
            claimed level, or, for ``unknown``, what you searched and why
            the result is inconclusive: repo-relative
            ``file:line`` of the import or symbol usage, the matched
            advisory symbols, or the govulncheck call-path excerpt.
            Whenever you found the vulnerable symbol in use, also give the
            **source-to-sink trace** here: start at the vulnerable package
            call site and walk backwards hop by hop to the entry point
            that carries untrusted input (HTTP route, CLI argument, queue
            message, webhook, config file), going one step deeper whenever
            a hop is a wrapper. Write it as ``entry point -> intermediate
            call -> package call`` with a ``file:line`` per hop, name what
            each hop enforces (auth, role check, validation, a flag that
            is off in production), and say who controls the input. State
            it plainly when no entry point reaches the sink — that is the
            most useful result a reader can get.
        code_locations: Where application code imports or calls the package —
            the evidence behind your ``reachability`` claim. List of dicts,
            same shape as ``create_vulnerability_report``::

                {"file": "src/api/client.ts", "start_line": 14, "end_line": 14,
                 "snippet": "const x = require('pkg')", "label": "imports it"}

            Cite the repo-relative ``file`` and the exact 1-based
            ``start_line`` where ``snippet`` actually sits — verify against
            the real file, never guess. A location may also propose
            the fix itself: ``fix_before`` (verbatim current code, e.g. the
            manifest pin line) + ``fix_after`` (same lines with the fixed
            version) — that combination requires ``fix_verification``.
        fix_verification: Required whenever any ``code_locations`` entry
            carries ``fix_after``. Same bar as a normal finding: security
            closure, bypass review, preserved behavior, and how each was
            checked.
        contextual_cvss_breakdown: **Required.** Full CVSS v3.1 rating of this
            CVE **in this codebase** — the same 8-metric object as
            ``create_vulnerability_report``'s ``cvss_breakdown``:
            ``attack_vector`` (N/A/L/P), ``attack_complexity`` (L/H),
            ``privileges_required`` (N/L/H), ``user_interaction`` (N/R),
            ``scope`` (U/C), ``confidentiality`` / ``integrity`` /
            ``availability`` (N/L/H). All 8 metrics are required when the
            field is set, and the contextual score/vector are computed
            from them — you never supply a score. Start from the
            advisory's published metrics and change only what the
            **source-to-sink trace** you recorded in
            ``reachability_evidence`` proves is different here: derive
            ``attack_vector`` / ``privileges_required`` /
            ``user_interaction`` from what the entry point actually
            requires, ``attack_complexity`` from the preconditions the
            hops enforce, and the impact metrics from the data and
            privileges reachable at the sink. When provided, this rating
            determines the finding's severity; ``advisory_cvss`` stays as
            the published reference. Send it on every report: when the
            trace does not change the published rating, or when you could
            not complete the trace, repeat the advisory's own metrics and
            adjust only what the usage level itself proves (a package the
            code never imports is normally ``N`` on all three impact
            metrics), then say so in the reasoning.
        contextual_cvss_reasoning: **Required.** Two to four detailed
            sentences that a reviewer can verify without opening the repo:
            how the application uses the package, which call sites or
            configuration you inspected (repo-relative ``file:line``),
            which input reaches the vulnerable code and whether an
            attacker controls it, and what the adjustment therefore
            changes. State the source-to-sink chain explicitly, hop by
            hop, as ``entry point -> intermediate call -> package call``
            with a ``file:line`` for each hop. Cite concrete evidence,
            never a generic statement such as "low risk". The user reads
            this text next to the adjusted score, so an adjustment
            without it is discarded.
    """
    agent_id, agent_name = _caller_identity(ctx)

    result = await _do_create_dependency(
        title=title,
        description=description,
        target=target,
        cve=cve,
        package_name=package_name,
        installed_version=installed_version,
        impact=impact,
        remediation_steps=remediation_steps,
        assumptions=assumptions,
        package_ecosystem=package_ecosystem,
        fixed_version=fixed_version,
        cwe=cwe,
        no_cwe_reason=no_cwe_reason,
        advisory_cvss=advisory_cvss,
        technical_analysis=technical_analysis,
        fix_effort=fix_effort,
        introduced_by=introduced_by,
        dependency_path=dependency_path,
        manifest_path=manifest_path,
        reachability=reachability,
        reachability_evidence=reachability_evidence,
        code_locations=code_locations,
        fix_verification=fix_verification,
        contextual_cvss_breakdown=contextual_cvss_breakdown,
        contextual_cvss_reasoning=contextual_cvss_reasoning,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "none": 5,
}
_VALID_SEVERITIES = frozenset(_SEVERITY_ORDER)
_VALID_FINDING_CLASSES = frozenset({"dynamic", "dependency_cve"})
_REPORT_DESCRIPTION_PREVIEW_CHARS = 280

# Compact, listing-safe fields — no full bodies / PoC code / evidence.
_REPORT_SUMMARY_FIELDS = (
    "id",
    "title",
    "severity",
    "proof_status",
    "cvss",
    "confidence",
    "finding_class",
    "cve",
    "cwe",
    "target",
    "endpoint",
    "method",
    "fix_effort",
    "agent_name",
    "timestamp",
)


def _report_severity_rank(report: dict[str, Any]) -> int:
    return _SEVERITY_ORDER.get(str(report.get("severity", "")).lower(), 99)


def _report_matches_filters(
    report: dict[str, Any],
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
) -> bool:
    if severity and str(report.get("severity", "")).lower() != severity:
        return False
    if finding_class and str(report.get("finding_class", "dynamic")).lower() != finding_class:
        return False
    if target:
        target_lower = target.lower()
        haystack = f"{report.get('target', '')} {report.get('endpoint', '')}".lower()
        if target_lower not in haystack:
            return False
    if search:
        search_lower = search.lower()
        title_match = search_lower in str(report.get("title", "")).lower()
        desc_match = search_lower in str(report.get("description", "")).lower()
        if not (title_match or desc_match):
            return False
    return True


def _mark_authorship(
    entry: dict[str, Any], report: dict[str, Any], caller_agent_id: str | None
) -> dict[str, Any]:
    """Flag whether ``report`` was filed by the agent making this call."""
    if caller_agent_id is not None and report.get("agent_id") == caller_agent_id:
        entry["by_you"] = True
    return entry


def _to_report_summary_entry(
    report: dict[str, Any], caller_agent_id: str | None = None
) -> dict[str, Any]:
    entry = {
        field: report[field] for field in _REPORT_SUMMARY_FIELDS if report.get(field) is not None
    }
    description = str(report.get("description", "")).strip()
    if description:
        if len(description) > _REPORT_DESCRIPTION_PREVIEW_CHARS:
            entry["description_preview"] = (
                f"{description[:_REPORT_DESCRIPTION_PREVIEW_CHARS].rstrip()}..."
            )
        else:
            entry["description_preview"] = description
    return _mark_authorship(entry, report, caller_agent_id)


def _severity_counts(reports: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for report in reports:
        if not is_validated(report):
            continue  # a lead is counted apart (``lead_count``), never in a severity bucket
        sev = str(report.get("severity", "")).lower() or "none"
        counts[sev] = counts.get(sev, 0) + 1
    return {sev: counts[sev] for sev in _SEVERITY_ORDER if sev in counts}


async def _run_report_reader(fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except (ImportError, AttributeError) as e:
        logger.exception("report reader failed")
        return {"success": False, "error": f"Failed to read reports: {e!s}"}


def _do_list_reports(
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
    include_details: bool,
    caller_agent_id: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    severity = (clean_optional(severity) or "").lower() or None
    if severity and severity not in _VALID_SEVERITIES:
        errors.append(
            f"Invalid severity: {severity!r}. Must be one of: {sorted(_VALID_SEVERITIES)}"
        )
    finding_class = (clean_optional(finding_class) or "").lower() or None
    if finding_class and finding_class not in _VALID_FINDING_CLASSES:
        errors.append(
            f"Invalid finding_class: {finding_class!r}. "
            f"Must be one of: {sorted(_VALID_FINDING_CLASSES)}"
        )
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": True,
            "reports": [],
            "filtered_count": 0,
            "total_count": 0,
            "severity_counts": {},
            "warning": "Report state unavailable - no reports have been filed yet",
        }

    all_reports = report_state.get_existing_vulnerabilities()
    matched = [
        r
        for r in all_reports
        if _report_matches_filters(
            r,
            severity=severity,
            finding_class=finding_class,
            target=clean_optional(target),
            search=clean_optional(search),
        )
    ]
    matched.sort(key=lambda r: (_report_severity_rank(r), str(r.get("id", ""))))

    reports = [
        _mark_authorship(dict(r), r, caller_agent_id)
        if include_details
        else _to_report_summary_entry(r, caller_agent_id)
        for r in matched
    ]
    return {
        "success": True,
        "reports": reports,
        "filtered_count": len(reports),
        "total_count": len(all_reports),
        "severity_counts": _severity_counts(all_reports),
        "lead_count": lead_count(all_reports),
    }


def _do_get_report(report_id: str, caller_agent_id: str | None = None) -> dict[str, Any]:
    report_id = (report_id or "").strip()
    if not report_id:
        return {"success": False, "error": "report_id cannot be empty", "report": None}

    from strix.report.state import get_global_report_state

    report_state = get_global_report_state()
    if report_state is None:
        return {
            "success": False,
            "error": "Report state unavailable - no reports have been filed yet",
            "report": None,
        }

    for report in report_state.get_existing_vulnerabilities():
        if report.get("id") == report_id:
            return {
                "success": True,
                "report": _mark_authorship(dict(report), report, caller_agent_id),
            }
    return {
        "success": False,
        "error": f"Report with id '{report_id}' not found",
        "report": None,
    }


@function_tool(timeout=30)
async def list_reports(
    ctx: RunContextWrapper,
    severity: str | None = None,
    finding_class: str | None = None,
    target: str | None = None,
    search: str | None = None,
    include_details: bool = False,
) -> str:
    """List vulnerability reports filed so far in this scan — metadata-first.

    **For the orchestrator / root agent.** This is an orchestration tool
    for tracking scan-wide coverage and assembling the final report — leaf
    / specialist agents do their own testing and file findings; they should
    NOT call this. If you are a subagent, ignore it and focus on your task.

    Reports are shared across **every** agent in the scan, so this returns
    findings filed by any agent (root or child), not just your own. As the
    root agent, use it to track progress, avoid dispatching work on
    already-covered ground, reason about attack-chaining across confirmed
    findings, and build the ``finish_scan`` executive summary.

    By default each entry is compact: ``id``, ``title``, ``severity``,
    ``cvss``, ``confidence``, ``finding_class``, ``cve`` / ``cwe``,
    ``target`` / ``endpoint``, ``fix_effort``, ``agent_name`` (who filed it), ``timestamp``,
    plus a 280-char ``description_preview``. Entries you filed yourself are
    flagged ``by_you: true``. The response also carries
    ``total_count`` and ``severity_counts`` (counts per severity across all
    reports, ignoring filters). Set ``include_details=True`` for full report
    bodies (PoC, evidence, remediation, code_locations) — token-expensive;
    prefer ``get_report`` to drill into a single finding.

    Filters compose (all must match): ``severity`` and ``finding_class``
    match exactly, ``target`` is a substring match against target/endpoint,
    and ``search`` is a substring match against title/description. Results
    are ordered by severity (critical -> info), then report id.

    This is read-only — it never files or dedupes anything.

    Args:
        severity: Filter to one of ``critical`` / ``high`` / ``medium`` /
            ``low`` / ``info`` / ``none``.
        finding_class: Filter to ``dynamic`` (PoC-backed) or
            ``dependency_cve`` (known-CVE supply-chain).
        target: Substring match against a report's target / endpoint.
        search: Substring match against title and description.
        include_details: When False (default) entries are compact; when
            True full report bodies are returned.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await _run_report_reader(
            _do_list_reports,
            severity=severity,
            finding_class=finding_class,
            target=target,
            search=search,
            include_details=include_details,
            caller_agent_id=caller_agent_id,
        ),
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def get_report(ctx: RunContextWrapper, report_id: str) -> str:
    """Fetch one vulnerability report by its id (e.g. ``vuln-0001``).

    Returns the full report body — description, impact, technical analysis,
    PoC, evidence, remediation, CVSS breakdown, and any ``code_locations``.
    Use ``list_reports`` first to find ids; this is the cheap way to read a
    single finding in full without pulling every body.

    Read-only.

    Args:
        report_id: Report id from ``list_reports`` or a
            ``create_vulnerability_report`` / ``create_dependency_report``
            response (format ``vuln-NNNN``).
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await _run_report_reader(_do_get_report, report_id, caller_agent_id),
        ensure_ascii=False,
        default=str,
    )
