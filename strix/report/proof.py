# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Whether a report counts as a proven finding.

Only a report whose ``proof_status`` says it was exploited or validated is shown and counted as
validated. A lead (a downgraded promotion) and a report with no or an unknown status keep the
severity they claimed, so a reader can see it, but are counted apart.

The CI gates (``--fail-on`` and the SARIF level) discount only a status that says the report is not
validated. A report with no status, such as a dependency report, still trips them.
"""

from __future__ import annotations

from typing import Any


_VALIDATED = ("exploited", "validated")


def _status(report: Any) -> str:
    if not isinstance(report, dict):
        return ""
    return str(report.get("proof_status") or "").strip().lower()


def is_validated(report: Any) -> bool:
    """True for a report that may be shown and counted as validated."""
    return _status(report) in _VALIDATED


def is_lead(report: Any) -> bool:
    """True for a report whose status says it is not validated, so no CI gate counts it."""
    return _status(report) not in ("", *_VALIDATED)


def proof_label(report: Any) -> str | None:
    """The words shown beside a report that is not validated, or None when it is."""
    if is_validated(report):
        return None
    return "lead, not validated" if is_lead(report) else "unverified"


def severity_label(report: Any, severity: str) -> str:
    """``severity`` as text, marked as claimed when the report is not validated."""
    label = proof_label(report)
    return f"CLAIMED {severity.upper()} ({label})" if label else severity.upper()


def lead_count(reports: list[Any]) -> int:
    """How many reports are not validated and so are counted apart from the severity buckets."""
    return sum(1 for r in reports if not is_validated(r))
