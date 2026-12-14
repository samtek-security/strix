# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""How much of its spend cap and elapsed budget a scan has used."""

from __future__ import annotations

import math
import time
from typing import Any

from strix.core.agents import coordinator_from_context
from strix.core.hooks import ROOT_WIND_DOWN_FRACTION
from strix.report.state import get_global_report_state


# Context key for the caller's elapsed budget: ``{"started_at": <epoch s>, "seconds": <s>}``.
# Run_recon_scan copies it from ``scan_config["elapsed_budget"]``.
ELAPSED_BUDGET_KEY = "elapsed_budget"


def _positive(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) and number > 0 else None


def elapsed_budget_from(scan_config: dict[str, Any]) -> dict[str, float] | None:
    raw = scan_config.get("elapsed_budget")
    if not isinstance(raw, dict):
        return None
    started_at, seconds = _positive(raw.get("started_at")), _positive(raw.get("seconds"))
    if started_at is None or seconds is None:
        return None
    return {"started_at": started_at, "seconds": seconds}


def scan_progress(context: dict[str, Any]) -> dict[str, float]:
    """The fraction of each limit used so far, for the limits this scan has.

    A limit the scan was not given is left out rather than read as zero, so a
    scan with no known limit carries no measured headroom.
    """
    progress: dict[str, float] = {}
    coordinator = coordinator_from_context(context)
    cap = _positive(coordinator.max_budget_usd) if coordinator is not None else None
    if cap is not None:
        report_state = get_global_report_state()
        if report_state is not None:
            progress["spend"] = max(0.0, report_state.get_total_llm_cost()) / cap
    budget = context.get(ELAPSED_BUDGET_KEY)
    if isinstance(budget, dict):
        started_at, seconds = _positive(budget.get("started_at")), _positive(budget.get("seconds"))
        if started_at is not None and seconds is not None:
            progress["elapsed"] = max(0.0, time.time() - started_at) / seconds
    return progress


def early_in_scan(context: dict[str, Any]) -> dict[str, float] | None:
    """The scan's progress when both limits are known and below the root's wind-down point.

    The runtime first tells the root to begin winding down at that fraction of a
    limit (``ROOT_WIND_DOWN_FRACTION``). Before it, no limit gives the root a
    reason to stop early. An unknown limit could already be near its end, so a
    scan missing either one is never held.
    """
    progress = scan_progress(context)
    if set(progress) != {"spend", "elapsed"}:
        return None
    if any(used >= ROOT_WIND_DOWN_FRACTION for used in progress.values()):
        return None
    return progress


def describe(progress: dict[str, float]) -> str:
    labels = {"spend": "of the spend cap", "elapsed": "of the elapsed budget"}
    return " and ".join(f"{round(100 * used)}% {labels[name]}" for name, used in progress.items())
