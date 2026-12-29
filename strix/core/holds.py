# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The one place that limits the refusals for work left open.

The kinds are a seen effect not filed, a planned class not started and a page with no result.
One holder is refused at most ``HOLD_LIMIT`` times for the same open work; the count restarts when
a report is filed or a queued item gets a verdict. Since that alone could go round for ever, one
kind is refused at most ``RUN_HOLD_LIMIT`` times in a whole run. After either, the call goes
through, and what was open stays open for the report to name.
"""

from __future__ import annotations

import threading

from strix.report.state import get_global_report_state


HOLD_LIMIT = 2
RUN_HOLD_LIMIT = 10
_RECORD_KEY = "holds"
_lock = threading.Lock()


def may_hold(kind: str, *, holder: str = "", work: str = "", already: int = 0) -> bool:
    """Whether to refuse now; a yes is counted. A host asks here too.

    ``work`` names what is open: other work is another reason. ``already`` counts refusals a run
    recorded before this module did.
    """
    state = get_global_report_state()
    if state is None:
        return True
    with _lock:
        done = _done()
        record = state.run_record.setdefault(_RECORD_KEY, {})
        kind_record = record.setdefault(kind, {"total": already, "held": {}})
        # A holder first met starts at what the run had recorded, from here on as any other.
        held = kind_record["held"].setdefault(
            holder, {"count": already, "work": work, "done": done}
        )
        count = held["count"] if (held["work"], held["done"]) == (work, done) else 0
        if count >= HOLD_LIMIT or kind_record["total"] >= RUN_HOLD_LIMIT:
            return False
        kind_record["held"][holder] = {"count": count + 1, "work": work, "done": done}
        kind_record["total"] += 1
    state.save_run_data()
    return True


def _done() -> list[int]:
    """What a run has to show: reports ever filed, and queued items with a verdict."""
    from strix.tools.exploitation.tool import judged_count  # noqa: PLC0415

    state = get_global_report_state()
    if state is None:
        return [0, 0]
    deleted = state.run_record.get("deleted_vulnerability_reports") or []
    return [len(state.get_existing_vulnerabilities()) + len(deleted), judged_count()]
