"""The one place that decides how often a run is refused for the same unmet thing.

A refusal that nothing limits keeps a stuck agent calling until the run's money or time is gone.
So a run is refused twice for one reason; unless something was filed or judged in between, the
next call goes through and what was open is left open, and named in the report.
"""

from __future__ import annotations

from strix.report.state import get_global_report_state


HOLD_LIMIT = 2
_RECORD_KEY = "holds"


def may_hold(reason: str) -> bool:
    """Whether to refuse for ``reason`` now; a yes is counted. A host asks here too."""
    state = get_global_report_state()
    if state is None:
        return True
    done = _done()
    holds = state.run_record.setdefault(_RECORD_KEY, {})
    held = holds.get(reason)
    count = held["count"] if held and held["done"] == done else 0
    if count >= HOLD_LIMIT:
        return False
    holds[reason] = {"count": count + 1, "done": done}
    state.save_run_data()
    return True


def _done() -> list[int]:
    """What a run has to show: reports filed and queued items with a verdict."""
    from strix.tools.exploitation.tool import judged_count  # noqa: PLC0415

    state = get_global_report_state()
    return [len(state.get_existing_vulnerabilities()) if state else 0, judged_count()]
