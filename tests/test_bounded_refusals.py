"""A run is refused twice for one unmet thing, then goes on; a stuck run ends by itself."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.agents import factory
from strix.core.holds import HOLD_LIMIT, may_hold
from strix.report import state as report_module
from strix.tools.coverage.tools import record_coverage
from strix.tools.exploitation import tool as exploitation
from strix.tools.finish import tool as finish
from tests.test_run_rules import RULES, _Script, scan  # noqa: F401


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _empty_queue() -> Any:
    exploitation._queue.clear()
    yield
    exploitation._queue.clear()


def test_a_reason_holds_twice_until_something_is_filed_or_judged(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = report_module.ReportState("holds")
    state._run_dir = tmp_path
    monkeypatch.setattr(report_module, "_global_report_state", state)

    assert [may_hold("pages") for _ in range(3)] == [True, True, False]
    assert may_hold("classes")
    exploitation._queue["q-0001"] = {"status": "lead"}
    assert [may_hold("pages") for _ in range(3)] == [True, True, False]


_REPORT = {
    "executive_summary": "Summary.",
    "methodology": "Method.",
    "technical_analysis": "Analysis.",
    "recommendations": "Fix.",
}
_SEEN = (
    "queue_finding",
    {
        "title": "Record of another user",
        "guard_evidence": "no owner check",
        "minimal_witness": "GET /record/2",
        "endpoint": "/record/2",
        "seen": True,
    },
)


async def test_a_run_that_never_files_ends_and_keeps_what_it_saw(
    scan: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The root watches one effect and then only ever tries to finish. It is refused twice, the
    effect stays queued as a lead, and the third try ends the run."""
    monkeypatch.setattr(factory, "_EXTRA_TOOLS", [exploitation.queue_finding])
    script = _Script({"Root Agent": [_SEEN, *[("finish_scan", _REPORT)] * 50]}, {"Root Agent"})
    await scan(script, run_rules=RULES)

    calls = script.seen["Root Agent"]
    assert len(calls) == 1 + HOLD_LIMIT + 1
    assert "File what you have seen first" in calls[-1][1]
    [item] = exploitation._queue.values()
    assert item["status"] == "queued"
    assert item["seen"]["kept"]


async def test_a_stuck_run_takes_fifteen_calls_over_all_its_agents(
    scan: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Everything that can hold at once: a child and the root each leave a seen effect unfiled,
    a planned class is skipped unstarted and a page that takes input has no result. Both only
    ever try to end."""

    async def pages(_ctx: Any) -> dict[str, Any]:
        page = {
            "method": "GET",
            "url": "https://app.example/search",
            "input": "form",
            "excluded": False,
        }
        return {"gateway": "one", "one_host": True, "pages": [page], "partial": False}

    monkeypatch.setattr(finish, "_fetched_input_pages", pages)
    monkeypatch.setattr(factory, "_EXTRA_TOOLS", [exploitation.queue_finding])
    skip = {
        "surface": "class-skip",
        "risk_area": "ssrf",
        "outcome": "needs_follow_up",
        "evidence": "self_reported_agent_not_reached",
    }
    child = ("create_agent", {"name": "worker", "task": "Look.", "skills": ["xss"]})
    end_child = ("agent_finish", {"result_summary": "Done."})
    script = _Script(
        {
            # The root waits for its child: finishing over a running child is refused by an
            # older rule that this limit does not count.
            "Root Agent": [
                child,
                _SEEN,
                (record_coverage.name, skip),
                ("wait_for_agents", {"timeout_seconds": 30}),
            ]
            + [("finish_scan", _REPORT)] * 50,
            "worker": [_SEEN] + [end_child] * 50,
        },
        {"Root Agent"},
    )
    await scan(
        script,
        run_rules=RULES,
        options={"max_budget_usd": 100.0},
        elapsed_budget={"started_at": time.time(), "seconds": 3600},
    )

    calls = {name: len(seen) for name, seen in script.seen.items()}
    # The child: what it saw, two refusals, gone. The root: four calls of set-up, then two
    # refusals each for the unfiled effect, the class and the page, and the call that ends it.
    assert calls == {"Root Agent": 4 + 3 * HOLD_LIMIT + 1, "worker": 1 + HOLD_LIMIT + 1}
    assert sum(calls.values()) == 15
    assert [item["status"] for item in exploitation._queue.values()] == ["queued", "queued"]
    pages_record = report_module.get_global_report_state().run_record["input_pages"]
    assert [row["url"] for row in pages_record["untested"]] == ["https://app.example/search"]
