"""A run is refused twice for one unmet thing, then goes on; a stuck run ends by itself."""

from __future__ import annotations

import contextlib
import json
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool import FunctionTool
from agents.tool_context import ToolContext

from strix.agents import factory
from strix.core.agents import AgentCoordinator
from strix.core.holds import HOLD_LIMIT, RUN_HOLD_LIMIT, may_hold
from strix.report import state as report_module
from strix.tools.agents_graph.tools import create_agent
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
    # A filed report restarts the count too, and deleting it is not progress.
    state._report_snapshot = [{"id": "vuln-0001"}]
    assert [may_hold("pages") for _ in range(3)] == [True, True, False]
    state.run_record["deleted_vulnerability_reports"] = [{"id": "vuln-0001"}]
    state._report_snapshot = []
    assert not may_hold("pages")
    # Other work is another reason, and another holder has its own two.
    assert may_hold("pages", work="/other")
    assert may_hold("pages", holder="child")


def test_progress_cannot_carry_one_kind_past_the_runs_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = report_module.ReportState("holds")
    state._run_dir = tmp_path
    monkeypatch.setattr(report_module, "_global_report_state", state)

    refused = 0
    for number in range(40):
        exploitation._queue[f"q-{number:04d}"] = {"status": "lead"}
        refused += may_hold("pages")
    assert refused == RUN_HOLD_LIMIT
    assert may_hold("classes")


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
    assert report_module.get_global_report_state().run_record["status"] == "completed"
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
    assert report_module.get_global_report_state().run_record["status"] == "completed"
    assert sum(calls.values()) == 15
    assert [item["status"] for item in exploitation._queue.values()] == ["queued", "queued"]
    pages_record = report_module.get_global_report_state().run_record["input_pages"]
    assert [row["url"] for row in pages_record["untested"]] == ["https://app.example/search"]


async def test_filing_between_tries_cannot_keep_a_run_going(
    scan: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The worst case: before every try to finish, the root files something, so the count of two
    restarts each time, while one seen effect stays unfiled, a class unstarted and a page open."""

    async def pages(_ctx: Any) -> dict[str, Any]:
        page = {
            "method": "GET",
            "url": "https://app.example/search",
            "input": "form",
            "excluded": False,
        }
        return {"gateway": "one", "one_host": True, "pages": [page], "partial": False}

    monkeypatch.setattr(finish, "_fetched_input_pages", pages)
    monkeypatch.setattr(
        factory, "_EXTRA_TOOLS", [exploitation.queue_finding, exploitation.promote_finding]
    )
    skip = {
        "surface": "class-skip",
        "risk_area": "ssrf",
        "outcome": "needs_follow_up",
        "evidence": "self_reported_agent_not_reached",
    }

    def file_one(number: int) -> list[tuple[str, dict[str, Any]]]:
        seen = dict(_SEEN[1], title=f"Another {number}", endpoint=f"/other/{number}")
        lead = {
            "item_id": f"q-{number:04d}",
            "status": "lead",
            "reason": "One answer only.",
            "cwe": "CWE-639",
        }
        return [("queue_finding", seen), ("promote_finding", lead)]

    turns = [_SEEN, (record_coverage.name, skip)]
    for number in range(2, 60):
        turns += [*file_one(number), ("finish_scan", _REPORT)]
    script = _Script({"Root Agent": turns}, {"Root Agent"})
    await scan(
        script,
        run_rules=RULES,
        options={"max_budget_usd": 100.0},
        elapsed_budget={"started_at": time.time(), "seconds": 3600},
    )

    state = report_module.get_global_report_state()
    assert state.run_record["status"] == "completed"
    held = state.run_record["holds"]
    assert {kind: record["total"] for kind, record in held.items()} == {
        "unfiled": RUN_HOLD_LIMIT,
        "unstarted_classes": RUN_HOLD_LIMIT,
        "input_pages": RUN_HOLD_LIMIT,
    }
    # Two calls of set-up; then three calls a try, for thirty refused tries and the one that ends.
    assert len(script.seen["Root Agent"]) == 2 + 3 * (3 * RUN_HOLD_LIMIT + 1)
    assert exploitation._queue["q-0001"]["seen"]["kept"]


async def test_the_third_try_names_what_it_kept_and_later_ones_are_free(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    exploitation.hydrate_queue_from_disk(tmp_path)
    state = report_module.ReportState("kept")
    state._run_dir = tmp_path
    monkeypatch.setattr(report_module, "_global_report_state", state)
    queue = factory._with_filing_hold(exploitation.queue_finding)

    async def call(agent: str, **more: Any) -> dict[str, Any]:
        arguments = {"title": "t", "guard_evidence": "g", "minimal_witness": "m", **more}
        ctx = ToolContext(
            context={"agent_id": agent}, tool_name=queue.name, tool_call_id="c", tool_arguments="{}"
        )
        said: dict[str, Any] = json.loads(await queue.on_invoke_tool(ctx, json.dumps(arguments)))
        return said

    seen = (await call("child", seen=True))["item_id"]
    assert not (await call("child"))["success"]
    assert not (await call("child"))["success"]
    third = await call("child")
    assert third["success"]
    assert third["kept_as_leads"] == [seen]
    assert "unfiled_seen" not in third
    assert (await call("child"))["success"]
    assert "kept_as_leads" not in await call("sibling")


@pytest.fixture
def run_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    monkeypatch.chdir(tmp_path)
    exploitation.hydrate_queue_from_disk(tmp_path)
    state = report_module.ReportState("kept")
    state._run_dir = tmp_path
    monkeypatch.setattr(report_module, "_global_report_state", state)
    return state


def _seen_item(agent: str, *, kept: bool = False) -> dict[str, Any]:
    mark = {"agent": agent, "kept": kept} if kept else {"agent": agent}
    return {"status": "queued", "seen": mark}


@pytest.mark.usefixtures("run_state")
def test_the_answer_keeps_held_and_kept_apart() -> None:
    exploitation._queue["q-0001"] = _seen_item("child", kept=True)
    exploitation._queue["q-0002"] = _seen_item("child")
    exploitation._queue["q-0003"] = _seen_item("sibling", kept=True)
    ctx = SimpleNamespace(context={"agent_id": "root"})
    child = SimpleNamespace(context={"agent_id": "child"})

    own = json.loads(factory._name_unfiled(child, json.dumps({"success": True, "n": 1})))
    assert own == {"success": True, "n": 1, "unfiled_seen": ["q-0002"], "kept_as_leads": ["q-0001"]}
    everyone = json.loads(factory._name_unfiled(ctx, json.dumps({"success": True}), run_wide=True))
    assert everyone["unfiled_seen"] == ["q-0002"]
    assert everyone["kept_as_leads"] == ["q-0001", "q-0003"]


@pytest.mark.usefixtures("run_state")
@pytest.mark.parametrize("broken", [lambda: False, lambda: (_ for _ in ()).throw(OSError("full"))])
def test_nothing_is_called_kept_that_was_not_saved(
    monkeypatch: pytest.MonkeyPatch, broken: Any
) -> None:
    exploitation._queue["q-0001"] = _seen_item("child")
    monkeypatch.setattr(exploitation, "_persist", broken)
    ctx = SimpleNamespace(context={})
    for _ in range(HOLD_LIMIT):
        assert exploitation.filing_refusal(ctx, "finish", "child")
    with contextlib.suppress(OSError):
        assert "could not be saved" in str(exploitation.filing_refusal(ctx, "finish", "child"))
    assert "kept" not in exploitation._queue["q-0001"]["seen"]


@pytest.mark.usefixtures("run_state")
def test_a_count_recorded_before_restarts_when_something_is_filed() -> None:
    assert not may_hold("input_pages", already=HOLD_LIMIT)
    exploitation._queue["q-0001"] = {"status": "lead"}
    assert may_hold("input_pages", already=HOLD_LIMIT)


@pytest.mark.usefixtures("run_state")
async def test_the_third_new_agent_is_let_through() -> None:
    exploitation._queue["q-0001"] = _seen_item("child")
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register("child", "child", parent_id="root")

    async def spawn(**_kwargs: Any) -> dict[str, Any]:
        return {"success": True, "agent_id": "new"}

    context = {"agent_id": "child", "parent_id": "root", "coordinator": coordinator}
    ctx = ToolContext(
        context={**context, "spawn_child_agent": spawn},
        tool_name="create_agent",
        tool_call_id="c",
        tool_arguments="{}",
    )
    arguments = json.dumps({"name": "next", "task": "Look."})
    said = [json.loads(await create_agent.on_invoke_tool(ctx, arguments)) for _ in range(4)]

    assert [answer["success"] for answer in said] == [False, False, True, True]


@pytest.mark.usefixtures("run_state")
async def test_the_wrapped_finish_answers_for_every_agent() -> None:
    exploitation._queue["q-0001"] = _seen_item("sibling", kept=True)

    async def finished(_ctx: Any, _raw: str) -> str:
        return json.dumps({"success": True})

    tool = factory._with_filing_hold(
        FunctionTool(
            name="finish_scan",
            description="",
            params_json_schema={},
            on_invoke_tool=finished,
        )
    )
    answer = json.loads(
        await tool.on_invoke_tool(SimpleNamespace(context={"agent_id": "root"}), "")
    )

    assert answer["kept_as_leads"] == ["q-0001"]


@pytest.mark.usefixtures("run_state")
def test_the_third_request_elsewhere_goes_through() -> None:
    exploitation._queue["q-0001"] = _seen_item("child")
    exploitation._queue["q-0001"]["endpoint"] = "/record/2"
    for _ in range(4):
        exploitation.note_turn("child")
    ctx = SimpleNamespace(context={"agent_id": "child"})
    elsewhere = json.dumps({"cmd": "curl https://app.example/other"})

    said = [factory._filing_hold("exec_command", ctx, elsewhere) for _ in range(4)]

    assert [refusal is None for refusal in said] == [False, False, True, True]
