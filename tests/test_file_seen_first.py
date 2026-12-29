"""An agent that has seen an effect files it before it starts anything else.

The application here is made up: a library's loan system.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.agents.factory import _filing_hold, _with_filing_hold
from strix.core.agents import AgentCoordinator
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import agent_finish, create_agent
from strix.tools.exploitation import tool as ex
from strix.tools.finish.tool import _open_work


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")

    async def capture(_ctx: Any, request_id: str) -> tuple[str | None, str | None, bool | None]:
        return ("a" * 64, None, True) if request_id == "cap-0042" else (None, None, None)

    monkeypatch.setattr(ex, "_fetch_capture_integrity", capture)
    ex.hydrate_queue_from_disk(tmp_path)
    set_global_report_state(ReportState("file-seen-first"))
    yield tmp_path
    set_global_report_state(None)


async def _never_spawns(**_kwargs: Any) -> dict[str, Any]:
    raise AssertionError("an agent was started")


async def _call(tool: Any, agent: str, **args: Any) -> dict[str, Any]:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "root", None)
    await coordinator.register(agent, agent, parent_id="root")
    context = {"agent_id": agent, "parent_id": "root", "coordinator": coordinator}
    context["spawn_child_agent"] = _never_spawns
    ctx = ToolContext(context=context, tool_name=tool.name, tool_call_id="c", tool_arguments="{}")
    return json.loads(await tool.on_invoke_tool(ctx, json.dumps(args)))


async def _queue(agent: str, **mark: Any) -> dict[str, Any]:
    return await _call(
        ex.queue_finding,
        agent,
        title="Another member's loan record is readable",
        guard_evidence="The loan id is not checked against the member.",
        minimal_witness="GET /api/loans/17",
        **mark,
    )


async def _lead(agent: str, item_id: str) -> None:
    said = await _call(
        ex.promote_finding, agent, item_id=item_id, status="lead", reason="One answer only.", cwe="CWE-639"
    )
    assert said["success"], said


@pytest.mark.asyncio
async def test_a_seen_effect_holds_the_agent_until_it_is_filed() -> None:
    seen = (await _queue("child", seen=True))["item_id"]

    for refused in (
        await _queue("child"),
        await _call(agent_finish, "child", result_summary="Done."),
        await _call(create_agent, "child", name="Next", task="Test renewals."),
    ):
        assert not refused["success"]
        assert seen in refused["error"]
    # Seeing a second thing is never refused, and nobody else is held.
    second = (await _queue("child", seen=True))["item_id"]
    assert (await _queue("sibling"))["success"]

    await _lead("child", seen)
    assert second in (await _queue("child"))["error"]
    await _lead("child", second)
    assert (await _queue("child"))["success"]


@pytest.mark.asyncio
async def test_the_scan_does_not_end_over_anyones_seen_effect() -> None:
    seen = (await _queue("child", seen=True))["item_id"]
    ctx = ToolContext(context={}, tool_name="finish_scan", tool_call_id="c", tool_arguments="{}")

    refusal, _ = await _open_work(ctx, {"agent_id": "root"})

    assert refusal is not None
    assert seen in refusal["error"]


@pytest.mark.asyncio
async def test_a_run_that_is_winding_down_is_not_held(monkeypatch: pytest.MonkeyPatch) -> None:
    await _queue("child", seen=True)
    monkeypatch.setattr("strix.core.pacing.scan_progress", lambda _inner: {"elapsed": 0.99})

    assert (await _queue("child"))["success"]


@pytest.mark.asyncio
async def test_the_mark_says_whether_the_record_holds_the_exchange(run: Path) -> None:
    await _queue("child", seen_exchange_id="cap-0042")
    await _queue("child", seen_exchange_id="cap-9999")

    stored = json.loads((run / "exploitation_queue.json").read_text(encoding="utf-8"))
    assert [item["seen"] for item in stored.values()] == [
        {"agent": "child", "exchange_id": "cap-0042", "recorded": True},
        {"agent": "child", "exchange_id": "cap-9999", "recorded": False},
    ]


@pytest.mark.asyncio
async def test_an_unmarked_item_changes_nothing() -> None:
    assert (await _queue("child"))["success"]
    assert (await _queue("child"))["success"]
    assert ex.unfiled_seen() == []


@pytest.mark.asyncio
async def test_a_mark_with_a_sign_and_a_control_proves_nothing_by_itself(run: Path) -> None:
    sign = {"body_marker": "member 4211"}
    queued = await _queue(
        "child",
        endpoint="/api/loans/17",
        seen_exchange_id="cap-9999",
        seen_proof_signal=sign,
        seen_control_request_id="cap-9998",
    )

    [stored] = json.loads((run / "exploitation_queue.json").read_text(encoding="utf-8")).values()
    assert stored["status"] == "queued"
    assert (stored["seen"]["proof_signal"], stored["seen"]["control_request_id"]) == (sign, "cap-9998")

    # Filed with exactly what the mark holds, and no record behind the ids: a lead, as ever.
    said = await _call(
        ex.promote_finding,
        "child",
        item_id=queued["item_id"],
        status="exploited",
        caido_request_id="cap-9999",
        control_request_id="cap-9998",
        proof_signal=sign,
        request="GET /api/loans/17 HTTP/1.1",
        response="HTTP/1.1 200 OK\n\nmember 4211",
        impact="Another member's loans are read.",
        technical_analysis="The loan id is not checked against the member.",
        poc_script_code="curl https://library.example.test/api/loans/17",
        remediation_steps="Check the loan's owner.",
        counterevidence="One answer only.",
        cvss_breakdown={
            "attack_vector": "N", "attack_complexity": "L", "privileges_required": "L",
            "user_interaction": "N", "scope": "U", "confidentiality": "H", "integrity": "N",
            "availability": "N",
        },
        cwe="CWE-639",
    )
    assert said["success"], said
    [stored] = json.loads((run / "exploitation_queue.json").read_text(encoding="utf-8")).values()
    assert stored["status"] == "lead"


@pytest.mark.asyncio
async def test_after_three_turns_only_the_seen_places_own_requests_go_on() -> None:
    seen = (await _queue("child", endpoint="GET /api/loans/{id}", seen=True))["item_id"]
    context = {"agent_id": "child", "parent_id": "root"}
    ctx = ToolContext(context=context, tool_name="exec_command", tool_call_id="c", tool_arguments="{}")
    elsewhere = json.dumps({"cmd": "curl https://library.example.test/api/renewals/3"})
    control = json.dumps({"cmd": "curl https://library.example.test/api/loans/18"})

    for _ in range(3):
        ex.note_turn("child")
        assert _filing_hold("exec_command", ctx, elsewhere) is None
    ex.note_turn("child")

    assert seen in (_filing_hold("exec_command", ctx, elsewhere) or "")
    assert _filing_hold("exec_command", ctx, control) is None
    assert _filing_hold("repeat_request", ctx, json.dumps({"request_id": "cap-0042"})) is None
    assert _filing_hold("write_stdin", ctx, json.dumps({"chars": ""})) is None
    await _lead("child", seen)
    assert _filing_hold("exec_command", ctx, elsewhere) is None


@pytest.mark.asyncio
async def test_an_item_that_names_no_place_holds_no_request() -> None:
    await _queue("child", seen=True)
    for _ in range(9):
        ex.note_turn("child")
    ctx = ToolContext(context={"agent_id": "child"}, tool_name="exec_command", tool_call_id="c", tool_arguments="{}")

    assert _filing_hold("exec_command", ctx, json.dumps({"cmd": "curl /api/renewals"})) is None


@pytest.mark.asyncio
async def test_a_filing_answer_names_what_still_holds_the_agent() -> None:
    queue = _with_filing_hold(ex.queue_finding)

    said = await _call(queue, "child", title="Loan record", guard_evidence="seen", minimal_witness="GET /x", seen=True)

    assert said["unfiled_seen"] == [said["item_id"]]
    assert "unfiled_seen" not in await _call(queue, "sibling", title="t", guard_evidence="g", minimal_witness="m")
