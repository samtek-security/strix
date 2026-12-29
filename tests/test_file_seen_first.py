"""An agent that has seen an effect files it before it starts anything else.

The application here is made up: a library's loan system.
"""

from __future__ import annotations

import dataclasses
import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from strix.agents.factory import _filing_hold, _with_filing_hold
from strix.core.agents import AgentCoordinator
from strix.core.hooks import ReportUsageHooks
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import agent_finish, create_agent
from strix.tools.exploitation import tool as ex
from strix.tools.finish.tool import _open_work
from strix.tools.proxy.tools import repeat_request, websocket_probe
from strix.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_RECORDED = "gw-ab-" + "0" * 32
_CONTROL = "gw-ab-" + "1" * 32
_BROKEN = "gw-ab-" + "2" * 32
_UNKNOWN = "gw-ab-" + "9" * 32


@pytest.fixture(autouse=True)
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")

    async def capture(_ctx: Any, request_id: str) -> tuple[str | None, str | None, bool | None]:
        if request_id in (_RECORDED, _CONTROL):
            return ("a" * 64, None, True)
        return ("b" * 64, None, False) if request_id == _BROKEN else (None, None, None)

    monkeypatch.setattr(ex, "_fetch_capture_integrity", capture)
    # What holds is tested here; how often one reason may hold, in test_bounded_refusals.py.
    monkeypatch.setattr("strix.core.holds.may_hold", lambda *_a, **_k: True)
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
        ex.promote_finding,
        agent,
        item_id=item_id,
        status="lead",
        reason="One answer only.",
        cwe="CWE-639",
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
async def test_only_a_verified_exchange_id_is_stored(run: Path) -> None:
    for cited in (_RECORDED, _UNKNOWN, _BROKEN, "member 4211, card 9"):
        await _queue("child", seen_exchange_id=cited)

    stored = (run / "exploitation_queue.json").read_text(encoding="utf-8")
    assert [
        (m["seen"]["exchange_id"], m["seen"]["recorded"]) for m in json.loads(stored).values()
    ] == [
        (_RECORDED, True),
        ("", False),
        ("", False),
        ("", False),
    ]
    assert "member 4211" not in stored


@pytest.mark.asyncio
async def test_the_item_holds_while_its_exchange_is_still_being_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    held_meanwhile: list[list[str]] = []

    async def slow(_ctx: Any, _request_id: str) -> tuple[str | None, str | None, bool | None]:
        held_meanwhile.append(ex.unfiled_seen("child"))
        return (None, None, None)

    monkeypatch.setattr(ex, "_fetch_capture_integrity", slow)
    item_id = (await _queue("child", seen_exchange_id=_RECORDED))["item_id"]

    assert held_meanwhile == [[item_id]]


@pytest.mark.asyncio
async def test_a_bad_sign_is_refused_and_a_failed_save_keeps_the_hold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad = await _queue("child", seen=True, seen_proof_signal={"password": "hunter2"})
    assert not bad["success"]
    assert ex.unfiled_seen() == []
    monkeypatch.setattr(ex, "_persist", lambda: False)

    for unsaved in (
        await _queue("child", seen=True),
        await _queue("child", seen_exchange_id=_RECORDED),
    ):
        assert not unsaved["success"]
        assert unsaved["retriable"]
        assert unsaved["item_id"] in ex.unfiled_seen("child")


@pytest.mark.asyncio
async def test_the_answer_says_which_ids_were_not_kept(run: Path) -> None:
    said = await _queue("child", seen_exchange_id=_BROKEN, seen_control_request_id="x" * 500)

    assert "seen_exchange_id, seen_control_request_id" in said["note"]
    [stored] = json.loads((run / "exploitation_queue.json").read_text(encoding="utf-8")).values()
    assert stored["seen"]["integrity_failed"]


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
        seen_exchange_id=_RECORDED,
        seen_proof_signal=sign,
        seen_control_request_id=_CONTROL,
    )

    [stored] = json.loads((run / "exploitation_queue.json").read_text(encoding="utf-8")).values()
    assert stored["status"] == "queued"
    assert (stored["seen"]["proof_signal"], stored["seen"]["control_request_id"]) == (
        sign,
        _CONTROL,
    )

    # Filed with exactly what the mark holds, and no record behind the ids: a lead, as ever.
    said = await _call(
        ex.promote_finding,
        "child",
        item_id=queued["item_id"],
        status="exploited",
        caido_request_id=_UNKNOWN,
        control_request_id=_UNKNOWN,
        proof_signal=sign,
        request="GET /api/loans/17 HTTP/1.1",
        response="HTTP/1.1 200 OK\n\nmember 4211",
        impact="Another member's loans are read.",
        technical_analysis="The loan id is not checked against the member.",
        poc_script_code="curl https://library.example.test/api/loans/17",
        remediation_steps="Check the loan's owner.",
        counterevidence="One answer only.",
        cvss_breakdown={
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "L",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "N",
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
    ctx = ToolContext(
        context=context, tool_name="exec_command", tool_call_id="c", tool_arguments="{}"
    )
    elsewhere = json.dumps({"cmd": "curl https://library.example.test/api/renewals/3"})
    control = json.dumps({"cmd": "curl https://library.example.test/api/loans/18"})

    for _ in range(3):
        ex.note_turn("child")
        assert _filing_hold("exec_command", ctx, elsewhere) is None
    ex.note_turn("child")

    assert seen in (_filing_hold("exec_command", ctx, elsewhere) or "")
    assert _filing_hold("exec_command", ctx, control) is None
    # A replay has to name the held place; local reading and a key press are free.
    loans = "https://library.example.test/api/loans/18"
    for blocked in (
        ("repeat_request", {"request_id": _RECORDED}),
        ("repeat_request", {"request_id": "7", "modifications": "no object"}),
        ("repeat_request", {"request_id": "7", "modifications": {"url": "/api/renewals/3"}}),
        ("websocket_probe", {"url": "wss://library.example.test/feed"}),
        ("write_stdin", {"chars": "curl https://library.example.test/api/renewals\n"}),
        ("exec_command", {"cmd": "curl https://library.example.test/api/loans-archive"}),
        ("exec_command", {"cmd": "curl https://library.example.test/x/api/loans/18"}),
        ("exec_command", {"cmd": f"curl {loans} https://library.example.test/api/renewals"}),
        (
            "exec_command",
            {
                "cmd": "cd /w && timeout 5 curl "
                "https://library.example.test/api/renewals -d /api/loans/1"
            },
        ),
        ("exec_command", {"cmd": "python3 probe.py https://library.example.test/api/renewals"}),
    ):
        assert _filing_hold(blocked[0], ctx, json.dumps(blocked[1])) is not None, blocked
    for free in (
        ("repeat_request", {"request_id": "7", "modifications": {"url": loans}}),
        ("write_stdin", {"chars": ""}),
        ("write_stdin", {"chars": "\x03"}),
        ("exec_command", {"cmd": "ls -la"}),
        ("exec_command", {"cmd": "grep curl notes.txt"}),
        ("exec_command", {"cmd": "cat https-notes.md | head"}),
    ):
        assert _filing_hold(free[0], ctx, json.dumps(free[1])) is None, free
    await _lead("child", seen)
    assert _filing_hold("exec_command", ctx, elsewhere) is None


@pytest.mark.asyncio
async def test_an_item_that_names_no_place_holds_no_request() -> None:
    await _queue("child", seen=True)
    for _ in range(9):
        ex.note_turn("child")
    ctx = ToolContext(
        context={"agent_id": "child"},
        tool_name="exec_command",
        tool_call_id="c",
        tool_arguments="{}",
    )

    assert _filing_hold("exec_command", ctx, json.dumps({"cmd": "curl /api/renewals"})) is None


@pytest.mark.asyncio
async def test_a_filing_answer_names_what_still_holds_the_agent() -> None:
    queue = _with_filing_hold(ex.queue_finding)

    said = await _call(
        queue,
        "child",
        title="Loan record",
        guard_evidence="seen",
        minimal_witness="GET /x",
        seen=True,
    )

    assert said["unfiled_seen"] == [said["item_id"]]
    assert "unfiled_seen" not in await _call(
        queue, "sibling", title="t", guard_evidence="g", minimal_witness="m"
    )


@pytest.mark.asyncio
async def test_the_runs_own_hook_counts_turns_and_they_outlive_a_reload(run: Path) -> None:
    await _queue("child", endpoint="https://[", seen=True)
    await _queue("child", endpoint="/api/loans/17", seen=True)
    hooks = ReportUsageHooks(model="m")
    context = SimpleNamespace(context={"agent_id": "child"})
    reply = SimpleNamespace(usage=None)

    await hooks.on_llm_end(context, SimpleNamespace(name="a"), reply)
    ex.hydrate_queue_from_disk(run)

    assert [item["seen"]["turns"] for item in ex._queue.values()] == [1, 1]


@pytest.mark.asyncio
async def test_the_wrapped_tools_themselves_refuse_and_the_hold_outlives_a_reload(
    run: Path,
) -> None:
    seen = (await _queue("child", endpoint="/api/loans/17", seen=True))["item_id"]
    for _ in range(4):
        ex.note_turn("child")
    ex.hydrate_queue_from_disk(run)
    assert ex.unfiled_seen("child") == [seen]

    replay = await _call(_with_filing_hold(repeat_request), "child", request_id="7")
    probe = await _call(
        _with_filing_hold(websocket_probe), "child", url="wss://library.example.test/feed"
    )

    for refused in (replay, probe):
        assert seen in refused["error"]


@pytest.mark.asyncio
async def test_every_filing_tools_answer_names_what_holds() -> None:
    seen = (await _queue("child", seen=True))["item_id"]

    async def answered(_ctx: Any, _raw: str) -> str:
        return json.dumps({"success": True, "check": {"ok": False}})

    for tool in (ex.promote_finding, create_vulnerability_report):
        stub = dataclasses.replace(tool, on_invoke_tool=answered)
        said = await _call(_with_filing_hold(stub), "child")
        assert said == {"success": True, "check": {"ok": False}, "unfiled_seen": [seen]}


@pytest.mark.asyncio
async def test_the_hold_ends_only_at_the_wind_down_and_never_stops_a_validator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = (await _queue("child", seen=True))["item_id"]
    validator = await _call(create_agent, "child", name="Check", task="Check it.", validates=seen)
    assert "File what you have seen first" not in validator.get("error", "")

    monkeypatch.setattr("strix.core.pacing.scan_progress", lambda _inner: {"spend": 0.5})
    assert not (await _queue("child"))["success"]


@pytest.mark.parametrize("failing", [1, 2])
@pytest.mark.asyncio
async def test_each_write_failing_alone_is_answered_as_the_disk_stands(
    run: Path, monkeypatch: pytest.MonkeyPatch, failing: int
) -> None:
    persist, writes = ex._persist, []

    def flaky() -> bool:
        writes.append(1)
        return False if len(writes) == failing else persist()

    monkeypatch.setattr(ex, "_persist", flaky)
    said = await _queue("child", seen_exchange_id=_RECORDED)

    path = run / "exploitation_queue.json"
    stored = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    # Success only when the second write put the item and its mark on disk.
    assert said["success"] == (failing == 1)
    assert stored.get(said["item_id"], {}).get("seen", {}).get("exchange_id", "") == (
        _RECORDED if failing == 1 else ""
    )
    assert ex.unfiled_seen("child") == [said["item_id"]]
