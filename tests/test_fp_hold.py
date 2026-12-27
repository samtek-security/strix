# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The false-positive hold: a lead that repeats an earlier false positive is asked to look again."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.report.state import ReportState, set_global_report_state
from strix.tools.exploitation import tool as exploitation


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

REASONS = ("encoded_output", "waf_block_page")


def _stub_fp_log() -> SimpleNamespace:
    """The engine module's surface the hold uses, without the engine."""

    def stack_fingerprint(tokens: Any) -> tuple[str | None, int]:
        known = {"fw:react", "db:postgres"}
        kept = sorted({t for t in tokens if t in known})
        return ("_".join(kept) or None), len([t for t in tokens if t not in known])

    def read_run_stack(state_dir: Path) -> str | None:
        try:
            return json.loads((state_dir / "stack_fingerprint.json").read_text())["fingerprint"]
        except (OSError, ValueError, KeyError):
            return None

    return SimpleNamespace(
        TECHNIQUES={"xss": ("dom", "reflected", "stored"), "sqli": ("union",)},
        FP_REASONS=REASONS,
        STACK_NAMES={"fw": ("react",), "db": ("postgres",)},
        STACK_FILE="stack_fingerprint.json",
        stack_fingerprint=stack_fingerprint,
        read_run_stack=read_run_stack,
        fp_log_path=lambda run_dir: run_dir.parent / f"{run_dir.name}-fp-log.json",
    )


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    state = ReportState(run_name="test-run")
    state.agent_class_keys["xss-agent"] = "xss"
    set_global_report_state(state)
    run_dir = tmp_path / "runs" / "eng-1"
    state_dir = run_dir / ".state"
    state_dir.mkdir(parents=True)
    monkeypatch.setattr(exploitation, "_queue", {})
    monkeypatch.setattr(exploitation, "_queue_path", state_dir / "exploitation_queue.json")
    monkeypatch.setattr(exploitation, "_fp_log", _stub_fp_log)
    monkeypatch.setattr(exploitation, "_resolve_redact", lambda: None)
    yield SimpleNamespace(state=state, run_dir=run_dir, state_dir=state_dir)
    set_global_report_state(None)


def _keys(run: SimpleNamespace, *keys: dict[str, str]) -> None:
    (run.run_dir.parent / "eng-1-fp-log.json").write_text(json.dumps({"keys": list(keys)}))


def _key(reason: str, technique: str = "reflected", stack: str = "fw:react") -> dict[str, str]:
    return {
        "class_key": "xss",
        "technique": technique,
        "stack_fingerprint": stack,
        "fp_reason": reason,
    }


async def _invoke(tool: Any, args: dict[str, Any], agent_id: str = "xss-agent") -> dict[str, Any]:
    ctx = ToolContext(
        context={"agent_id": agent_id}, tool_name=tool.name, tool_call_id="c", tool_arguments="{}"
    )
    return cast("dict[str, Any]", json.loads(await tool.on_invoke_tool(ctx, json.dumps(args))))


async def _queued(technique: str | None = "reflected") -> str:
    args = {"title": "search box", "guard_evidence": "echoes q", "minimal_witness": "q=<b>"}
    if technique is not None:
        args["technique"] = technique
    out = await _invoke(exploitation.queue_finding, args)
    assert out["success"], out
    return cast("str", out["item_id"])


async def _stack(tokens: list[str]) -> dict[str, Any]:
    return await _invoke(exploitation.record_stack_fingerprint, {"tokens": tokens})


def _lead(item_id: str, **extra: Any) -> dict[str, Any]:
    return {
        "item_id": item_id,
        "status": "lead",
        "reason": "reflected only",
        "cwe": "CWE-79",
        **extra,
    }


@pytest.mark.usefixtures("run")
async def test_queue_finding_keeps_a_listed_technique_and_ignores_any_other_word() -> None:
    item_id = await _queued(" Reflected ")
    assert exploitation._queue[item_id]["technique"] == "reflected"
    for technique, agent in (
        ("union", "xss-agent"),
        ("portal_trick", "xss-agent"),
        ("reflected", "root"),
    ):
        out = await _invoke(
            exploitation.queue_finding,
            {"title": "t", "guard_evidence": "g", "minimal_witness": "w", "technique": technique},
            agent,
        )
        assert out["success"] is True, (technique, agent)
        assert exploitation._queue[out["item_id"]]["technique"] is None, (technique, agent)
    assert len(exploitation._queue) == 4


async def test_a_matching_lead_is_held_until_rebutted(run: SimpleNamespace) -> None:
    _keys(run, _key("waf_block_page"), _key("encoded_output"), _key("encoded_output", "dom"))
    assert (await _stack(["fw:react", "srv:portal.example.invalid"]))["dropped"] == 1
    item_id = await _queued()

    held = await _invoke(exploitation.promote_finding, _lead(item_id))
    assert held["held"] is True and held["retriable"] is True
    assert [k["fp_reason"] for k in held["earlier"]] == ["waf_block_page", "encoded_output"]
    assert (
        exploitation._queue[item_id]["status"] == "queued" and not run.state.vulnerability_reports
    )

    filed = await _invoke(
        exploitation.promote_finding, _lead(item_id, fp_rebuttal="the script ran")
    )
    assert filed["success"] and filed["verdict"] == "lead"
    item = exploitation._queue[item_id]
    assert item["held_for"] == ["encoded_output", "waf_block_page"]
    report = next(r for r in run.state.vulnerability_reports if r["id"] == filed["report_id"])
    assert "the script ran" in report["technical_analysis"]
    assert exploitation.held_repeats() == {"held": 1, "false_positive": 0, "rebutted": 1}


async def test_a_held_lead_resolved_false_positive_records_every_matched_reason(
    run: SimpleNamespace,
) -> None:
    _keys(run, _key("waf_block_page"), _key("encoded_output"))
    await _stack(["fw:react"])
    item_id = await _queued()
    assert (await _invoke(exploitation.promote_finding, _lead(item_id)))["held"]
    plain = await _invoke(
        exploitation.promote_finding,
        {"item_id": item_id, "status": "false_positive", "reason": "block page"},
    )
    assert plain["success"] is False and plain["retriable"] is True
    assert exploitation._queue[item_id]["status"] == "queued"

    out = await _invoke(
        exploitation.promote_finding,
        {
            "item_id": item_id,
            "status": "false_positive",
            "reason": "block page",
            "fp_reason": "waf_block_page",
        },
    )
    assert out["success"] and out["fp_reason"] == "waf_block_page"
    item = exploitation._queue[item_id]
    assert item["status"] == "false_positive" and item["held_for"] == [
        "encoded_output",
        "waf_block_page",
    ]
    on_disk = json.loads(exploitation._queue_path.read_text())[item_id]
    assert on_disk["fp_reason"] == "waf_block_page" and on_disk["technique"] == "reflected"
    assert exploitation.held_repeats() == {"held": 1, "false_positive": 1, "rebutted": 0}


@pytest.mark.parametrize(
    "case", ["other technique", "other stack", "no stack", "no technique", "no key file"]
)
async def test_nothing_is_held_without_a_full_match(run: SimpleNamespace, case: str) -> None:
    if case != "no key file":
        _keys(run, _key("waf_block_page", "dom" if case == "other technique" else "reflected"))
    if case != "no stack":
        await _stack(["db:postgres"] if case == "other stack" else ["fw:react"])
    item_id = await _queued(None if case == "no technique" else "reflected")
    out = await _invoke(exploitation.promote_finding, _lead(item_id))
    assert out["success"] and out["verdict"] == "lead", out
    assert "held_for" not in exploitation._queue[item_id]


async def test_an_exploited_claim_is_never_held(
    run: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _keys(run, _key("waf_block_page"))
    await _stack(["fw:react"])
    item_id = await _queued()
    reached: list[str] = []

    async def promote(_ctx: Any, _item: dict[str, Any], iid: str, **_: Any) -> str:
        reached.append(iid)
        return json.dumps({"success": True, "verdict": "exploited"})

    monkeypatch.setattr(exploitation, "_promote_exploited", promote)
    out = await _invoke(
        exploitation.promote_finding,
        {"item_id": item_id, "status": "exploited", "request": "GET /", "response": "200"},
    )
    assert out["verdict"] == "exploited" and reached == [item_id]


@pytest.mark.usefixtures("run")
async def test_a_structured_false_positive_takes_a_listed_technique_and_needs_a_listed_reason() -> (
    None
):
    item_id = await _queued(None)
    base = {"item_id": item_id, "status": "false_positive", "reason": "encoded"}
    out = await _invoke(exploitation.promote_finding, {**base, "fp_reason": "looked_fine"})
    assert out["success"] is False and out["retriable"] is True
    assert exploitation._queue[item_id]["status"] == "queued"
    out = await _invoke(
        exploitation.promote_finding, {**base, "fp_reason": "encoded_output", "technique": "dom"}
    )
    assert out["success"]
    assert exploitation._queue[item_id]["technique"] == "dom"


@pytest.mark.usefixtures("run")
@pytest.mark.parametrize("given", [{}, {"technique": "union"}])
async def test_a_verdict_without_a_listed_technique_counts_but_is_not_kept(
    given: dict[str, str],
) -> None:
    await _stack(["fw:react"])
    item_id = await _queued(None)
    args = {"item_id": item_id, "status": "false_positive", "reason": "r"}
    out = await _invoke(
        exploitation.promote_finding, {**args, "fp_reason": "encoded_output", **given}
    )
    assert out["success"] is True and out["kept_for_later_runs"] is False
    item = exploitation._queue[item_id]
    assert (item["status"], item["technique"]) == ("false_positive", None)


@pytest.mark.usefixtures("run")
async def test_a_queued_technique_is_not_replaced() -> None:
    item_id = await _queued("reflected")
    out = await _invoke(
        exploitation.promote_finding,
        {
            "item_id": item_id,
            "status": "false_positive",
            "reason": "r",
            "fp_reason": "encoded_output",
            "technique": "dom",
        },
    )
    assert out["success"] is True and exploitation._queue[item_id]["technique"] == "reflected"


@pytest.mark.usefixtures("run")
@pytest.mark.parametrize("failure", ["unset path", "failed write"])
async def test_a_structured_verdict_that_is_not_saved_leaves_the_item_queued(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    item_id = await _queued()
    before = dict(exploitation._queue[item_id])
    on_disk = exploitation._queue_path.read_text()
    if failure == "unset path":
        monkeypatch.setattr(exploitation, "_queue_path", None)
    else:
        monkeypatch.setattr(exploitation, "_persist", lambda: False)
    out = await _invoke(
        exploitation.promote_finding,
        {
            "item_id": item_id,
            "status": "false_positive",
            "reason": "r",
            "fp_reason": "encoded_output",
        },
    )
    assert out["success"] is False and out["retriable"] is True
    assert exploitation._queue[item_id] == before
    if failure == "failed write":
        assert exploitation._queue_path.read_text() == on_disk


@pytest.mark.usefixtures("run")
async def test_a_plain_false_positive_is_unchanged() -> None:
    item_id = await _queued()
    out = await _invoke(
        exploitation.promote_finding,
        {"item_id": item_id, "status": "false_positive", "reason": "r"},
    )
    assert out == {"success": True, "verdict": "false_positive", "pending": 0}
    assert "fp_reason" not in exploitation._queue[item_id]


async def test_record_stack_fingerprint_keeps_only_known_tokens(run: SimpleNamespace) -> None:
    out = await _stack(["db:postgres", "fw:react", "srv:portal.example.invalid", "fw:react"])
    assert out == {"success": True, "stack_fingerprint": "db:postgres_fw:react", "dropped": 1}
    assert json.loads((run.state_dir / "stack_fingerprint.json").read_text()) == {
        "fingerprint": "db:postgres_fw:react"
    }
    assert (await _stack(["srv:portal.example.invalid"]))["success"] is False


async def test_standalone_strix_takes_no_technique_and_holds_nothing(
    run: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _keys(run, _key("waf_block_page"))
    await _stack(["fw:react"])
    item_id = await _queued()
    monkeypatch.setattr(exploitation, "_fp_log", lambda: None)
    out = await _invoke(
        exploitation.queue_finding,
        {"title": "t", "guard_evidence": "g", "minimal_witness": "w", "technique": "reflected"},
    )
    assert out["success"] is True and exploitation._queue[out["item_id"]]["technique"] is None
    assert (await _stack(["fw:react"]))["success"] is False
    assert (await _invoke(exploitation.promote_finding, _lead(item_id)))["verdict"] == "lead"


@pytest.mark.usefixtures("run")
async def test_a_structured_false_positive_says_whether_later_runs_keep_it() -> None:
    async def resolve(item_id: str, **extra: Any) -> dict[str, Any]:
        args = {"item_id": item_id, "status": "false_positive", "reason": "r"}
        return await _invoke(exploitation.promote_finding, {**args, **extra})

    no_stack = await _queued()
    assert (await resolve(no_stack, fp_reason="encoded_output"))["kept_for_later_runs"] is False

    await _stack(["fw:react"])
    kept = await _queued()
    assert (await resolve(kept, fp_reason="encoded_output"))["kept_for_later_runs"] is True

    root = await _invoke(
        exploitation.queue_finding,
        {"title": "t", "guard_evidence": "g", "minimal_witness": "w"},
        "root",
    )
    out = await resolve(root["item_id"], fp_reason="encoded_output")
    assert out["success"] and out["kept_for_later_runs"] is False


async def test_a_lead_matches_only_on_its_queued_technique(run: SimpleNamespace) -> None:
    _keys(run, _key("waf_block_page"))
    await _stack(["fw:react"])
    item_id = await _queued(None)
    out = await _invoke(exploitation.promote_finding, _lead(item_id, technique="reflected"))
    assert out["success"] and out["verdict"] == "lead", out
    assert "held_for" not in exploitation._queue[item_id]
