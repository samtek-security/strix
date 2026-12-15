# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A spawned agent's usage carries the class and tier the host spawned it for, a grandchild
with no class of its own carries its parent's, and a bound class never moves."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any

import pytest
from agents import RunConfig
from agents.usage import Usage

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.tiers import TIER_MODELS_KEY
from strix.report.state import ReportState, set_global_report_state
from strix.report.usage import LLMUsageLedger


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


def _usage() -> Usage:
    return Usage(requests=1, input_tokens=100, output_tokens=10, total_tokens=110)


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="test-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


async def _start(
    coordinator: AgentCoordinator,
    child_id: str,
    parent_id: str,
    tmp_path: Any,
    live: dict[str, bool] | None = None,
):
    await execution._start_child_runner(
        parent_ctx={
            "agent_id": parent_id,
            TIER_MODELS_KEY: {"medium": True, "large": True} if live is None else live,
        },
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=False,
        child_agent=object(),
        child_id=child_id,
        name=child_id,
        parent_id=parent_id,
        task="t",
        skills=[],
        initial_input=[],
    )


async def test_children_and_grandchildren_book_usage_under_their_class(
    report_state, tmp_path, monkeypatch
):
    async def loop(**_kwargs: Any) -> None:
        await asyncio.sleep(0)

    monkeypatch.setattr(execution, "run_agent_loop", loop)
    monkeypatch.setattr(execution, "open_agent_session", lambda *_a: object())
    coordinator = AgentCoordinator(child_tier="large")
    await coordinator.register("root", "root", None)
    await coordinator.register_specialist(
        "sqli", "sqli", "root", task="t", skills=[], class_key="sqli", tier="medium"
    )
    await coordinator.register_specialist("grand", "g", "sqli", task="t", skills=[], class_key=None)
    await coordinator.register_specialist("plain", "p", "root", task="t", skills=[], class_key=None)
    for child, parent in (("sqli", "root"), ("grand", "sqli"), ("plain", "root")):
        await _start(coordinator, child, parent, tmp_path)
    for agent_id in ("root", "sqli", "grand", "plain"):
        report_state.record_sdk_usage(agent_id=agent_id, usage=_usage(), model="vertex_ai/m")

    agents = {a["agent_id"]: a for a in report_state.get_total_llm_usage()["agents"]}
    assert (agents["sqli"]["class_key"], agents["sqli"]["tier"]) == ("sqli", "medium")
    assert (agents["grand"]["class_key"], agents["grand"]["tier"]) == ("sqli", "medium")
    assert "class_key" not in agents["plain"] and agents["plain"]["tier"] == "large"
    assert "class_key" not in agents["root"] and "tier" not in agents["root"]
    assert report_state.agent_class_keys == {"sqli": "sqli", "grand": "sqli"}


def test_a_bound_class_is_never_rebound(caplog):
    ledger = LLMUsageLedger()
    ledger.bind_agent("a", class_key="xss", tier="medium")
    ledger.record(agent_id="a", usage=_usage(), model="vertex_ai/m")
    with caplog.at_level(logging.WARNING, logger="strix.report.usage"):
        ledger.bind_agent("a", class_key="sqli", tier="large")
    (row,) = ledger.to_record()["agents"]
    assert (row["class_key"], row["tier"]) == ("xss", "large")
    assert any("ignoring class sqli" in r.getMessage() for r in caplog.records)


def test_identity_survives_a_resume():
    ledger = LLMUsageLedger()
    ledger.bind_agent("a", class_key="xss", tier="medium")
    ledger.record(agent_id="a", usage=_usage(), model="vertex_ai/m")
    restored = LLMUsageLedger()
    restored.hydrate(ledger.to_record())
    restored.bind_agent("a", class_key="sqli", tier="medium")
    (row,) = restored.to_record()["agents"]
    assert (row["class_key"], row["tier"]) == ("xss", "medium")
    restored.bind_agent("a", class_key=None, tier=None)
    (row,) = restored.to_record()["agents"]
    assert row["class_key"] == "xss" and "tier" not in row


def test_an_untagged_agent_records_as_before():
    ledger = LLMUsageLedger()
    ledger.record(agent_id="a", usage=_usage(), agent_name="n", model="vertex_ai/m")
    (row,) = ledger.to_record()["agents"]
    assert "class_key" not in row and "tier" not in row


async def test_a_resume_with_tiering_off_books_no_tier(report_state, tmp_path, monkeypatch):
    async def loop(**_kwargs: Any) -> None:
        await asyncio.sleep(0)

    monkeypatch.setattr(execution, "run_agent_loop", loop)
    monkeypatch.setattr(execution, "open_agent_session", lambda *_a: object())
    tiered = AgentCoordinator(child_tier="large")
    await tiered.register("root", "root", None)
    await tiered.register_specialist(
        "c", "c", "root", task="t", skills=[], class_key="xss", tier="medium"
    )
    off = AgentCoordinator()
    await off.restore(json.loads(json.dumps(await tiered.snapshot())))
    assert await off.restored_tier("c") is None
    assert off.metadata["c"]["tier"] == "medium"
    await _start(off, "c", "root", tmp_path)
    report_state.record_sdk_usage(agent_id="c", usage=_usage(), model="vertex_ai/m")
    (row,) = report_state.get_total_llm_usage()["agents"]
    assert row["class_key"] == "xss" and "tier" not in row


async def test_a_child_whose_granted_tier_fell_back_books_no_tier(
    report_state, tmp_path, monkeypatch
):
    async def loop(**_kwargs: Any) -> None:
        await asyncio.sleep(0)

    monkeypatch.setattr(execution, "run_agent_loop", loop)
    monkeypatch.setattr(execution, "open_agent_session", lambda *_a: object())
    coordinator = AgentCoordinator(child_tier="large")
    await coordinator.register("root", "root", None)
    for child, tier in (("fell-back", "medium"), ("on-tier", "large")):
        await coordinator.register_specialist(
            child, child, "root", task="t", skills=[], class_key="xss", tier=tier
        )
        await _start(coordinator, child, "root", tmp_path, live={"medium": False, "large": True})
        report_state.record_sdk_usage(agent_id=child, usage=_usage(), model="vertex_ai/m")

    rows = {r["agent_id"]: r for r in report_state.get_total_llm_usage()["agents"]}
    assert rows["fell-back"]["class_key"] == "xss" and "tier" not in rows["fell-back"]
    assert rows["on-tier"]["tier"] == "large"


async def test_a_child_that_loses_its_start_to_a_stop_relabels_nothing(
    report_state, tmp_path, monkeypatch
):
    monkeypatch.setattr(execution, "open_agent_session", lambda *_a: object())
    coordinator = AgentCoordinator(child_tier="large")
    await coordinator.register("root", "root", None)
    await coordinator.register_specialist(
        "c", "c", "root", task="t", skills=[], class_key="xss", tier="medium"
    )

    async def refused(*_a: Any, **_k: Any) -> bool:
        return False

    monkeypatch.setattr(coordinator, "attach_runtime", refused)
    report_state.record_sdk_usage(agent_id="c", usage=_usage(), model="vertex_ai/m")
    await _start(coordinator, "c", "root", tmp_path)
    (row,) = report_state.get_total_llm_usage()["agents"]
    assert "class_key" not in row and "tier" not in row
    assert report_state.agent_class_keys == {"c": "xss"}
