# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A child's model tier comes from the host's cap, survives resume, and never exceeds its
parent's; its run config follows the tier granted, not the tier asked for."""

from __future__ import annotations

import json
import logging
from typing import Any
from unittest.mock import AsyncMock

import pytest
from agents import RunConfig
from agents.tool_context import ToolContext

from strix.core import execution, runner
from strix.core.agents import AgentCoordinator, parse_child_tier
from strix.tools.agents_graph.tools import create_agent


async def _spawn(
    coordinator: AgentCoordinator,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    parent: str,
    **extra: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    built: list[dict[str, Any]] = []
    start = AsyncMock()
    monkeypatch.setattr(execution, "_start_child_runner", start)
    extra.setdefault("run_config_for", _config_for)
    result = await execution.spawn_child_agent(
        coordinator=coordinator,
        factory=lambda **kw: built.append(kw) or object(),
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(workflow_name="run-wide"),
        max_turns=1,
        interactive=False,
        parent_ctx={"agent_id": parent},
        name="specialist",
        task="probe it",
        skills=[],
        parent_history=[],
        **extra,
    )
    if start.await_args is not None:
        result["run_config"] = start.await_args.kwargs["run_config"].workflow_name
    return result, built


def _config_for(tier: str | None) -> RunConfig:
    return RunConfig(workflow_name=f"{tier}-config")


async def _coordinator(tier: str | None) -> AgentCoordinator:
    coordinator = AgentCoordinator(child_tier=tier)
    await coordinator.register("root", "root", None)
    return coordinator


async def test_tiering_off_ignores_a_requested_tier(tmp_path, monkeypatch):
    coordinator = await _coordinator(None)
    result, built = await _spawn(coordinator, tmp_path, monkeypatch, "root", tier="large")
    assert "tier" not in coordinator.metadata[result["agent_id"]]
    assert built == [{"name": "specialist", "skills": []}]
    assert "tier" not in result
    assert result["run_config"] == "run-wide"


async def test_children_default_to_the_host_tier(tmp_path, monkeypatch):
    coordinator = await _coordinator("medium")
    result, built = await _spawn(coordinator, tmp_path, monkeypatch, "root")
    assert coordinator.metadata[result["agent_id"]]["tier"] == "medium"
    assert built[0]["tier"] == "medium"
    assert result["tier"] == "medium"


async def test_a_child_cannot_raise_its_own_tier(tmp_path, monkeypatch, caplog):
    coordinator = await _coordinator("medium")
    with caplog.at_level(logging.WARNING, logger="strix.core.agents"):
        result, built = await _spawn(coordinator, tmp_path, monkeypatch, "root", tier="large")
    assert built[0]["tier"] == "medium"
    assert result["run_config"] == "medium-config"
    assert any("asked for tier large; running at medium" in r.message for r in caplog.records)
    assert result["success"]


async def test_a_runner_without_tier_configs_runs_the_child_run_wide(tmp_path, monkeypatch, caplog):
    coordinator = await _coordinator("medium")
    with caplog.at_level(logging.WARNING, logger="strix.core.execution"):
        result, built = await _spawn(
            coordinator, tmp_path, monkeypatch, "root", run_config_for=None
        )
    assert result["success"]
    assert built == [{"name": "specialist", "skills": []}]
    assert result["run_config"] == "run-wide"
    assert any("has no tier configs" in r.message for r in caplog.records)


async def test_a_resume_without_tier_configs_keeps_the_saved_tier(tmp_path, monkeypatch, caplog):
    coordinator = await _coordinator("large")
    await coordinator.register_specialist(
        "a", "a", "root", task="t", skills=[], class_key=None, tier="medium"
    )
    restored = await _coordinator("medium")
    await restored.restore(json.loads(json.dumps(await coordinator.snapshot())))
    start = AsyncMock()
    monkeypatch.setattr(execution, "_start_child_runner", start)
    with caplog.at_level(logging.WARNING, logger="strix.core.execution"):
        await execution.respawn_subagents(
            coordinator=restored,
            factory=lambda **_: object(),
            agents_db_path=tmp_path / "agents.db",
            sessions_to_close=[],
            run_config=RunConfig(workflow_name="run-wide"),
            max_turns=1,
            interactive=False,
            parent_ctx={},
            root_id="root",
        )
    assert restored.metadata["a"]["tier"] == "medium"
    assert start.await_args.kwargs["run_config"].workflow_name == "run-wide"
    assert any("has no tier configs" in r.message for r in caplog.records)


async def test_a_cheaper_request_is_honoured_and_binds_grandchildren(tmp_path, monkeypatch):
    coordinator = await _coordinator("large")
    child, _ = await _spawn(coordinator, tmp_path, monkeypatch, "root", tier="medium")
    assert child["tier"] == "medium"
    grandchild, built = await _spawn(
        coordinator, tmp_path, monkeypatch, child["agent_id"], tier="large"
    )
    assert grandchild["tier"] == "medium"
    assert built[0]["tier"] == "medium"


def test_an_unknown_host_tier_is_refused():
    with pytest.raises(ValueError, match="STRIX_CHILD_MODEL_TIER"):
        parse_child_tier("xl")
    with pytest.raises(ValueError, match="STRIX_CHILD_MODEL_TIER"):
        AgentCoordinator(child_tier="xl")
    assert parse_child_tier(" Medium ") == "medium"
    assert parse_child_tier("") is None


async def test_the_runner_refuses_a_malformed_tier_cap_before_it_starts(monkeypatch):
    def no_log(*_: Any) -> None:
        raise AssertionError("the scan log opened")

    monkeypatch.setattr(runner, "setup_scan_logging", no_log)
    monkeypatch.setenv("STRIX_CHILD_MODEL_TIER", "xl")
    with pytest.raises(ValueError, match="STRIX_CHILD_MODEL_TIER"):
        await runner.run_strix_scan(scan_config={}, image="unused")


async def _respawned_tiers(
    snapshot: dict[str, Any], tmp_path: Any, monkeypatch: pytest.MonkeyPatch, tier: str | None
) -> dict[str, Any]:
    restored = await _coordinator(tier)
    await restored.restore(snapshot)
    built: dict[str, Any] = {}
    start = AsyncMock()
    monkeypatch.setattr(execution, "_start_child_runner", start)
    await execution.respawn_subagents(
        coordinator=restored,
        factory=lambda **kw: built.setdefault(kw["name"], kw.get("tier")) or object(),
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(workflow_name="run-wide"),
        max_turns=1,
        interactive=False,
        parent_ctx={},
        root_id="root",
        run_config_for=_config_for,
    )
    assert start.await_count == len(built)
    for call in start.await_args_list:
        tier = built[call.kwargs["name"]]
        assert call.kwargs["run_config"].workflow_name == (f"{tier}-config" if tier else "run-wide")
    return dict(built)


async def test_a_respawned_child_keeps_its_tier(tmp_path, monkeypatch):
    coordinator = await _coordinator("large")
    await coordinator.register_specialist(
        "a", "a", "root", task="t", skills=[], class_key=None, tier="medium"
    )
    await coordinator.register_specialist("b", "b", "root", task="t", skills=[], class_key=None)
    snapshot = json.loads(json.dumps(await coordinator.snapshot()))
    assert snapshot["metadata"]["a"]["tier"] == "medium"
    assert await _respawned_tiers(snapshot, tmp_path, monkeypatch, "large") == {
        "a": "medium",
        "b": "large",
    }


async def test_resume_applies_todays_cap_to_a_recorded_tier(tmp_path, monkeypatch):
    coordinator = await _coordinator("large")
    await coordinator.register_specialist(
        "a", "a", "root", task="t", skills=[], class_key=None, tier="large"
    )
    snapshot = json.loads(json.dumps(await coordinator.snapshot()))
    snapshot["metadata"]["a"]["tier"] = "large"
    assert await _respawned_tiers(snapshot, tmp_path, monkeypatch, "medium") == {"a": "medium"}
    snapshot["metadata"]["a"]["tier"] = "huge"
    assert await _respawned_tiers(snapshot, tmp_path, monkeypatch, "large") == {"a": "large"}
    assert await _respawned_tiers(snapshot, tmp_path, monkeypatch, None) == {"a": None}


async def test_create_agent_passes_the_requested_tier():
    seen: dict[str, Any] = {}

    async def spawner(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"success": True, "agent_id": "c1"}

    coordinator = await _coordinator("medium")
    ctx = ToolContext(
        context={"agent_id": "root", "coordinator": coordinator, "spawn_child_agent": spawner},
        tool_name=create_agent.name,
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    args = {"name": "x", "task": "t", "skills": [], "tier": "medium"}
    out = json.loads(await create_agent.on_invoke_tool(ctx, json.dumps(args)))
    assert out["success"] and seen["tier"] == "medium"
    seen.clear()
    bad = await create_agent.on_invoke_tool(ctx, json.dumps({**args, "tier": "huge"}))
    # Which words refuse it depends on whether the runtime has wrapped the tool by now.
    assert not seen and "c1" not in bad


async def test_resuming_with_tiering_off_keeps_the_recorded_grant(tmp_path, monkeypatch):
    coordinator = await _coordinator("large")
    await coordinator.register_specialist(
        "a", "a", "root", task="t", skills=[], class_key=None, tier="medium"
    )
    off = await _coordinator(None)
    await off.restore(json.loads(json.dumps(await coordinator.snapshot())))
    assert await off.restored_tier("a") is None
    snapshot = json.loads(json.dumps(await off.snapshot()))
    assert snapshot["metadata"]["a"]["tier"] == "medium"
    assert await _respawned_tiers(snapshot, tmp_path, monkeypatch, "large") == {"a": "medium"}
