"""The host's finish check and stop limit reach every agent's run context through run_recon_scan."""

from __future__ import annotations

import importlib
import json
from typing import Any

import pytest

from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.tools.agents_graph.tools import FINISH_PRECHECK_KEY, STOP_DESCENDANTS_ONLY_KEY


_scaffold = importlib.import_module("tests.test_runner_root_prompt")


async def _root_context(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, **kwargs: Any
) -> dict[str, Any]:
    captured = _scaffold._patch_engine_scaffold(monkeypatch, tmp_path, {})
    monkeypatch.setattr(runner, "configure_sdk_api_route", lambda _model, _settings: None)

    async def stop_at_loop(*_args: Any, **loop_kwargs: Any) -> None:
        captured["context"] = loop_kwargs.get("context")
        raise _scaffold._make_rate_limit_error()

    monkeypatch.setattr(runner, "run_agent_loop", stop_at_loop)
    await runner.run_recon_scan(
        scan_config={
            "targets": [],
            "scan_mode": "deep",
            "run_rules": "Stay in scope.",
            "barred_skills": {},
        },
        scan_id="scan-precheck",
        image="img",
        coordinator=AgentCoordinator(),
        model="vertex_ai/run-wide",
        **kwargs,
    )
    context: dict[str, Any] = captured["context"]
    return context


@pytest.mark.asyncio
async def test_the_runner_puts_the_finish_check_on_the_run_context(monkeypatch, tmp_path):
    async def precheck(_agent_id: str) -> str | None:
        return None

    context = await _root_context(
        monkeypatch, tmp_path, finish_precheck=precheck, stop_descendants_only=True
    )
    assert context[FINISH_PRECHECK_KEY] is precheck
    assert context[STOP_DESCENDANTS_ONLY_KEY] is True


@pytest.mark.asyncio
async def test_without_a_finish_check_the_context_holds_none(monkeypatch, tmp_path):
    context = await _root_context(monkeypatch, tmp_path)
    assert context[FINISH_PRECHECK_KEY] is None
    assert context[STOP_DESCENDANTS_ONLY_KEY] is False


@pytest.mark.asyncio
async def test_the_run_context_says_whether_the_scan_was_resumed(monkeypatch, tmp_path):
    first = tmp_path / "first"
    first.mkdir()
    assert (await _root_context(monkeypatch, first))["resumed"] is False
    snapshot = {
        "statuses": {"root": "running"},
        "parent_of": {"root": None},
        "names": {"root": "Root Agent"},
        "metadata": {"root": {"task": "t", "skills": []}},
    }
    (tmp_path / "agents.json").write_text(json.dumps(snapshot), encoding="utf-8")
    (tmp_path / "agents.db").touch()
    assert (await _root_context(monkeypatch, tmp_path))["resumed"] is True
