# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A granted tier runs its child on the host's model for that tier; a tier the host names no
usable model for runs on the run-wide model and logs why."""

from __future__ import annotations

import asyncio
import importlib
import logging
import types
from typing import Any

import pytest
from agents import ModelSettings, RunConfig
from agents.usage import Usage

import strix.config.models as config_models
from strix.agents import factory
from strix.core import execution, hooks, runner, tiers
from strix.core.agents import TIERS, AgentCoordinator
from strix.core.tiers import TierModel, resolve_tier_runs


_scaffold = importlib.import_module("tests.test_runner_root_prompt")

FALLBACK = "falls back to the run-wide model"


def _settings() -> Any:
    return types.SimpleNamespace(llm=types.SimpleNamespace(reasoning_effort="high", api_type=None))


@pytest.fixture(autouse=True)
def _capabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        config_models, "uses_chat_completions_tool_schema", lambda m, _s: "chat" in m
    )
    monkeypatch.setattr(config_models, "supports_strict_tool_schemas", lambda m: "lax" not in m)
    monkeypatch.setattr(config_models, "model_supports_images", lambda m: "blind" not in m)


def _resolve(cap: str | None, models: dict[str, TierModel] | None) -> dict[str, Any]:
    efforts: list[tuple[str, str | None]] = []

    def settings_for(model: str, effort: str | None) -> ModelSettings:
        efforts.append((model, effort))
        return ModelSettings(metadata={"model": model, "effort": effort or "run-wide"})

    runs = resolve_tier_runs(
        cap,
        models.get if models is not None else None,
        tiers=TIERS,
        run_model="vertex_ai/run-wide",
        run_config=RunConfig(model="vertex_ai/run-wide", workflow_name="scan"),
        settings=_settings(),
        settings_for=settings_for,
    )
    return {"runs": runs, "efforts": efforts}


def _fallbacks(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if FALLBACK in r.getMessage()]


def test_tiering_off_resolves_nothing(caplog):
    with caplog.at_level(logging.INFO, logger="strix.core.tiers"):
        out = _resolve(None, {"medium": TierModel("vertex_ai/m")})
    assert out["runs"] == {}
    assert caplog.records == []


def test_a_configured_tier_runs_on_its_model_with_its_effort(caplog):
    models = {
        "medium": TierModel("vertex_ai/medium-chat-blind", reasoning_effort=" Low "),
        "large": TierModel("vertex_ai/large"),
    }
    with caplog.at_level(logging.INFO, logger="strix.core.tiers"):
        out = _resolve("large", models)
    assert _fallbacks(caplog) == []
    medium, large = out["runs"]["medium"], out["runs"]["large"]
    assert medium.model == "vertex_ai/medium-chat-blind"
    assert medium.run_config.model == "vertex_ai/medium-chat-blind"
    assert medium.run_config.workflow_name == "scan"
    assert medium.run_config.model_settings is medium.model_settings
    assert medium.model_settings.metadata == {
        "model": "vertex_ai/medium-chat-blind",
        "effort": "low",
    }
    assert (medium.chat_completions_tools, medium.strict_tool_schemas, medium.supports_images) == (
        True,
        True,
        False,
    )
    assert large.model_settings.metadata["effort"] == "run-wide"
    assert out["efforts"] == [("vertex_ai/medium-chat-blind", "low"), ("vertex_ai/large", None)]


def test_a_medium_cap_resolves_only_the_medium_tier():
    out = _resolve(
        "medium", {"medium": TierModel("vertex_ai/m"), "large": TierModel("vertex_ai/l")}
    )
    assert list(out["runs"]) == ["medium"]


@pytest.mark.parametrize("models", [None, {}, {"medium": TierModel("  ")}])
def test_a_tier_with_no_model_falls_back_loudly(caplog, models):
    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        out = _resolve("medium", models)
    assert out["runs"] == {"medium": None}
    assert _fallbacks(caplog) == [
        "Child tier medium falls back to the run-wide model vertex_ai/run-wide: "
        "the host names no model for it"
    ]
    assert out["efforts"] == []


def test_a_natively_served_tier_on_another_api_route_falls_back(caplog, monkeypatch):
    monkeypatch.setattr(
        config_models,
        "resolve_api_type",
        lambda model, _s: "responses" if model.startswith("openai/") else "chat_completions",
    )
    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        out = _resolve("medium", {"medium": TierModel("openai/gpt-medium")})
    assert out["runs"] == {"medium": None}
    assert "needs the responses API route" in _fallbacks(caplog)[0]


def test_a_natively_served_tier_on_the_same_route_runs(caplog, monkeypatch):
    monkeypatch.setattr(config_models, "resolve_api_type", lambda _m, _s: "chat_completions")
    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        out = _resolve("medium", {"medium": TierModel("openai/local-medium")})
    assert out["runs"]["medium"].model == "openai/local-medium"
    assert _fallbacks(caplog) == []


def test_an_unknown_reasoning_effort_is_refused():
    with pytest.raises(ValueError, match="reasoning effort"):
        TierModel("vertex_ai/m", reasoning_effort="extreme")


def _run(model: str) -> tiers.TierRun:
    settings = ModelSettings(metadata={"for": model})
    return tiers.TierRun(
        model=model,
        model_settings=settings,
        run_config=RunConfig(model=model, model_settings=settings),
        chat_completions_tools=False,
        strict_tool_schemas=True,
        supports_images=True,
    )


def test_the_child_factory_builds_a_tiered_child_on_its_model():
    build = factory.make_child_factory(
        tier_runs={"medium": _run("vertex_ai/medium"), "large": None}
    )
    medium = build(name="c", skills=[], tier="medium")
    assert medium.model == "vertex_ai/medium"
    assert medium.model_settings.metadata == {"for": "vertex_ai/medium"}
    default = factory.build_strix_agent(name="c", is_root=False).model_settings
    for agent in (build(name="c", skills=[]), build(name="c", skills=[], tier="large")):
        assert agent.model is None
        assert agent.model_settings == default


def test_build_strix_agent_leaves_the_model_to_the_run_config_by_default():
    agent = factory.build_strix_agent(name="root", is_root=True)
    assert agent.model is None


class _Ledger:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def record_sdk_usage(self, **kwargs: Any) -> None:
        self.rows.append(kwargs)


async def test_usage_is_booked_against_the_model_the_agent_ran_on(monkeypatch):
    ledger = _Ledger()
    monkeypatch.setattr(hooks, "get_global_report_state", lambda: ledger)
    report = hooks.ReportUsageHooks(model="vertex_ai/run-wide")
    usage = Usage(requests=1, input_tokens=10, output_tokens=2, total_tokens=12)
    context = types.SimpleNamespace(context={"agent_id": "c1", "parent_id": "root"})
    response = types.SimpleNamespace(usage=usage)
    await report.on_llm_end(context, types.SimpleNamespace(name="c", model="vertex_ai/m"), response)
    await report.on_llm_end(context, types.SimpleNamespace(name="r", model=None), response)
    report.record_discarded_usage(
        "c1", "c", usage, agent=types.SimpleNamespace(model="vertex_ai/m")
    )
    report.record_discarded_usage("c1", "c", usage)
    assert [row["model"] for row in ledger.rows] == [
        "vertex_ai/m",
        "vertex_ai/run-wide",
        "vertex_ai/m",
        "vertex_ai/run-wide",
    ]


async def _scan_with_cap(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    tier_models: Any,
    coordinator: AgentCoordinator | None = None,
) -> dict[str, Any]:
    captured = _scaffold._patch_engine_scaffold(monkeypatch, tmp_path, {})
    monkeypatch.setattr(runner, "configure_sdk_api_route", lambda _model, _settings: None)
    built: dict[str, Any] = {}

    def child_factory(**kwargs: Any) -> Any:
        built.update(kwargs)
        return lambda **_k: object()

    monkeypatch.setattr(runner, "make_child_factory", child_factory)
    spawned: dict[str, Any] = {}

    async def start_child_agent(**kwargs: Any) -> dict[str, Any]:
        spawned.update(kwargs)
        return {"success": True}

    monkeypatch.setattr(runner, "start_child_agent", start_child_agent)

    async def stop_at_loop(*_args: Any, **kwargs: Any) -> None:
        captured["context"] = kwargs.get("context")
        captured["run_config"] = kwargs.get("run_config")
        raise _scaffold._make_rate_limit_error()

    monkeypatch.setattr(runner, "run_agent_loop", stop_at_loop)
    monkeypatch.setenv("STRIX_CHILD_MODEL_TIER", "medium")
    await runner.run_recon_scan(
        scan_config={
            "targets": [],
            "scan_mode": "deep",
            "run_rules": "Stay in scope.",
            "barred_skills": {},
        },
        scan_id="scan-tier",
        image="img",
        coordinator=coordinator or AgentCoordinator(),
        tier_models=tier_models,
        model="vertex_ai/run-wide",
    )
    await captured["context"]["spawn_child_agent"](name="c", task="t", skills=[], parent_ctx={})
    return {
        "built": built,
        "spawned": spawned,
        "root_config": captured["run_config"],
        "context": captured["context"],
    }


async def test_the_runner_hands_children_their_tier_config(monkeypatch, tmp_path):
    out = await _scan_with_cap(monkeypatch, tmp_path, {"medium": TierModel("vertex_ai/m")}.get)
    run = out["built"]["tier_runs"]["medium"]
    assert run.model == "vertex_ai/m"
    config_for = out["spawned"]["run_config_for"]
    assert config_for("medium") is run.run_config
    assert config_for("medium").model == "vertex_ai/m"
    assert config_for(None) is out["root_config"]
    assert out["root_config"].model == "vertex_ai/run-wide"
    assert out["context"][tiers.TIER_MODELS_KEY] == {"medium": True}


async def test_the_runner_runs_an_unconfigured_tier_run_wide(monkeypatch, tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        out = await _scan_with_cap(monkeypatch, tmp_path, None)
    assert out["built"]["tier_runs"] == {"medium": None}
    assert out["spawned"]["run_config_for"]("medium") is out["root_config"]
    assert len(_fallbacks(caplog)) == 1
    assert out["context"][tiers.TIER_MODELS_KEY] == {"medium": False}


async def test_a_host_cap_on_the_coordinator_wins_over_the_environment(monkeypatch, tmp_path):
    models = {"medium": TierModel("vertex_ai/m"), "large": TierModel("vertex_ai/l")}
    out = await _scan_with_cap(
        monkeypatch, tmp_path, models.get, coordinator=AgentCoordinator(child_tier="large")
    )
    assert set(out["built"]["tier_runs"]) == {"medium", "large"}


def test_a_subscription_tier_at_its_own_effort_falls_back(caplog):
    def resolve(effort: str) -> dict[str, Any]:
        return resolve_tier_runs(
            "medium",
            {"medium": TierModel("chatgpt/medium", reasoning_effort=effort)}.get,
            tiers=TIERS,
            run_model="chatgpt/run-wide",
            run_config=RunConfig(),
            settings=_settings(),
            settings_for=lambda _m, _e: ModelSettings(),
        )

    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        assert resolve("low") == {"medium": None}
    assert "cannot run it at reasoning effort low" in _fallbacks(caplog)[0]
    assert resolve("high")["medium"].model == "chatgpt/medium"


async def test_a_child_context_carries_its_tier_image_support(tmp_path, monkeypatch):
    coordinator = AgentCoordinator(child_tier="large")
    await coordinator.register("root", "root", None)
    await coordinator.register_specialist(
        "c1", "c", "root", task="t", skills=[], class_key=None, tier="medium"
    )
    await coordinator.register_specialist("c2", "c", "root", task="t", skills=[], class_key=None)
    contexts: dict[str, Any] = {}

    async def loop(**kwargs: Any) -> None:
        contexts[kwargs["agent_id"]] = kwargs["context"]

    monkeypatch.setattr(execution, "run_agent_loop", loop)
    monkeypatch.setattr(execution, "open_agent_session", lambda *_a: object())
    parent = {
        "agent_id": "root",
        "supports_images": True,
        tiers.TIER_IMAGES_KEY: {"medium": False, "large": True},
    }
    for child in ("c1", "c2"):
        await execution._start_child_runner(
            parent_ctx=parent,
            coordinator=coordinator,
            agents_db_path=tmp_path / "agents.db",
            sessions_to_close=[],
            run_config=RunConfig(),
            max_turns=1,
            interactive=False,
            child_agent=object(),
            child_id=child,
            name="c",
            parent_id="root",
            task="t",
            skills=[],
            initial_input=[],
        )
    for _ in range(50):
        if len(contexts) == 2:
            break
        await asyncio.sleep(0.01)
    assert contexts["c1"]["supports_images"] is False
    assert contexts["c2"]["supports_images"] is True


def test_a_litellm_run_model_still_sets_the_route_a_native_tier_must_share(monkeypatch):
    monkeypatch.setattr(
        config_models,
        "resolve_api_type",
        lambda model, _s: "responses" if "gpt-5" in model else "chat_completions",
    )
    runs = resolve_tier_runs(
        "medium",
        {"medium": TierModel("openai/local-chat")}.get,
        tiers=TIERS,
        run_model="litellm/openai/gpt-5",
        run_config=RunConfig(),
        settings=_settings(),
        settings_for=lambda _m, _e: ModelSettings(),
    )
    assert runs == {"medium": None}


@pytest.mark.parametrize(
    ("tier_model", "run_model"),
    [
        ("openai/local-chat", "chatgpt/gpt-run"),
        ("vertex_ai/m", "chatgpt/gpt-run"),
        ("chatgpt/gpt-medium", "vertex_ai/run-wide"),
    ],
)
def test_subscription_and_metered_models_never_share_a_run(caplog, tier_model, run_model):
    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        runs = resolve_tier_runs(
            "medium",
            {"medium": TierModel(tier_model)}.get,
            tiers=TIERS,
            run_model=run_model,
            run_config=RunConfig(),
            settings=_settings(),
            settings_for=lambda _m, _e: ModelSettings(),
        )
    assert runs == {"medium": None}
    assert "cannot share one run" in _fallbacks(caplog)[0]


@pytest.mark.parametrize(("effort", "run_wide"), [("none", "high"), ("low", "none")])
def test_a_tier_effort_the_retry_cannot_follow_falls_back(caplog, effort, run_wide):
    settings = types.SimpleNamespace(
        llm=types.SimpleNamespace(reasoning_effort=run_wide, api_type=None)
    )
    with caplog.at_level(logging.WARNING, logger="strix.core.tiers"):
        runs = resolve_tier_runs(
            "medium",
            {"medium": TierModel("vertex_ai/m", reasoning_effort=effort)}.get,
            tiers=TIERS,
            run_model="vertex_ai/run-wide",
            run_config=RunConfig(),
            settings=settings,
            settings_for=lambda _m, _e: ModelSettings(),
        )
    assert runs == {"medium": None}
    assert f"cannot run it at reasoning effort {effort}" in _fallbacks(caplog)[0]
