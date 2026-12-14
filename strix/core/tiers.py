# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Per-tier run configs for child agents.

The coordinator decides which tier a child runs at; this module turns a tier into the model,
model settings and run config the child actually runs with. The host names each tier's model
through a resolver. A tier the host gives no usable model runs on the run-wide model, and
that fallback is logged as a warning so a misconfigured tier is never silent.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, get_args

from strix.config.settings import ReasoningEffort


if TYPE_CHECKING:
    from agents import RunConfig
    from agents.model_settings import ModelSettings

    from strix.config.settings import Settings


logger = logging.getLogger(__name__)

_EFFORTS: tuple[str, ...] = get_args(ReasoningEffort)
_SUBSCRIPTION_PREFIX = "chatgpt/"

# Context key: each granted tier's image support, so a child's context matches its model.
TIER_IMAGES_KEY = "tier_supports_images"
# Context key: the granted tiers that run on their own model rather than falling back.
TIER_MODELS_KEY = "tier_has_model"


@dataclasses.dataclass(frozen=True, slots=True)
class TierModel:
    """The model the host runs one tier on, and optionally that tier's own reasoning effort."""

    model: str
    reasoning_effort: str | None = None

    def __post_init__(self) -> None:
        effort = (self.reasoning_effort or "").strip().lower() or None
        if effort is not None and effort not in _EFFORTS:
            raise ValueError(f"reasoning effort must be one of {', '.join(_EFFORTS)}")
        object.__setattr__(self, "model", (self.model or "").strip())
        object.__setattr__(self, "reasoning_effort", effort)


TierModels = Callable[[str], "TierModel | None"]


@dataclasses.dataclass(frozen=True, slots=True)
class TierRun:
    """Everything a child on one tier is built and run with."""

    model: str
    model_settings: ModelSettings
    run_config: RunConfig
    chat_completions_tools: bool
    strict_tool_schemas: bool
    supports_images: bool


def _routes_natively(model: str) -> bool:
    """True when the SDK's own OpenAI client serves ``model`` under the process-wide API route.
    Every other prefix, the subscription prefix included, has its own client or goes through
    LiteLLM, which that default does not touch."""
    prefix, sep, _ = model.partition("/")
    return not sep or prefix.lower() == "openai"


def _subscription(model: str) -> bool:
    return model.lower().startswith(_SUBSCRIPTION_PREFIX)


def _route_conflict(model: str, run_model: str, settings: Settings) -> str | None:
    """Why ``model`` cannot share this run's provider setup with ``run_model``, or None.

    The route is a process-wide default set from the run-wide model, so a natively served tier
    model that needs the other route would be sent to the wrong endpoint.
    """
    # Imported here: strix.config.models imports the hooks, which import this module.
    from strix.config.models import resolve_api_type  # noqa: PLC0415

    if _subscription(model) != _subscription(run_model):
        # A subscription run skips the provider setup a metered model needs and books no cost,
        # so the two cannot share one run's configuration or ledger.
        return "a subscription model and a metered model cannot share one run"
    if _subscription(model) or not _routes_natively(model):
        return None
    wanted = resolve_api_type(model, settings)
    # The runner points the process-wide route at the run-wide model, whatever serves it.
    current = resolve_api_type(run_model, settings)
    if wanted != current:
        return f"it needs the {wanted} API route, and this run uses {current}"
    return None


def resolve_tier_runs(
    cap: str | None,
    tier_models: TierModels | None,
    *,
    tiers: tuple[str, ...],
    run_model: str,
    run_config: RunConfig,
    settings: Settings,
    settings_for: Callable[[str, str | None], ModelSettings],
) -> dict[str, TierRun | None]:
    """The run for every tier a child can be granted under ``cap``; None marks a tier that
    falls back to the run-wide model. Empty when tiering is off."""
    if cap is None:
        return {}
    from strix.config.models import (  # noqa: PLC0415 - a cycle, as above
        model_supports_images,
        supports_strict_tool_schemas,
        uses_chat_completions_tool_schema,
    )

    runs: dict[str, TierRun | None] = {}
    for tier in tiers[: tiers.index(cap) + 1]:
        spec = tier_models(tier) if tier_models is not None else None
        model = spec.model if spec is not None else ""
        why = "the host names no model for it" if not model else None
        if why is None:
            why = _route_conflict(model, run_model, settings)
        if why is not None:
            logger.warning(
                "Child tier %s falls back to the run-wide model %s: %s", tier, run_model, why
            )
            runs[tier] = None
            continue
        effort = spec.reasoning_effort if spec is not None else None
        if (
            effort is not None
            and effort != settings.llm.reasoning_effort
            and (_subscription(model) or "none" in (effort, settings.llm.reasoning_effort))
        ):
            # The subscription client, and the timeout retry's choice of whether to add an
            # effort, both follow the process-wide effort rather than the call's.
            logger.warning(
                "Child tier %s falls back to the run-wide model %s: this route "
                "cannot run it at reasoning effort %s",
                tier,
                run_model,
                effort,
            )
            runs[tier] = None
            continue
        model_settings = settings_for(model, effort)
        runs[tier] = TierRun(
            model=model,
            model_settings=model_settings,
            run_config=dataclasses.replace(run_config, model=model, model_settings=model_settings),
            chat_completions_tools=uses_chat_completions_tool_schema(model, settings),
            strict_tool_schemas=supports_strict_tool_schemas(model),
            supports_images=model_supports_images(model),
        )
        logger.info(
            "Child tier %s runs on %s (reasoning effort %s)",
            tier,
            model,
            effort or settings.llm.reasoning_effort,
        )
    return runs


def tier_images(runs: dict[str, TierRun | None], run_wide: bool) -> dict[str, bool]:
    """Each granted tier's image support; a fallback tier has the run-wide model's."""
    return {
        tier: run.supports_images if run is not None else run_wide for tier, run in runs.items()
    }


def tier_models_live(runs: dict[str, TierRun | None]) -> dict[str, bool]:
    """Whether each granted tier runs on its own model; a fallback tier runs run-wide."""
    return {tier: run is not None for tier, run in runs.items()}


def ran_tier(parent_ctx: dict[str, Any], tier: str | None) -> str | None:
    """The tier a child granted ``tier`` actually runs at: None when that tier fell back."""
    live = parent_ctx.get(TIER_MODELS_KEY) or {}
    return tier if tier is not None and live.get(tier) else None


def tier_context(parent_ctx: dict[str, Any], metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Context a child's granted tier overrides: its model's image support, when known."""
    tier = (metadata or {}).get("tier")
    images = parent_ctx.get(TIER_IMAGES_KEY) or {}
    return {"supports_images": images[tier]} if tier in images else {}


def agent_model(agent: Any, fallback: str) -> str:
    """The model an agent was built for, or ``fallback`` when it runs on the run-wide one."""
    model = getattr(agent, "model", None)
    return model if isinstance(model, str) and model else fallback
