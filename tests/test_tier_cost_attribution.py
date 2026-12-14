# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Agents on different tier models are charged what their own calls cost, so one class's
spend never lands on another's row."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from agents.usage import Usage

from strix.llm import request_log
from strix.report.state import litellm_cost_callback
from strix.report.usage import LLMUsageLedger


def _usage(tokens: int) -> Usage:
    return Usage(requests=1, input_tokens=tokens, output_tokens=0, total_tokens=tokens)


def _costs(ledger: LLMUsageLedger) -> dict[str, float]:
    return {a["agent_id"]: a["cost"] for a in ledger.to_record()["agents"]}


@pytest.fixture
def unpriced():
    with patch("strix.report.usage._configured_prices", return_value=(None, None)):
        yield


def _ledger(estimates: dict[str, float]) -> LLMUsageLedger:
    ledger = LLMUsageLedger()
    with patch(
        "strix.report.usage._estimate_litellm_cost",
        side_effect=lambda _usage, model, **_kw: estimates.get(model),
    ):
        ledger.record(agent_id="large-1", usage=_usage(1000), model="large")
        ledger.record(agent_id="medium-1", usage=_usage(1000), model="medium")
    return ledger


@pytest.mark.usefixtures("unpriced")
def test_observed_cost_lands_on_the_agent_that_made_the_call():
    ledger = _ledger({"large": 0.9, "medium": 0.1})
    ledger.record_observed_cost(1.5, agent_id="large-1")
    ledger.record_observed_cost(0.5, agent_id="medium-1")

    costs = _costs(ledger)

    assert costs == {"large-1": pytest.approx(1.5), "medium-1": pytest.approx(0.5)}
    assert ledger.to_record()["cost"] == pytest.approx(2.0)


@pytest.mark.usefixtures("unpriced")
def test_unattributed_observed_cost_splits_by_each_models_estimate_not_tokens():
    ledger = _ledger({"large": 0.9, "medium": 0.1})
    ledger.record_observed_cost(2.0)

    costs = _costs(ledger)

    assert costs["large-1"] == pytest.approx(1.8)
    assert costs["medium-1"] == pytest.approx(0.2)


@pytest.mark.usefixtures("unpriced")
def test_estimates_alone_charge_each_agent_its_own_models_rate():
    costs = _costs(_ledger({"large": 0.9, "medium": 0.1}))

    assert costs == {"large-1": pytest.approx(0.9), "medium-1": pytest.approx(0.1)}


@pytest.mark.usefixtures("unpriced")
def test_tokens_split_the_cost_only_when_no_model_was_priced():
    ledger = _ledger({})
    ledger.record_observed_cost(1.0)

    assert _costs(ledger) == {"large-1": pytest.approx(0.5), "medium-1": pytest.approx(0.5)}


@pytest.mark.usefixtures("unpriced")
def test_a_resumed_run_keeps_each_agents_cost_as_new_calls_land():
    ledger = _ledger({"large": 0.9, "medium": 0.1})
    ledger.record_observed_cost(1.5, agent_id="large-1")
    ledger.record_observed_cost(0.5, agent_id="medium-1")
    resumed = LLMUsageLedger()
    resumed.hydrate(ledger.to_record())

    resumed.record(agent_id="medium-1", usage=_usage(10), model="medium")
    resumed.record_observed_cost(0.25, agent_id="medium-1")

    assert _costs(resumed) == {"large-1": pytest.approx(1.5), "medium-1": pytest.approx(0.75)}


def test_the_cost_callback_names_the_calling_agent():
    report_state = MagicMock()
    response = SimpleNamespace(usage=SimpleNamespace(cost=0.4), _hidden_params={})
    token = request_log.bind_call_context("medium-1", "sqli specialist")
    try:
        with patch("strix.report.state.get_global_report_state", return_value=report_state):
            litellm_cost_callback({"response_cost": None}, response)
    finally:
        request_log.reset_call_context(token)

    report_state.record_observed_llm_cost.assert_called_once_with(0.4, agent_id="medium-1")
