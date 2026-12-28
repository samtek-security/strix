"""A run with an effort set says when the model's replies bring no thinking back."""

import asyncio
import logging
from types import SimpleNamespace

import pytest

from strix.core import hooks as hooks_module
from strix.core import thinking_notice
from strix.core.hooks import ReportUsageHooks
from strix.core.thinking_notice import THINKING_KEY, reply_effort, see_reply
from strix.report import state as state_module


MODEL = "gateway/some-alias"  # not in the registry, so it may think


@pytest.fixture(autouse=True)
def _registry(monkeypatch):
    monkeypatch.setattr(
        thinking_notice, "_may_take_effort", lambda name: not name.startswith("cannot-")
    )


def _reply(*, written=300, thought_tokens=0, items=("message",), details=True):
    return SimpleNamespace(
        output=[SimpleNamespace(type=kind) for kind in items],
        usage=SimpleNamespace(
            input_tokens=1000,
            output_tokens=written + thought_tokens,
            output_tokens_details=(
                SimpleNamespace(reasoning_tokens=thought_tokens) if details else None
            ),
        ),
    )


def _see(counted, reply, *, times=1, agent_id="a1", model=MODEL, effort="high"):
    found = [
        see_reply(counted, agent_id=agent_id, model=model, effort=effort, response=reply)
        for _ in range(times)
    ]
    return [f for f in found if f is not None]


def test_the_fifth_long_reply_of_one_agent_without_a_thought_is_the_finding():
    counted: dict = {}
    assert not _see(counted, _reply(), times=4)
    assert _see(counted, _reply()) == [
        {"effort": "high", "model": MODEL, "agent_id": "a1", "replies": 5}
    ]
    assert not _see(counted, _reply(), times=10)


def test_each_agent_and_each_model_is_counted_on_its_own():
    counted: dict = {}
    for agent_id in ("a1", "a2", "a3"):
        assert not _see(counted, _reply(), times=4, agent_id=agent_id)
    assert not _see(counted, _reply(), times=4, model="gateway/other")


def test_a_thinking_model_does_not_silence_another():
    counted: dict = {}
    _see(counted, _reply(thought_tokens=40))
    assert _see(counted, _reply(), times=5, model="gateway/other")


@pytest.mark.parametrize(
    "reply",
    [_reply(items=("reasoning", "message"), details=False), _reply(thought_tokens=40)],
    ids=["a thinking block without a count", "a count without a block"],
)
def test_one_thought_anywhere_silences_the_model(reply):
    counted: dict = {}
    _see(counted, _reply(), times=4)
    _see(counted, reply, agent_id="a2")
    assert not _see(counted, _reply(), times=20)


def test_short_plain_steps_prove_nothing():
    assert not _see({}, _reply(written=199), times=20)
    assert _see({}, _reply(written=200), times=5)


@pytest.mark.parametrize(
    ("model", "effort"), [(MODEL, None), (MODEL, "none"), ("cannot-think", "high")]
)
def test_no_alarm_without_an_effort_or_from_a_model_that_cannot_think(model, effort):
    assert not _see({}, _reply(), times=20, model=model, effort=effort)


def test_each_reply_is_one_log_line_with_its_counts_and_no_content(caplog):
    with caplog.at_level(logging.INFO):
        _see({}, _reply(written=250, thought_tokens=40))
        _see({}, _reply(written=12, details=False))
    assert [r.getMessage() for r in caplog.records] == [
        "model reply: effort=high thought=yes written=250 read=1000 thought_tokens=40",
        "model reply: effort=high thought=no written=12 read=1000 thought_tokens=0",
    ]


def test_the_effort_is_the_agents_own_where_its_settings_carry_one():
    own = SimpleNamespace(
        model_settings=SimpleNamespace(reasoning=SimpleNamespace(effort="low"), extra_body=None)
    )
    raw = SimpleNamespace(
        model_settings=SimpleNamespace(reasoning=None, extra_body={"reasoning_effort": "max"})
    )
    assert reply_effort(own, "high") == "low"
    assert reply_effort(raw, "high") == "max"
    assert reply_effort(SimpleNamespace(model_settings=None), "high") == "high"


def test_it_is_said_once_for_the_run_and_a_resumed_run_stays_quiet(monkeypatch, caplog, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(hooks_module, "agent_model", lambda _agent, run_model: run_model)
    context = SimpleNamespace(context={"agent_id": "a1"})
    agent = SimpleNamespace(name="root", model_settings=None)

    def run(state, times):
        monkeypatch.setattr(hooks_module, "get_global_report_state", lambda: state)
        monkeypatch.setattr(state, "record_sdk_usage", lambda **_kw: None)
        hooks = ReportUsageHooks(model=MODEL, reasoning_effort="high", budget_policy="pause")
        for _ in range(times):
            asyncio.run(hooks.on_llm_end(context, agent, _reply()))

    first = state_module.ReportState("thinking-watch")
    run(first, 5)
    resumed = state_module.ReportState("thinking-watch")
    resumed.hydrate_from_run_dir()
    assert resumed.run_record[THINKING_KEY]["effort"] == "high"  # saved before it was said
    run(resumed, 12)

    said = [r for r in caplog.records if "returned no thinking" in r.getMessage()]
    assert [r.levelno for r in said] == [logging.ERROR]
