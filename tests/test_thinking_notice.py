"""A run with an effort set says when the model's replies bring no thinking back."""

import asyncio
from types import SimpleNamespace

import pytest

from strix.core import hooks as hooks_module
from strix.core import thinking_notice
from strix.core.hooks import ReportUsageHooks
from strix.core.thinking_notice import THINKING_KEY, ThinkingWatch, reply_effort


MODEL = "gateway/some-alias"  # not in the registry, so it may think


@pytest.fixture(autouse=True)
def _registry(monkeypatch):
    monkeypatch.setattr(
        thinking_notice, "_may_take_effort", lambda name: not name.startswith("cannot-")
    )


def _reply(*, written=300, thought_tokens=0, items=("message",)):
    return SimpleNamespace(
        output=[SimpleNamespace(type=kind) for kind in items],
        usage=SimpleNamespace(
            input_tokens=1000,
            output_tokens=written + thought_tokens,
            output_tokens_details=SimpleNamespace(reasoning_tokens=thought_tokens),
        ),
    )


def _see(watch, reply, *, times=1, agent_id="a1", model=MODEL, effort="high"):
    found = [
        watch.see(agent_id=agent_id, model=model, effort=effort, response=reply)
        for _ in range(times)
    ]
    return [f for f in found if f is not None]


def test_five_long_replies_of_one_agent_without_a_thought_are_said_once():
    watch = ThinkingWatch()
    assert not _see(watch, _reply(), times=4)
    assert _see(watch, _reply(), times=4) == [
        {"effort": "high", "model": MODEL, "agent_id": "a1", "replies": 5}
    ]


def test_each_agent_is_counted_on_its_own():
    watch = ThinkingWatch()
    for agent_id in ("a1", "a2", "a3"):
        assert not _see(watch, _reply(), times=4, agent_id=agent_id)


@pytest.mark.parametrize(
    "reply",
    [_reply(items=("reasoning", "message")), _reply(thought_tokens=40)],
    ids=["a thinking block without a count", "a count without a block"],
)
def test_one_thought_anywhere_silences_the_model(reply):
    watch = ThinkingWatch()
    _see(watch, _reply(), times=4)
    _see(watch, reply, agent_id="a2")
    assert not _see(watch, _reply(), times=20)


def test_short_plain_steps_prove_nothing():
    assert not _see(ThinkingWatch(), _reply(written=199), times=20)
    assert _see(ThinkingWatch(), _reply(written=200), times=5)


@pytest.mark.parametrize(
    ("model", "effort"), [(MODEL, None), (MODEL, "none"), ("cannot-think", "high")]
)
def test_no_alarm_without_an_effort_or_from_a_model_that_cannot_think(model, effort):
    assert not _see(ThinkingWatch(), _reply(), times=20, model=model, effort=effort)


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


def test_the_hook_records_it_once_for_the_run(monkeypatch, caplog):
    state = SimpleNamespace(run_record={}, record_sdk_usage=lambda **_kw: None)
    monkeypatch.setattr(hooks_module, "get_global_report_state", lambda: state)
    monkeypatch.setattr(hooks_module, "agent_model", lambda _agent, run_model: run_model)
    context = SimpleNamespace(context={"agent_id": "a1"})
    agent = SimpleNamespace(name="root", model_settings=None)

    def run(times):
        hooks = ReportUsageHooks(model=MODEL, reasoning_effort="high", budget_policy="pause")
        for _ in range(times):
            asyncio.run(hooks.on_llm_end(context, agent, _reply()))

    with caplog.at_level("WARNING"):
        run(12)
        run(12)  # a resumed run finds it on the record
    assert state.run_record[THINKING_KEY]["effort"] == "high"
    assert sum("returned no thinking" in r.getMessage() for r in caplog.records) == 1
