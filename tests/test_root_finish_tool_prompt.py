"""The root's lifecycle tool is named in its prompt as the tool it actually holds."""

from __future__ import annotations

import dataclasses

import pytest

from strix.agents.factory import build_strix_agent
from strix.agents.prompt import render_system_prompt
from strix.core.runner import _compose_root_instructions_override
from strix.tools.finish.tool import finish_scan


# Sites that tell the root how to end: seven in the base prompt (five when interactive,
# which swaps the no-user lines for its own) and one in the root_agent skill.
_ROOT_SITES = {False: 8, True: 6}
_WEB_TARGET = {"authorized_targets": [{"type": "web_application", "value": "https://example.com"}]}

finish_phase = dataclasses.replace(finish_scan, name="finish_phase")


@pytest.mark.parametrize("interactive", [False, True])
@pytest.mark.parametrize("web", [False, True])
def test_the_root_prompt_names_the_finish_tool_it_holds(interactive: bool, web: bool) -> None:
    context = _WEB_TARGET if web else {}
    default = render_system_prompt(
        include_scope=False, is_root=True, interactive=interactive, system_prompt_context=context
    )
    phase = render_system_prompt(
        include_scope=False,
        is_root=True,
        interactive=interactive,
        system_prompt_context=context,
        root_finish_tool="finish_phase",
    )

    # A web target adds the out-of-scope line, which names the root's tool, and the
    # missing-evidence line, which names finish_scan only when the root holds it.
    assert phase.count("finish_phase") == _ROOT_SITES[interactive] + web
    assert default.count("finish_scan") == _ROOT_SITES[interactive] + 2 * web
    assert "finish_scan" not in phase
    if web:
        assert "finish_scan(discovery_out_of_scope=" in default
        assert "in what you pass to `finish_phase`" in phase


def test_a_built_root_agent_names_its_finish_tool() -> None:
    agent = build_strix_agent(is_root=True, finish_tool=finish_phase)

    assert isinstance(agent.instructions, str)
    assert agent.instructions.count("finish_phase") == _ROOT_SITES[False]
    assert "finish_scan" not in agent.instructions
    assert "finish_phase" in [tool.name for tool in agent.tools]


def test_an_instructions_override_keeps_the_finish_tool_name() -> None:
    instructions = _compose_root_instructions_override(
        "CUSTOM SCAN PROMPT",
        skills=[],
        scan_mode="deep",
        is_whitebox=False,
        is_diff_scoped=False,
        interactive=False,
        parallel_tool_calls=False,
        system_prompt_context={},
        supports_images=True,
        report_tool="create_vulnerability_report",
        coverage_tools=True,
        root_finish_tool="finish_phase",
    )

    assert instructions is not None
    assert instructions.count("finish_phase") == _ROOT_SITES[False]
    assert "finish_scan" not in instructions
