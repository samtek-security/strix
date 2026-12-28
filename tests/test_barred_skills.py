"""A skill the signed rules bar cannot be loaded, handed to a child, preloaded or listed."""

from __future__ import annotations

import json
from typing import Any

import pytest
from agents.tool_context import ToolContext

from strix.agents.prompt import render_system_prompt
from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.run_rules import (
    BARRED_SKILLS_KEY,
    RUN_RULES_KEY,
    RunRulesError,
    barred_skills_from,
)
from strix.skills import get_available_skills
from strix.tools.agents_graph.tools import create_agent
from strix.tools.load_skill.tool import load_skill


RULES = "Exclusions: Command injection."
BANNED = {"vulnerabilities/rce": "COMMAND_INJECTION"}
VULNERABILITIES = sorted(s["name"] for s in get_available_skills()["vulnerabilities"])


async def _call(tool: Any, context: dict[str, Any], args: dict[str, Any]) -> str:
    ctx = ToolContext(
        context=context, tool_name=tool.name, tool_call_id="call-1", tool_arguments="{}"
    )
    return str(await tool.on_invoke_tool(ctx, json.dumps(args)))


def _context(barred: dict[str, str] | None, **more: Any) -> dict[str, Any]:
    return {"agent_id": "root", RUN_RULES_KEY: RULES, BARRED_SKILLS_KEY: barred, **more}


@pytest.mark.asyncio
@pytest.mark.parametrize("words", ["COMMAND_INJECTION", "CODE_INJECTION"])
@pytest.mark.parametrize("spelling", ["rce", "vulnerabilities/rce"])
async def test_a_barred_skill_is_not_loaded_and_the_refusal_names_the_exclusion(
    words: str, spelling: str
) -> None:
    root = _context({"rce": words})
    # A child's context is a copy of its parent's, so this holds at any depth.
    child = {**root, "agent_id": "child", "parent_id": "root"}
    grandchild = {**child, "agent_id": "grandchild", "parent_id": "child"}
    for context in (root, grandchild):
        answer = await _call(load_skill, context, {"skills": [spelling]})
        assert "is not available" in answer
        assert words in answer
        assert "## Skill" not in answer


@pytest.mark.asyncio
async def test_without_a_ban_the_skill_loads() -> None:
    answer = await _call(load_skill, _context({}), {"skills": ["rce"]})
    assert "## Skill: rce" in answer
    assert "## Skill: rce" in await _call(load_skill, {}, {"skills": ["rce"]})


@pytest.mark.asyncio
async def test_a_run_with_rules_and_no_list_loads_nothing() -> None:
    context = {"agent_id": "root", RUN_RULES_KEY: RULES}
    assert "unknown" in await _call(load_skill, context, {"skills": ["xss"]})


@pytest.mark.asyncio
@pytest.mark.parametrize("barred", [BANNED, None])
async def test_a_child_is_given_a_barred_skill_only_without_the_ban(
    barred: dict[str, str] | None,
) -> None:
    spawned: list[Any] = []

    async def _spawner(**kwargs: Any) -> dict[str, Any]:
        spawned.append(kwargs["skills"])
        return {"success": True, "agent_id": "child"}

    context = _context(barred, spawn_child_agent=_spawner, coordinator=AgentCoordinator())
    answer = await _call(create_agent, context, {"name": "s", "task": "t", "skills": ["rce"]})
    if barred:
        assert "COMMAND_INJECTION" in answer
        assert not spawned
    else:
        assert "COMMAND_INJECTION" not in answer


@pytest.mark.parametrize("skill", VULNERABILITIES)
def test_each_vulnerability_skill_can_be_barred(skill: str) -> None:
    name = f"vulnerabilities/{skill}"
    listed = get_available_skills({name: "X"}).get("vulnerabilities", [])
    assert skill not in [entry["name"] for entry in listed]
    assert len(listed) == len(VULNERABILITIES) - 1


def test_a_barred_skill_is_neither_preloaded_nor_listed() -> None:
    # A resumed child is built again from the skills it had, through this same prompt.
    payload = ";id;uname -a;whoami"
    assert payload in render_system_prompt(skills=["vulnerabilities/rce"])
    barred = render_system_prompt(skills=["vulnerabilities/rce"], barred_skills=BANNED)
    assert payload not in barred
    assert "Remote Code Execution (RCE) testing" not in barred
    listed = get_available_skills(BANNED)["vulnerabilities"]
    assert "rce" not in [entry["name"] for entry in listed]


def test_a_list_that_bars_nothing_it_names_is_an_error() -> None:
    assert barred_skills_from({}) is None
    assert barred_skills_from({BARRED_SKILLS_KEY: {}}) == {}
    assert barred_skills_from({BARRED_SKILLS_KEY: BANNED}) == BANNED
    for bad in ({"no_such_skill": "X"}, ["rce"], {"rce": ""}, None):
        with pytest.raises(RunRulesError):
            barred_skills_from({BARRED_SKILLS_KEY: bad})


@pytest.mark.asyncio
async def test_a_recon_run_that_names_no_list_starts_nothing() -> None:
    with pytest.raises(RunRulesError, match="barred skills"):
        await runner.run_recon_scan(scan_config={"run_rules": RULES}, image="unused")
