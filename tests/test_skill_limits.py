"""Every skill reaches an agent below the same limits, whichever way it is loaded."""

import asyncio
import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from agents.tool_context import ToolContext

import strix.skills as skills_mod
from strix.agents.prompt import render_system_prompt
from strix.skills import load_skills, register_skill_dir, skill_search_dirs
from strix.skills.limits import LIMITS_APPLY, SKILL_LIMITS
from strix.tools.load_skill.tool import load_skill


@pytest.fixture(autouse=True)
def _host_dir(tmp_path: Path) -> Iterator[None]:
    """A host's own directory: one new skill, and one that replaces a packaged skill."""
    for name in ("custom/widget", "vulnerabilities/rce"):
        path = tmp_path / f"{name}.md"
        path.parent.mkdir()
        path.write_text(f"---\nname: {path.stem}\n---\nhost body\n", encoding="utf-8")
    before = list(skills_mod._EXTRA_SKILL_DIRS)
    try:
        register_skill_dir(tmp_path)
        yield
    finally:
        skills_mod._EXTRA_SKILL_DIRS[:] = before


def _all_skills() -> list[str]:
    """Internal categories too: an agent gets those from its prompt."""
    names = {
        str(path.relative_to(root).with_suffix(""))
        for root in skill_search_dirs()
        for path in root.rglob("*.md")
        if path.name != "README.md"
    }
    return sorted(names)


def test_every_skill_points_to_the_limits() -> None:
    names = _all_skills()
    assert len(names) >= 70
    assert {"custom/widget", "vulnerabilities/rce", "scan_modes/deep"} <= set(names)
    for name in names:
        (text,) = load_skills([name]).values()
        assert text.startswith(LIMITS_APPLY), name
        assert text.removeprefix(LIMITS_APPLY).strip(), name


@pytest.mark.parametrize("skills", [["rce", "xss", "widget"], None])
@pytest.mark.parametrize("is_root", [True, False])
@pytest.mark.parametrize("scan_mode", ["quick", "standard", "deep"])
def test_a_prompt_has_the_limits_once_above_every_skill(
    skills: list[str] | None, is_root: bool, scan_mode: str
) -> None:
    prompt = render_system_prompt(
        skills=skills, is_root=is_root, scan_mode=scan_mode, is_whitebox=True
    )
    assert prompt.count(SKILL_LIMITS) == 1
    above, below = prompt.split(SKILL_LIMITS)
    assert "<specialized_knowledge>\n" not in above
    sections = re.findall(
        r"<specialized_knowledge>\n(.*?)</specialized_knowledge>", below, re.DOTALL
    )
    loaded = re.findall(rf"^<(\w+)>\n{re.escape(LIMITS_APPLY)}", "".join(sections), re.MULTILINE)
    assert {*(skills or []), scan_mode, "severity_calibration", "source_aware_sast"} <= set(loaded)
    assert below.count(LIMITS_APPLY) == len(loaded)
    assert ("host body" in below) is bool(skills)


def test_each_load_skill_answer_brings_the_limits_once() -> None:
    payload = json.dumps({"skills": ["rce", "xss"]})
    ctx = ToolContext(context={}, tool_name="load_skill", tool_call_id="c", tool_arguments=payload)
    for _ in range(2):
        text = str(asyncio.run(load_skill.on_invoke_tool(ctx, payload)))
        assert text.startswith(SKILL_LIMITS)
        assert text.count(SKILL_LIMITS) == 1
        for name in ("rce", "xss"):
            assert f"## Skill: {name}\n\n{LIMITS_APPLY}" in text


def test_the_limits_stay_short() -> None:
    assert len(SKILL_LIMITS.splitlines()) <= 25
    assert len(SKILL_LIMITS) <= 2700
