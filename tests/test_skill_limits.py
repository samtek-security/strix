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


def test_a_prompt_without_any_skill_has_the_limits_too(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("strix.agents.prompt.load_skills", lambda *_, **__: {})
    prompt = render_system_prompt(skills=None, is_root=True, scan_mode="deep")
    assert prompt.count(SKILL_LIMITS) == 1
    assert "<specialized_knowledge>\n" not in prompt


# What each limit must keep saying, by its meaning and not by its exact wording.
KEPT = {
    "a stricter signed rule wins": r"stricter signed rule wins .* never allow what a signed rule",
    "writes": r"only if writes are named .* itself or its own accounts own\. undo it afterwards",
    "other users": r"use nobody else's account, session or token, except as secrets allows",
    "query operators": r"put no or, comment or query operator into a request that may write",
    "no way round a limit": r"never change address, header, account or batch size to send more",
    "open about the test": r"silence, change or delete none, and do not hide the test",
    "nothing stays": r"no scheduled job, service, key, web shell",
    "guessing": r"guess none unless named, .* never one password over many accounts",
    "comparing answers": r"send no wrong password to compare answers at a sign-in",
    "load": r"no bomb, flood, endless loop .* only for a race",
    "the run's own 429": r"`recon egress gateway` is this run's own limit",
    "its budget is used up": r"`denied:rate_limit` wait for .* with any other reason stop sending",
    "the target's 429": r"every other 429, a lockout or a captcha is the target's answer, so stop",
    "callbacks": r"use no public callback service",
    "secrets": r"never fetch, print or keep a real token, cloud credential, key or environment",
    "found keys": r"found key, password or token only on a system in scope, for one call that read",
    "leads": r"never drop a weakness because of these limits",
}


@pytest.mark.parametrize("limit", KEPT)
def test_no_limit_is_lost(limit: str) -> None:
    assert re.search(KEPT[limit], " ".join(SKILL_LIMITS.lower().split()))


def test_no_number_in_the_limits_is_raised() -> None:
    text = " ".join(SKILL_LIMITS.split())
    assert re.findall(r"at most (\w+) (tries for each account|requests at once)", text) == [
        ("2", "tries for each account"),
        ("20", "requests at once"),
    ]
    assert "`IF(<condition>,(SELECT 0 FROM (SELECT SLEEP(5)) AS x),0)`" in text
    assert "`CASE WHEN <condition> THEN (SELECT 0 FROM pg_sleep(5)) ELSE 0 END`" in text
    # The host takes no single delay as proof, and none under 5 seconds as the longer of two.
    assert "at most 5 seconds in one request" in text
    assert "send it with 5 seconds and then with 2" in text
    assert sorted(re.findall(r"\d+", text)) == ["0"] * 5 + ["2", "2", "20", "429", "429"] + ["5"] * 4


def test_the_limits_stay_short() -> None:
    assert len(SKILL_LIMITS.splitlines()) <= 25
    assert len(SKILL_LIMITS) <= 3400


def test_no_skill_asks_for_a_wrong_password_to_compare_answers() -> None:
    skills = Path(skills_mod.__file__).parent
    texts = {p.name: " ".join(p.read_text(encoding="utf-8").lower().split()) for p in skills.rglob("*.md")}
    assert len(texts) > 50
    assert not [name for name, text in texts.items() if re.search(r"(?:send|try|use|:) one wrong password", text)]
    assert "never at the sign-in, compare one answer" in texts["deep.md"]
    assert "send no wrong password to compare the answers" in texts["weak_password_detection.md"]
