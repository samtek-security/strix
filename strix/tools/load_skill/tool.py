# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""``load_skill`` — fetch skill reference material into the conversation."""

from __future__ import annotations

from agents import RunContextWrapper, function_tool

from strix.core.agents import coordinator_from_context
from strix.core.run_rules import BARRED_SKILLS_KEY, RUN_RULES_KEY
from strix.skills import load_skills, validate_requested_skills
from strix.skills.limits import SKILL_LIMITS


@function_tool(timeout=10)
async def load_skill(ctx: RunContextWrapper, skills: list[str]) -> str:
    """Return the markdown body of one or more skills as reference material.

    Use this when you need exact syntax / workflow / payload guidance
    right before acting on a technology that wasn't preloaded for your
    agent. The skill content lands inline as a tool result — no
    permanent prompt change, just in-conversation reference.

    For permanent skill assignment, pass ``skills=[…]`` to
    ``create_agent`` when spawning a specialist child instead.

    Args:
        skills: List of skill names (e.g. ``["xss", "sql_injection"]``).
            Max 5. Names match the bare files under
            ``recon/skills/<category>/<name>.md``.
    """
    requested = list(skills or [])
    context = ctx.context if isinstance(ctx.context, dict) else {}
    if context.get(RUN_RULES_KEY) and BARRED_SKILLS_KEY not in context:
        return "load_skill: this run's barred skills are unknown, so no skill was loaded."
    err = validate_requested_skills(requested, barred=context.get(BARRED_SKILLS_KEY))
    if err:
        return f"load_skill: {err}"
    coordinator = coordinator_from_context(context)
    contents = load_skills(
        requested,
        supports_images=context.get("supports_images", True),
        coverage_tools=context.get("coverage_tools", True),
        root_finish_tool=coordinator.root_finish_tool if coordinator else "finish_scan",
    )
    if not contents:
        return "load_skill: no content loaded for requested skills."
    sections = [f"## Skill: {name}\n\n{body}" for name, body in contents.items()]
    return "\n\n---\n\n".join([SKILL_LIMITS, *sections])
