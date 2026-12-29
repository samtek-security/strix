"""Say at once when an effort is set and the model's replies bring no thinking back.

A thought is a reasoning item in a reply, whichever form it arrived in, or a thinking count above
zero. The SDK reads a missing count as zero, so a zero alone proves nothing: a run is flagged only
after several long replies of one agent from a model that has not thought once in the run.
"""

from __future__ import annotations

import logging
from typing import Any


logger = logging.getLogger(__name__)

# Replies of one agent without a thought, and the written tokens each needs to count.
REPLIES = 5
WRITTEN_TOKENS = 200

# On the run record: what was counted, so a resumed run goes on, and the finding once made.
WATCH_KEY = "thinking_watch"
THINKING_KEY = "thinking_missing"


def reply_effort(agent: Any, configured: str | None) -> str | None:
    """The effort this agent asks for: its own settings' where they carry one, else the run's."""
    model_settings = getattr(agent, "model_settings", None)
    reasoning = getattr(model_settings, "reasoning", None)
    body = getattr(model_settings, "extra_body", None)
    own = getattr(reasoning, "effort", None) or (
        body.get("reasoning_effort") if isinstance(body, dict) else None
    )
    return own or configured


def see_reply(
    counted: dict[str, Any], *, agent_id: str, model: str, effort: str | None, response: Any
) -> dict[str, Any] | None:
    """Log one line for this reply and count it into ``counted``. A finding comes back when this
    agent and model reach the number of replies; the caller keeps only the run's first."""
    # Imported here: it pulls in the agents SDK, which importing strix.report must not.
    from strix.config.models import _may_take_effort

    usage = response.usage
    details = getattr(usage, "output_tokens_details", None)
    thought_tokens = getattr(details, "reasoning_tokens", 0) or 0
    thought = thought_tokens > 0 or any(
        getattr(item, "type", None) == "reasoning" for item in response.output
    )
    written = max((usage.output_tokens or 0) - thought_tokens, 0)
    logger.info(
        "model reply: effort=%s thought=%s written=%d read=%d thought_tokens=%d",
        effort or "unset",
        "yes" if thought else "no",
        written,
        usage.input_tokens or 0,
        thought_tokens,
    )
    thinkers = counted.setdefault("thought", [])
    if thought:
        if model not in thinkers:
            thinkers.append(model)
        return None
    if not effort or effort == "none" or model in thinkers or not _may_take_effort(model):
        return None
    if written < WRITTEN_TOKENS:
        return None
    without = counted.setdefault("without", {})
    key = f"{agent_id} {model}"
    without[key] = without.get(key, 0) + 1
    if without[key] != REPLIES:
        return None
    return {"effort": effort, "model": model, "agent_id": agent_id, "replies": REPLIES}
