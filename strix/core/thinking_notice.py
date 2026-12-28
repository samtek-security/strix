"""Say at once when an effort is set and the model's replies bring no thinking back.

One watch per run. A thought is a reasoning item in the reply, whichever form it arrived in, or a
thinking count above zero. A missing count reads as zero in the SDK's usage, so a zero alone proves
nothing: the watch speaks only after several long replies of one agent, from a model that has not
thought once anywhere in the run.
"""

from __future__ import annotations

import logging
from typing import Any

from strix.config.models import _may_take_effort


logger = logging.getLogger(__name__)

# Replies of one agent without a thought before the run says so, and how long one must be to count:
# a model that decides for itself may rightly answer a few short steps without thinking.
REPLIES = 5
WRITTEN_TOKENS = 200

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


class ThinkingWatch:
    def __init__(self) -> None:
        self._thought: set[str] = set()
        self._without: dict[tuple[str, str], int] = {}

    def see(
        self, *, agent_id: str, model: str, effort: str | None, response: Any
    ) -> dict[str, Any] | None:
        """Log one line for this reply, and return the finding the first time the run has one."""
        usage = response.usage
        details = getattr(usage, "output_tokens_details", None)
        counted = getattr(details, "reasoning_tokens", 0) or 0
        thought = counted > 0 or any(
            getattr(item, "type", None) == "reasoning" for item in response.output
        )
        written = max((usage.output_tokens or 0) - counted, 0)
        logger.info(
            "model reply: effort=%s thought=%s written=%d read=%d thought_tokens=%d",
            effort or "unset",
            "yes" if thought else "no",
            written,
            usage.input_tokens or 0,
            counted,
        )
        if thought:
            self._thought.add(model)
            return None
        if not effort or effort == "none" or model in self._thought or not _may_take_effort(model):
            return None
        if written < WRITTEN_TOKENS:
            return None
        key = (agent_id, model)
        self._without[key] = self._without.get(key, 0) + 1
        if self._without[key] != REPLIES:
            return None
        return {"effort": effort, "model": model, "agent_id": agent_id, "replies": REPLIES}
