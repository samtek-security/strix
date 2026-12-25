"""Tests for the per-role access-control probe log (strix.tools.coverage.tool)."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING

from agents.tool_context import ToolContext

from strix.tools.coverage import tool


if TYPE_CHECKING:
    from pathlib import Path


async def test_a_probe_is_kept_with_the_time_it_was_recorded(tmp_path: Path) -> None:
    tool.hydrate_probes_from_disk(tmp_path)
    ctx = ToolContext(
        context={}, tool_name="record_probe", tool_call_id="call-1", tool_arguments="{}"
    )
    probe = {"role": "shop", "endpoint": "/admin", "check": "access-control", "outcome": "denied"}
    before = int(time.time())
    answer = await tool.record_probe.on_invoke_tool(ctx, json.dumps(probe))
    assert json.loads(answer) == {"success": True, "recorded": 1}

    (kept,) = json.loads((tmp_path / "role_probes.json").read_text())
    assert before <= kept.pop("at") <= time.time()
    assert kept == probe

    tool.hydrate_probes_from_disk(tmp_path)
    assert tool.all_probes()[0]["at"] >= before
