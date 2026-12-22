# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Tests for the websocket_probe host-side tool (strix.tools.proxy.tools)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from agents.tool_context import ToolContext

from strix.tools.proxy import tools


class _GatewayClient:
    _is_gateway_capture = True

    def __init__(
        self,
        result: dict[str, Any] | None = None,
        error: Exception | None = None,
        by_execution: dict[str, dict[str, Any] | Exception] | None = None,
        resolve_delay: float = 0.0,
    ) -> None:
        self._result = result
        self._error = error
        self._by_execution = by_execution or {}
        self._resolve_delay = resolve_delay
        self.calls: list[dict[str, Any]] = []
        self.resolved: list[str] = []

    async def websocket_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(payload)
        if self._error is not None:
            raise self._error
        assert self._result is not None
        return self._result

    async def get_by_execution(self, execution_id: str) -> dict[str, Any] | None:
        self.resolved.append(execution_id)
        if self._resolve_delay:
            await asyncio.sleep(self._resolve_delay)
        found = self._by_execution.get(execution_id)
        if isinstance(found, Exception):
            raise found
        return found


class _CaidoClient:
    """A native (non-gateway) client: has no websocket_probe at all."""


def _ctx(context: dict[str, Any]) -> ToolContext[Any]:
    return ToolContext(
        context=context, tool_name="websocket_probe", tool_call_id="one", tool_arguments="{}"
    )


async def test_websocket_probe_refuses_without_a_client() -> None:
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            _ctx({}), json.dumps({"url": "wss://target.invalid/ws", "frames": ["{}"]})
        )
    )
    assert result == {"success": False, "error": "Caido client not available in run context"}


async def test_websocket_probe_refuses_a_native_caido_client() -> None:
    client = _CaidoClient()
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": ["{}"]})
        )
    )
    assert result["success"] is False
    assert "websocket_probe" in result["error"]
    assert "gateway" in result["error"]


async def test_websocket_probe_forwards_to_the_gateway_client() -> None:
    client = _GatewayClient(
        result={
            "status": 101,
            "accepted": True,
            "execution_id": "ex-probe.v1-tc-aabbccddeeff0011",
            "server_frames": ["hello"],
            "elapsed_ms": 12,
        }
    )
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "url": "wss://target.invalid/ws",
                    "frames": ['{"type":"hello"}'],
                    "origin": "https://app.invalid",
                }
            ),
        )
    )
    assert client.calls == [
        {
            "url": "wss://target.invalid/ws",
            "origin": "https://app.invalid",
            "frames": ['{"type":"hello"}'],
        }
    ]
    assert result["success"] is True
    assert result["execution_id"] == "ex-probe.v1-tc-aabbccddeeff0011"
    assert result["server_frames"] == ["hello"]


async def test_websocket_probe_defaults_origin_to_none() -> None:
    client = _GatewayClient(
        result={"status": 101, "accepted": True, "execution_id": "x", "server_frames": []}
    )
    ctx = _ctx({"caido_client": client})
    await tools.websocket_probe.on_invoke_tool(
        ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": []})
    )
    assert client.calls == [{"url": "wss://target.invalid/ws", "origin": None, "frames": []}]


async def test_websocket_probe_reports_a_refused_frame_as_a_tool_error() -> None:
    client = _GatewayClient(error=RuntimeError("probe_frame_holds_a_real_credential"))
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": ["{}"]})
        )
    )
    assert result["success"] is False
    assert "probe_frame_holds_a_real_credential" in result["error"]


async def test_websocket_probe_resolves_its_own_capture_id() -> None:
    # Several probes can share one URL, so execution_id alone does not let a caller pick the
    # right capture back out of list_requests - capture_id does.
    client = _GatewayClient(
        result={
            "status": 101,
            "accepted": True,
            "execution_id": "ex-probe.v1-tc-one",
            "server_frames": [],
        },
        by_execution={"ex-probe.v1-tc-one": {"capture_id": "gw-abc123"}},
    )
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": []})
        )
    )
    assert client.resolved == ["ex-probe.v1-tc-one"]
    assert result["capture_id"] == "gw-abc123"


async def test_websocket_probe_omits_capture_id_when_not_yet_indexed() -> None:
    client = _GatewayClient(
        result={
            "status": 101,
            "accepted": True,
            "execution_id": "ex-probe.v1-tc-two",
            "server_frames": [],
        },
        by_execution={"ex-probe.v1-tc-two": None},
    )
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": []})
        )
    )
    assert result["success"] is True
    assert "capture_id" not in result


async def test_websocket_probe_still_succeeds_when_resolving_the_capture_id_fails() -> None:
    client = _GatewayClient(
        result={
            "status": 101,
            "accepted": True,
            "execution_id": "ex-probe.v1-tc-three",
            "server_frames": [],
        },
        by_execution={"ex-probe.v1-tc-three": RuntimeError("gateway unavailable")},
    )
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": []})
        )
    )
    assert result["success"] is True
    assert "capture_id" not in result


async def test_websocket_probe_bounds_a_slow_capture_id_lookup(monkeypatch) -> None:
    # The gateway's own probe and lookup calls can each run close to this tool's overall
    # timeout; the lookup has to lose that race on its own terms (a plain, catchable
    # TimeoutError) well before the tool's outer timeout could fire and discard the probe's
    # already-successful result along with it.
    monkeypatch.setattr(tools, "_CAPTURE_ID_LOOKUP_TIMEOUT", 0.01)
    client = _GatewayClient(
        result={
            "status": 101,
            "accepted": True,
            "execution_id": "ex-probe.v1-tc-slow",
            "server_frames": [],
        },
        resolve_delay=1.0,
    )
    ctx = _ctx({"caido_client": client})
    result = json.loads(
        await tools.websocket_probe.on_invoke_tool(
            ctx, json.dumps({"url": "wss://target.invalid/ws", "frames": []})
        )
    )
    assert result["success"] is True
    assert "capture_id" not in result
