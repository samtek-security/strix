# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Tests for the websocket_probe host-side tool (strix.tools.proxy.tools)."""

from __future__ import annotations

import json
from typing import Any

from agents.tool_context import ToolContext

from strix.tools.proxy import tools


class _GatewayClient:
    _is_gateway_capture = True

    def __init__(
        self, result: dict[str, Any] | None = None, error: Exception | None = None
    ) -> None:
        self._result = result
        self._error = error
        self.calls: list[dict[str, Any]] = []

    async def websocket_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(payload)
        if self._error is not None:
            raise self._error
        assert self._result is not None
        return self._result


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
