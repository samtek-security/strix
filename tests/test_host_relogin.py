# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Host re-login after a role's session was signed out mid-run (recon#3535)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from agents.tool_context import ToolContext

from strix.runtime import auth_preflight as ap
from strix.tools.auth import tool as relogin
from tests.test_auth_preflight_gate import LOGIN, TARGET, FakeBrowser


def _ctx(host: Any) -> ToolContext:
    context = {relogin.HOST_RELOGIN_KEY: host, "agent_id": "agent-7"}
    return ToolContext(
        context=context, tool_name="request_host_relogin", tool_call_id="c", tool_arguments="{}"
    )


async def _call(host: Any, **args: Any) -> dict[str, Any]:
    tool = relogin.request_host_relogin
    return json.loads(await tool.on_invoke_tool(_ctx(host), json.dumps(args)))


class _Host:
    def __init__(self, result: dict[str, Any] | None = None, error: Exception | None = None):
        self.result, self.error = result or {"success": True}, error
        self.calls: list[tuple[str, str]] = []

    async def relogin(self, role: str, *, agent_id: str) -> dict[str, Any]:
        self.calls.append((role, agent_id))
        if self.error is not None:
            raise self.error
        return self.result


def test_the_tool_name_is_the_one_the_instruction_names() -> None:
    assert relogin.request_host_relogin.name == ap.RELOGIN_TOOL


async def test_without_a_host_the_tool_refuses() -> None:
    out = await _call(None, role="admin")
    assert out["success"] is False
    assert "no further authenticated claims" in out["error"]


async def test_the_tool_passes_the_role_and_caller_to_the_host() -> None:
    host = _Host(
        {"success": True, "role": "admin", "state_path": "/workspace/.recon-auth/admin.json"}
    )
    out = await _call(host, role=" admin ")
    assert out["success"] is True
    assert host.calls == [(" admin ", "agent-7")]


async def test_an_empty_role_never_reaches_the_host() -> None:
    host = _Host()
    out = await _call(host, role="  ")
    assert out["success"] is False
    assert host.calls == []


async def test_a_host_error_reports_only_its_type() -> None:
    out = await _call(_Host(error=RuntimeError("password hunter2 refused")), role="admin")
    assert out["success"] is False
    assert "hunter2" not in out["error"]
    assert "RuntimeError" in out["error"]


async def test_relogin_removes_only_this_roles_state_then_signs_in() -> None:
    browser = FakeBrowser()
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = await ap.relogin_role(browser, flow, target_url=TARGET)
    assert result["authenticated"] is True, result
    removed = [c for c in browser.calls if c[0] == "rm"]
    assert removed == [("rm", "-f", "--", f"{ap.AUTH_STATE_DIR}/admin.json")]
    assert browser.calls.index(removed[0]) < next(
        i for i, c in enumerate(browser.calls) if c[3:5] == ("auth", "login")
    )


async def test_relogin_stops_when_the_old_state_cannot_be_removed() -> None:
    class _NoRemove(FakeBrowser):
        async def exec(self, *command: str, **kwargs: Any):
            if command[0] == "rm":
                self.calls.append(command)
                return type("R", (), {"stdout": b"", "stderr": b"", "exit_code": 1})()
            return await super().exec(*command, **kwargs)

    browser = _NoRemove()
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = await ap.relogin_role(browser, flow, target_url=TARGET)
    assert result["authenticated"] is False
    assert browser.sent("auth") == []


def test_the_instruction_says_to_request_a_relogin_not_to_log_in() -> None:
    text = ap.preflight_instruction(
        [{"role": "admin", "session_name": "recon-auth-admin", "authenticated": True}]
    )
    assert "do NOT log in yourself" in text
    assert ap.RELOGIN_TOOL in text
    assert "logout" in text
    assert "only if the re-login fails" in text


async def test_a_failed_relogin_removes_the_state_its_check_saved() -> None:
    browser = FakeBrowser()
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "element_present:Dashboard",
        "username": "a",
    }
    result = await ap.relogin_role(browser, flow, target_url=TARGET)
    assert result["authenticated"] is False
    saved = [i for i, c in enumerate(browser.calls) if c[3:5] == ("state", "save")]
    removed = [i for i, c in enumerate(browser.calls) if c[0] == "rm"]
    assert saved and removed[-1] > saved[-1]
    closed = [
        i
        for i, c in enumerate(browser.calls)
        if c == ("recon-browser", "--session", "recon-admin", "close")
    ]
    assert closed and closed[-1] > saved[-1]


async def test_the_tool_is_offered_only_to_a_run_the_host_signs_in() -> None:
    tool = relogin.request_host_relogin
    assert callable(tool.is_enabled)
    assert tool.is_enabled(_ctx(_Host()), None) is True
    assert tool.is_enabled(_ctx(None), None) is False


def test_the_tool_waits_out_the_longest_mfa_wait() -> None:
    assert ap._safe_mfa_timeout("100000") < relogin.request_host_relogin.timeout_seconds


async def test_a_cancelled_relogin_clears_the_role_session(monkeypatch: Any) -> None:
    browser = FakeBrowser()
    flow = {"role": "admin", "login_url": LOGIN, "username": "a"}

    async def cancelled(*_a: Any, **_k: Any) -> dict[str, Any]:
        raise asyncio.CancelledError

    monkeypatch.setattr(ap, "preflight_role", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await ap.relogin_role(browser, flow, target_url=TARGET)
    assert browser.calls[-2][0] == "rm"
    assert browser.calls[-1] == ("recon-browser", "--session", "recon-admin", "close")
