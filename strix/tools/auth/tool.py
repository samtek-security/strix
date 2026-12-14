# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Host re-login for a role whose session was signed out mid-run.

The host object on the run context (``host_relogin``) holds the brokered credentials and runs
the same deterministic login and check as the preflight. The agent only names the role; it never
sees a password, and the host decides whether another attempt is allowed.
"""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.runtime.auth_preflight import RELOGIN_TIMEOUT


HOST_RELOGIN_KEY = "host_relogin"
_MAX_ROLE = 200


def _fail(error: str) -> str:
    return json.dumps({"success": False, "error": error})


def _host_present(ctx: RunContextWrapper, _agent: Any) -> bool:
    # The registry is process-wide; a scan the host does not sign in never sees the tool.
    return isinstance(ctx.context, dict) and ctx.context.get(HOST_RELOGIN_KEY) is not None


@function_tool(timeout=RELOGIN_TIMEOUT, is_enabled=_host_present)
async def request_host_relogin(ctx: RunContextWrapper, role: str) -> str:
    """Ask the host to sign a role in again after its session was signed out.

    Call this only when a role's session has ended: a page lands on the role's sign-in page, or
    the role's login check fails. The host repeats its own login for the role and rewrites the
    role's saved state file. On success, reload that file into every session you use for the role
    (`recon-browser --session <session> state load <state_path>`) before testing again. On failure,
    make no further authenticated claims for the role. Attempts are limited per role per run.

    Args:
        role: the role name exactly as the host listed it.
    """
    inner: dict[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    host = inner.get(HOST_RELOGIN_KEY)
    if host is None:
        return _fail(
            "host re-login is not available in this run; make no further authenticated "
            "claims for the role"
        )
    # The host matches the role exactly as configured, surrounding spaces included.
    if not (role or "").strip() or len(role) > _MAX_ROLE:
        return _fail(f"role must be 1-{_MAX_ROLE} characters")
    try:
        result = await host.relogin(role, agent_id=str(inner.get("agent_id") or ""))
    except Exception as exc:  # noqa: BLE001 - the text may carry what was typed; the type says enough
        return _fail(
            f"host re-login failed ({type(exc).__name__}); make no further authenticated "
            "claims for the role"
        )
    return json.dumps(result)
