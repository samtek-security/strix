# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Host-owned auth preflight (Wave 1a).

Before the agent loop runs, the HOST logs in per role inside the sandbox with the deterministic
recon-browser CLI, VERIFIES the login fail-closed, and hands the agent only the sessions that
actually authenticated. This replaces trusting the agent to log in from prompt text: what the
agent gets is a host-verified fact ("role Admin is authenticated in session recon-admin"), not a
hope.

Why host-owned + verified (per the security review):
- The credential material is already in the container env as ``RECON_CRED_<ROLE>`` (#34) - the
  preflight reads it *inside* the sandbox via ``printenv | ... --password-stdin`` so the secret
  never enters argv, the prompt, or the model context.
- Verification is THREE-part and fail-closed: (1) the semantic ``success_condition`` the operator
  declared, (2) a NON-EMPTY saved session state (real cookies), and (3) a protected post-login
  probe (the target doesn't bounce us back to a login page). A cookie merely being set is not
  enough. A role that fails ANY part is reported unauthenticated - the agent must not make
  authenticated claims for it.
- Each role has its own ``--session`` (``_session_name``) so roles never share cookies
  (``--session-name`` only persists state; it does not isolate), and state is saved to a
  durable run-dir path (not ``/tmp``) for postmortem.

Non-standard flows (custom multi-step / natural-language ``login_steps``) are intentionally NOT
scripted here - recon-browser's ``auth login`` auto-detects standard form fields; anything it
can't handle falls back to the agent's own prompt-driven login. Best-effort throughout: a role
that errors is reported failed, never crashes the scan.

Two extensions on top of the above:

- **Cross-run resume** (``external_state``): the caller (the host, outside this module) may hand
  ``preflight_role``/``run_auth_preflight`` a previously-saved ``storage_state`` blob for a role,
  already freshness-checked by the caller (keyed by tenant/target/role, not this module's
  concern). It is written into the sandbox and run through the SAME 3-part ``_verify`` before
  anything is trusted - an invalid/expired blob falls straight through to a full login, never
  reported authenticated. On ANY successful preflight (fresh login or resume) the result carries
  back the current ``storage_state`` text (``result["storage_state"]``) so the caller can persist
  it for the next run.
- **OIDC/SSO handoff** (OFF by default; ``RECON_AUTH_OIDC_HANDOFF=1`` enables it outside
  production only, and production is gated on per-flow issuer/client_id validation, issue #122
  item 3): a login that redirects to a different origin matching a known identity-provider
  pattern can't be completed by ``recon-browser``'s deterministic form-fill (the target's OWN
  login page is often just a redirect, not a form). Such a role is flagged
  (``result["needs_agent_oidc"]``) rather than just reported failed, with the provider origin
  the agent should complete the provider sign-in in. ``reverify_role`` lets a caller re-run the
  unchanged 3-part check afterward, once the agent believes it has landed on an authenticated
  page - the host verification is never weakened or bypassed for an agent-driven login.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac as _hmac
import io
import json
import logging
import math
import os
import re
import shlex
import shutil
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit, urlunsplit


logger = logging.getLogger(__name__)

# Container-local durable dir for saved session state (survives the scan; not /tmp).
_STATE_DIR = "/workspace/.recon-auth"
AUTH_STATE_DIR = _STATE_DIR  # public alias
# The agent tool that asks the host to sign a signed-out role in again (strix.tools.auth).
RELOGIN_TOOL = "request_host_relogin"
# Where a one-time code goes when the flow declares no otp_selector. CSS, because the browser's
# role lookup misses inputs whose textbox role is implicit.
_CODE_FIELD = (
    'input[autocomplete="one-time-code"], input[type="text"], input[type="tel"], '
    'input[type="number"], input:not([type])'
)
_LOGIN_PAGE_RE = re.compile(r"(login|signin|sign-in|/auth\b|/sso\b|/oauth)", re.I)
_SIGN_IN_HOST_LABEL_RE = re.compile(r"(login|signin|sign-in|auth|sso|oauth)([-0-9].*)?", re.I)
# Fixed, single-tenant identity-provider HOSTNAMES ONLY - Microsoft and Google serve every tenant
# from these exact hosts (a "tenant" there is a path segment, e.g. /common/ or a tenant GUID, not
# a subdomain), so there is no attacker-controlled tenant that could qualify by hostname alone.
# Deliberately EXCLUDES multi-tenant SaaS IdPs (Okta, Auth0, OneLogin, Ping...) where a customer
# gets their OWN subdomain of a shared base domain - a bare suffix match on "okta.com" would let
# an attacker's own paid Okta tenant ("evil.okta.com") qualify just as well as the operator's real
# one. For those, the flow must declare its EXACT tenant subdomain via "oidc_provider_host" -
# matched the same exact/subdomain way, never a substring match against the whole URL (a lookalike
# host like "okta.com.attacker.example" or a path like "https://attacker.example/authorize" must
# NOT match regardless of which list it is checked against).
_KNOWN_OIDC_HOSTS = ("login.microsoftonline.com", "accounts.google.com")


class _ExecResult(Protocol):
    stdout: bytes
    stderr: bytes
    exit_code: int


# The session exposes: async exec(*command, timeout=..., shell=bool) -> ExecResult
ExecFn = Callable[..., Awaitable[_ExecResult]]
# The caller's answer to "may the host open this URL" (the engagement's path exclusions).
UrlAllowed = Callable[[str], bool]


def _text(flow: dict[str, Any], key: str) -> str:
    """A flow field as stripped text. A missing, empty or non-string value (a number or list from
    malformed config) reads as empty rather than raising, so one malformed field can never escape
    the per-role exception boundary or abort preflight for every role."""
    value = flow.get(key)
    return value.strip() if isinstance(value, str) else ""


def _role_of(flow: dict[str, Any]) -> Any:
    """The flow's role. Only a MISSING or empty-string role defaults to "user"; any other value,
    including falsey non-strings (0, False, [], {}), is returned as-is so callers can reject it as
    malformed instead of silently verifying it under the default session."""
    raw = flow.get("role")
    return "user" if raw is None or raw == "" else raw


def _slug(role: str) -> str:
    """CLI/fs-safe per-role name - MUST match activities._role_slug so the env var + session
    names line up with what the credential broker injected."""
    s = "".join(ch if ch.isalnum() else "-" for ch in (role or "role").lower()).strip("-")
    return s or "role"


def _session_name(slug: str) -> str:
    """MUST match the engine's login instructions. "recon-spec-*" belongs to its parallel
    specialists, and a slug never holds "_", so such a role cannot take one of theirs."""
    return f"recon_{slug}" if slug.split("-", maxsplit=1)[0] == "spec" else f"recon-{slug}"


def _cred_env(role: str) -> str:
    """The container env var holding this role's password - MUST match activities._cred_env_name."""
    return "RECON_CRED_" + _slug(role).upper().replace("-", "_")


def _out(res: _ExecResult) -> str:
    try:
        return (res.stdout or b"").decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


async def _run(
    session: Any,
    *cmd: str,
    shell: bool = False,
    timeout: float = 45.0,
) -> tuple[bool, str]:
    """One sandbox exec; returns (ok, stdout_text). Never raises."""
    try:
        res = await session.exec(*cmd, shell=shell, timeout=timeout)
        return res.exit_code == 0, _out(res)
    except Exception:  # noqa: BLE001 - preflight is best-effort; a failed exec is just "not ok"
        logger.exception("auth preflight exec failed: %s", cmd[:1])
        return False, ""


def purge_auth_state_dir(path: str | None = None) -> None:
    """Best-effort host-side delete of the persisted browser auth-state directory.

    Never raises. A symlink is unlinked in place and never followed, so a
    planted `.recon-auth` -> `/workspace` cannot delete the sandbox.
    """
    target = path or _STATE_DIR
    try:
        if not target:
            return
        if os.path.islink(target):  # noqa: PTH114  # Keep raw trailing-slash symlink semantics.
            # Unlink the link only — never rmtree through it. A planted
            # `.recon-auth` -> `/workspace` would otherwise delete the sandbox.
            os.unlink(target)  # noqa: PTH108  # Keep raw trailing-slash path semantics.
            return
        if os.path.isdir(target):  # noqa: PTH112  # Keep raw trailing-slash path semantics.
            shutil.rmtree(target, ignore_errors=True)
        elif os.path.lexists(target):
            os.unlink(target)  # noqa: PTH108  # Keep raw trailing-slash path semantics.
    except Exception:  # noqa: BLE001 - host-side TTL/test helper; never raise
        logger.exception("purge_auth_state_dir failed for %s", target)


async def purge_auth_state(session: Any) -> bool:
    """Best-effort ``rm -rf`` of the sandbox auth-state dir. Never raises."""
    if session is None:
        return False
    try:
        ok, _ = await _run(session, "rm", "-rf", "--", _STATE_DIR)
        return bool(ok)
    except Exception:  # noqa: BLE001 - abort/TTL teardown must not fail cleanup
        logger.exception("purge_auth_state failed")
        return False


def _looks_like_a_session_blob(raw_json: str) -> bool:
    """A cheap HOST-side shape check (parseable JSON with real cookies/origins) before a
    host-supplied blob is ever written into a live sandbox session - keeps obvious garbage from
    touching the browser at all. Not a substitute for ``_verify``'s own check, which is what
    actually gates authentication; this only avoids loading something that can't possibly pass."""
    if not raw_json or not raw_json.strip():
        return False
    try:
        data = json.loads(raw_json)
    except (json.JSONDecodeError, ValueError):
        return False
    return isinstance(data, dict) and (bool(data.get("cookies")) or bool(data.get("origins")))


async def _write_state_file(session: Any, path: str, raw_json: str) -> bool:
    """Write a HOST-provided ``storage_state`` blob into the sandbox at ``path`` via the
    session's own ``write`` (the same file-write primitive ``strix.core.runner``'s
    ``_spill_to_workspace`` already uses, not a shell command) - the blob never crosses an exec
    argv at all, so it can't appear in a HOST-side exec log, a sandbox backend's own exec audit
    trail (e.g. a K8s ``ExecTransportError``), or blow an argv size limit on a large session.
    Never trusts the content's shape: the caller's own ``_verify`` JSON-parse + cookie/origin check
    is what actually gates authentication, so a garbage blob here just fails that check, same as
    any other unreadable state file. Returns False on any failure; never raises."""
    if not raw_json:
        return False
    dirname = path.rsplit("/", 1)[0] or "/"
    await _run(session, "mkdir", "-p", dirname)
    try:
        await session.write(Path(path), io.BytesIO(raw_json.encode("utf-8")))
    except Exception:  # a write failure just means the resume attempt fails
        logger.exception("writing external_state into the sandbox failed")
        return False
    else:
        return True


def _origin(url: str) -> str:
    """scheme://host[:port] built from the parsed hostname and port - never from the raw netloc,
    which carries ``user:password@`` userinfo that must not reach a result or an agent prompt."""
    try:
        parts = urlsplit(url or "")
        host = (parts.hostname or "").lower()
        if not parts.scheme or not host:
            return ""
        if ":" in host:
            host = f"[{host}]"
        port = parts.port
    except ValueError:
        return ""
    return f"{parts.scheme.lower()}://{host}" + (f":{port}" if port else "")


def _may_open(url: str, url_allowed: UrlAllowed | None) -> bool:
    if url_allowed is None:
        return True
    try:
        return bool(url_allowed(url))
    except Exception:  # an exclusion check that cannot answer never admits the URL
        logger.exception("auth preflight URL check failed")
        return False


# The browser adds escapes (a space, a non-ASCII letter) to both sides of a URL comparison,
# so both sides get them; nothing is ever decoded, since ``/api%2Fme`` and ``/api/me`` differ.
_PATH_AS_IS = "/%:@!$&'()*+,;=[]|^\\"
_QUERY_AS_IS = "/?%:@!$&()*+,;=[]|^\\"


def _page_of(url: str) -> tuple[str, str, int | None, str, str] | None:
    try:
        parts = urlsplit(url or "")
        scheme = parts.scheme.lower()
        port = parts.port or {"http": 80, "https": 443}.get(scheme)
    except ValueError:
        return None
    return (
        scheme,
        (parts.hostname or "").lower(),
        port,
        quote(parts.path, safe=_PATH_AS_IS) or "/",
        quote(parts.query, safe=_QUERY_AS_IS),
    )


def _route(url: str) -> tuple[str, str]:
    """(path, fragment route) of a URL, without either query string."""
    parts = urlsplit(url or "")
    return (
        quote(parts.path, safe=_PATH_AS_IS).rstrip("/"),
        quote(parts.fragment.split("?", 1)[0], safe=_PATH_AS_IS).rstrip("/"),
    )


def _fragment(url: str) -> str:
    return quote(urlsplit(url or "").fragment, safe=_PATH_AS_IS + "?#")


def _on_login_page(url: str, login_url: str) -> bool:
    try:
        path, fragment = _route(url)
        current_page, login_page = _page_of(url), _page_of(login_url)
        same = bool(
            current_page
            and login_page
            and current_page[0]
            and current_page[1]
            and current_page[:3] == login_page[:3]
            and (path, fragment) == _route(login_url)
        )
    except ValueError:
        return True
    return same or bool(_LOGIN_PAGE_RE.search(f"{path}#{fragment}"))


def _url_contains(url: str, value: str, login_url: str) -> bool:
    """``value`` in the path or fragment, never the query (``/login?next=/dashboard``) and never
    while still on the login page."""
    if _on_login_page(url, login_url):
        return False
    parts = urlsplit(url)
    fragment = parts.fragment.split("?", 1)[0]
    return value in (f"{parts.path}#{fragment}" if fragment else parts.path)


def _api_ok_url(target_url: str, value: str) -> str:
    parts = urlsplit(target_url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))
    return base + ("" if value.startswith("/") else "/") + value


async def _settle(session: Any, session_name: str) -> None:
    """Let a sign-in that is still loading finish. A page that never goes idle is judged as is."""
    await _run(session, "recon-browser", "--session", session_name, "wait", "--load", "networkidle")


async def _api_ok(
    session: Any,
    flow: dict[str, Any],
    session_name: str,
    probe: str,
    url_allowed: UrlAllowed | None,
) -> bool:
    """The session loads ``probe`` itself, with a 2xx status and no redirect. The status comes from
    the browser's own request log: an opened page alone says nothing, a 401 body opens fine. A 204
    has no page to open, so the browser reports the navigation aborted and stays where it was."""
    if not _may_open(probe, url_allowed):
        return False
    browser = ("recon-browser", "--session", session_name)
    cleared, _ = await _run(session, *browser, "network", "requests", "--clear")
    opened, _ = await _run(session, *browser, "open", probe)
    got, final = await _run(session, *browser, "get", "url")
    final = final.strip()
    listed, out = await _run(
        session, *browser, "network", "requests", "--type", "document", "--json"
    )
    status = _direct_status(out, probe) if cleared and listed else None
    if status is None or not 200 <= status < 300:
        return False
    if status == 204:
        return _landing_in_scope(probe, flow) and not _is_known_provider_url(probe, flow)
    return bool(
        opened
        and got
        and _page_of(final) == _page_of(probe)
        and _landing_in_scope(final, flow)
        and not _is_known_provider_url(final, flow)
    )


async def _api_refuses_anonymous(
    session: Any,
    flow: dict[str, Any],
    session_name: str,
    probe: str,
    url_allowed: UrlAllowed | None,
) -> bool:
    """A browser session that never signed in asks for ``probe`` and gets 401 or 403. If it gets
    anything else, the API answers without credentials and its 2xx proves nothing."""
    if not _may_open(probe, url_allowed):
        return False
    # Role sessions are "recon-<slug>" or "recon_spec-...", and a slug never holds "_", so no role
    # can own this name.
    browser = ("recon-browser", "--session", f"recon_anon_{session_name}")
    # Start empty, and leave nothing behind for a later check to reuse. ``close`` succeeds when
    # there was no session, so a failure means cookies may still be there.
    reset, _ = await _run(session, *browser, "close")
    if not reset:
        return False
    try:
        cleared, _ = await _run(session, *browser, "network", "requests", "--clear")
        await _run(session, *browser, "open", probe)
        listed, out = await _run(
            session, *browser, "network", "requests", "--type", "document", "--json"
        )
        status = _direct_status(out, probe) if cleared and listed else None
        return status in (401, 403) and _landing_in_scope(probe, flow)
    finally:
        await _run(session, *browser, "close")


def _direct_status(log: str, probe: str) -> int | None:
    """The status of the one load of ``probe`` in the request log, or None when there is not exactly
    one or it was redirected. The hops of a redirect share one request id, so a chain that leaves
    and comes back shows there."""
    try:
        documents = json.loads(log)["data"]["requests"]
        loads = [d for d in documents if _page_of(d.get("url", "")) == _page_of(probe)]
        if len(loads) != 1:
            return None
        hops = [d for d in documents if d["requestId"] == loads[0]["requestId"]]
        return int(loads[0]["status"]) if len(hops) == 1 else None
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def _landing_status(log: str, final: str) -> tuple[int | None, bool]:  # noqa: PLR0911, PLR0912  # Each ambiguous frame fails closed.
    """Reject any document denial when the log cannot identify the main frame."""
    try:
        documents = json.loads(log)["data"]["requests"]
        page = _page_of(final)
        if not isinstance(documents, list) or page is None or not page[0] or not page[1]:
            return None, False
        if any(not isinstance(d, dict) for d in documents):
            return 0, True
        statuses = []
        for document in documents:
            if "status" in document:
                try:
                    statuses.append(int(document["status"]))
                except (TypeError, ValueError):
                    return 0, True
        denied = next((status for status in statuses if not 200 <= status < 400), None)
        if denied is not None:
            return denied, True
        if not documents:
            return None, False
        if len(documents) > 1:
            request_id = documents[0].get("requestId")
            if not isinstance(request_id, str) or not request_id:
                return None, False
            if any(d.get("requestId") != request_id for d in documents[1:]):
                return None, False
        document = documents[-1]
        if "status" not in document:
            return None, False
        if _page_of(document.get("url", "")) != page:
            return None, False
        return int(document["status"]), True
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, False


def _sign_in_view(url: str, login_url: str, target_url: str = "") -> bool:
    """The login page, or any URL that names sign-in: an identity provider's host
    (``login.idp.test``), or a view a query selects (``/?view=login``, ``/#/?view=login``)."""
    try:
        parts = urlsplit(url or "")
        host = parts.hostname or ""
        page, target_page = _page_of(url), _page_of(target_url) if target_url else None
    except ValueError:
        return True
    if page is None:
        return True
    own_origin = target_page is not None and page[:3] == target_page[:3]
    rest = url.split(parts.netloc, 1)[-1] if parts.netloc else (url or "")
    return (
        _on_login_page(url, login_url)
        or bool(_LOGIN_PAGE_RE.search(rest))
        or (
            not own_origin
            and any(_SIGN_IN_HOST_LABEL_RE.fullmatch(label) for label in host.split("."))
        )
    )


def _chain_on_origin(log: str, target_url: str) -> bool:
    """Every document the probe loaded is on the target's origin (scheme, host and port)."""
    try:
        documents = json.loads(log)["data"]["requests"]
        target = _page_of(target_url)
        if target is None or not isinstance(documents, list) or not documents:
            return False
        pages = [_page_of(d["url"]) for d in documents]
        return all(page is not None and page[:3] == target[:3] for page in pages)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def _redirected_to_login(log: str, login_url: str, target_url: str = "") -> bool:
    try:
        documents = json.loads(log)["data"]["requests"]
        return any(_sign_in_view(d["url"], login_url, target_url) for d in documents)
    except (ValueError, KeyError, TypeError, AttributeError):
        return True


# The only environment classes the hand-off may run in. Fail closed: a missing, blank or
# unrecognized RECON_ENV_CLASS (including staging, which runs production-like infrastructure) is
# NOT a safe class - an env var alone must never enable credential submission in production.
_OIDC_HANDOFF_ENV_CLASSES = ("dev", "development", "local", "test")


def _oidc_handoff_enabled() -> bool:
    """The agent-driven OIDC hand-off is OFF unless ``RECON_AUTH_OIDC_HANDOFF=1`` is set AND
    ``RECON_ENV_CLASS`` explicitly names a non-production class (dev, development, local, test);
    anything else, including an unset or unrecognized value, refuses it. A host allowlist cannot
    tell an operator's OAuth client from an attacker-registered one on the same provider, so
    production stays closed until per-flow issuer/client_id/redirect validation exists (issue
    #122 item 3). Off, a redirect to an identity provider is an ordinary login failure."""
    if os.environ.get("RECON_AUTH_OIDC_HANDOFF", "0").strip() != "1":
        return False
    if os.environ.get("RECON_ENV_CLASS", "").strip().lower() not in _OIDC_HANDOFF_ENV_CLASSES:
        logger.warning(
            "RECON_AUTH_OIDC_HANDOFF=1 ignored: RECON_ENV_CLASS is not an explicit "
            "non-production class"
        )
        return False
    return True


def _can_prove_login(flow: dict[str, Any]) -> bool:
    """Only a flow with a declared success_condition can ever be proven authenticated after an
    agent-completed sign-in (``reverify_role`` refuses one without), so a hand-off for any other
    flow could never end in an authenticated role and is not offered."""
    return bool(_text(flow, "success_condition"))


def _is_approved_oidc_host(hostname: str, flow: dict[str, Any]) -> bool:
    """Exact match or proper subdomain match only - never a substring match against the whole
    URL, so a lookalike host (``okta.com.attacker.example``) or a path signature on an arbitrary
    host (``https://attacker.example/authorize``) can never pass as an identity provider.

    ``flow["oidc_provider_host"]`` is the only way to approve a multi-tenant SaaS IdP (a
    customer's own Okta/Auth0/OneLogin/Ping subdomain) or any self-hosted/government IdP
    (Login.gov, Azure Government, a CMS agency's own Keycloak/ADFS) - NOT YET REACHABLE from the
    control plane today: ``store.AuthFlow`` (control-plane/internal/store/store.go) has no such
    field, and ``sanitizeAuthFlows`` (control-plane/internal/api/lifecycle.go) rebuilds the
    struct field-by-field, so it would be silently dropped even if submitted. Wiring that field
    through belongs with the already-held "fully declarative auth config" design pass (issue
    #122's third item), not bolted on here - this hatch is ready for it, callable directly today
    by anything that builds a flow dict itself (tests, a future internal caller)."""
    hostname = _norm_host(hostname)
    if not hostname or not _in_signed_scope(hostname, flow):
        return False

    def _matches(host: str) -> bool:
        return hostname == host or hostname.endswith("." + host)

    declared = _norm_host(_text(flow, "oidc_provider_host"))
    if declared and _matches(declared):
        return True
    return any(_matches(host) for host in _KNOWN_OIDC_HOSTS)


def _norm_host(value: str, *, keep_leading_dot: bool = False) -> str:
    """Lowercase a host or signed scope entry and drop what never changes WHICH host it names: a
    trailing dot, a ``:port`` suffix and IPv6 brackets. The signed scope accepts those forms, so
    the matcher must too or a valid in-scope landing is rejected. A leading dot (the subdomain
    wildcard) is kept for scope entries."""
    host = (value or "").strip().lower()
    dotted = keep_leading_dot and host.startswith(".")
    host = host.lstrip(".")
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.rstrip(".")
    return ("." + host) if dotted and host else host


def _in_signed_scope(hostname: str, flow: dict[str, Any]) -> bool:
    """The provider host must ALSO be inside the engagement's signed in-scope host list, carried
    on the flow as ``scope_hosts`` (the compiled config's ``allow_hosts``; a leading dot covers
    that domain and every subdomain, a plain entry matches exactly - the same rule the agent's
    login redirect guard states). No list means nothing is approved: fail closed, never infer
    scope from the identity provider's own name."""
    entries = flow.get("scope_hosts")
    if not isinstance(entries, (list, tuple)):
        return False
    host = _norm_host(hostname)
    for raw in entries:
        entry = _norm_host(str(raw), keep_leading_dot=True)
        if not entry:
            continue
        if entry.startswith("."):
            bare = entry[1:]
            if bare and (host == bare or host.endswith(entry)):
                return True
        elif host == entry:
            return True
    return False


def _is_https_approved_provider(url: str, flow: dict[str, Any]) -> bool:
    try:
        parts = urlsplit(url or "")
    except ValueError:
        return False
    return parts.scheme.lower() == "https" and _is_approved_oidc_host(
        (parts.hostname or "").lower(), flow
    )


def _looks_like_oidc_redirect(login_url: str, current_url: str, flow: dict[str, Any]) -> bool:
    """A login that lands on a DIFFERENT, HTTPS, APPROVED identity-provider host is an OIDC/SSO
    hand-off the deterministic form-login can't complete - distinct from simply being bounced back
    to the target's own login page (``_LOGIN_PAGE_RE``), which is an ordinary failure. HTTPS and an
    approved host (a known enterprise IdP, or the flow's own declared ``oidc_provider_host``) are
    both required: this directs the agent to submit live credentials/TOTP there, so an unapproved
    or unencrypted host must never qualify, no matter what the path looks like."""
    try:
        current = urlsplit(current_url or "")
    except ValueError:
        return False
    if current.scheme.lower() != "https":
        return False
    login_origin, current_origin = _origin(login_url), _origin(current_url)
    if not current_origin or current_origin == login_origin:
        return False
    return _is_approved_oidc_host((current.hostname or "").lower(), flow)


async def _check_oidc_handoff(
    session: Any,
    session_name: str,
    login_url: str,
    flow: dict[str, Any],
) -> dict[str, Any] | None:
    """Check whether we are sitting on an approved external identity provider's page rather than
    just having failed. Returns an enrichment dict (``needs_agent_oidc``, ``oidc_provider_url``)
    or None when this isn't an OIDC hand-off."""
    if not _oidc_handoff_enabled() or not _can_prove_login(flow):
        return None
    ok_url, cur_url = await _run(session, "recon-browser", "--session", session_name, "get", "url")
    if ok_url and cur_url and _looks_like_oidc_redirect(login_url, cur_url, flow):
        # Origin only, never the full URL: a real provider redirect can carry a one-time
        # sessionToken/login_hint/etc in its query string, and this value lands in the result,
        # the agent prompt and (via preflight_instruction) the model context - the agent already
        # has the full URL in its own live browser session if it needs it.
        return {"needs_agent_oidc": True, "oidc_provider_url": _origin(cur_url)}
    return None


def _oidc_handoff_reason(provider_url: str, session_name: str) -> str:
    return (
        f"login redirected to an external identity provider at {provider_url} - the "
        f"deterministic form login can't complete this; the agent must sign in through the "
        f"provider in session '{session_name}' and stop at any consent screen"
    )


def _parse_success_condition(cond: str) -> tuple[str, str]:
    """('url_contains:/dashboard') -> ('url_contains', '/dashboard'). '' -> ('', '')."""
    cond = (cond or "").strip()
    if ":" in cond:
        kind, _, val = cond.partition(":")
        return kind.strip().lower(), val.strip()
    return (cond.lower(), "") if cond else ("", "")


async def _do_login(
    session: Any,
    flow: dict[str, Any],
    slug: str,
    session_name: str,
    username: str,
    pre_submit: Callable[[], Awaitable[None]] | None = None,
) -> tuple[bool, str]:
    """Deterministic form login via recon-browser's auth vault. The password is piped from the
    container env over stdin, never placed in argv. ``pre_submit`` (if given) runs AFTER the
    recipe is stored but immediately BEFORE the actual submit - the tightest point to snapshot a
    mailbox baseline so the email-MFA window between baseline and the code being sent is minimal.
    Returns (ran_ok, note)."""
    env = _cred_env(flow.get("role") or "")
    login_url = _text(flow, "login_url")
    # The ONLY shell (pipe) command - shlex.quote every interpolated operator value.
    save_cmd = (
        f"printenv {shlex.quote(env)} | recon-browser --session {shlex.quote(session_name)} "
        f"auth save {shlex.quote(slug)} --url {shlex.quote(login_url)} "
        f"--username {shlex.quote(username)} --password-stdin"
    )
    saved_ok, _ = await _run(session, save_cmd, shell=True)
    if not saved_ok:
        return False, "recon-browser auth save failed (login recipe not stored)"
    if pre_submit is not None:
        await pre_submit()
    login_ok, out = await _run(
        session, "recon-browser", "--session", session_name, "auth", "login", slug
    )
    if not login_ok:
        # Do NOT surface raw CLI stdout in the reason: it is persisted + shown to the agent, and a
        # failing auth CLI can echo the vault/credential material. Log detail at debug only.
        logger.debug("auth login failed for %s (stdout suppressed, %d bytes)", slug, len(out))
    return login_ok, "auth login ok" if login_ok else "auth login failed (see host debug log)"


def _is_known_provider_url(url: str, flow: dict[str, Any]) -> bool:
    """True when the URL's host is a known (or flow-declared) identity provider, scope aside.
    Used to refuse a verification that ENDED on a provider: provider cookies make saved_state true
    and a provider page avoids the login-page pattern, but that is not an application session.
    Hosts are normalized (case, trailing dot, port) so ``accounts.google.com.`` cannot slip by."""
    try:
        host = _norm_host(urlsplit(url or "").hostname or "")
    except ValueError:
        return False
    declared = _norm_host(_text(flow, "oidc_provider_host"))
    hosts = _KNOWN_OIDC_HOSTS + ((declared,) if declared else ())
    return bool(host) and any(host == h or host.endswith("." + h) for h in hosts)


def _landing_in_scope(url: str, flow: dict[str, Any]) -> bool:
    """True when the flow carries NO scope key (behavior unchanged), or the URL's host is inside
    it; a scope that is present but not a list fails closed. Applied to EVERY page a
    verification ends on - the starting page, the protected probe's final URL and the api_ok
    final URL - so a redirect out of scope can never prove a session or have its state
    persisted."""
    if flow.get("scope_hosts") is None:
        return True
    if not isinstance(flow["scope_hosts"], (list, tuple)):
        return False  # a scope was supplied but is malformed: never read that as "no scope"
    try:
        host = (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return False
    return _in_signed_scope(host, flow)


async def _read_state(session: Any, session_name: str, state_path: str) -> str:
    """Save the browser's storage state and return it as text, but only if it is a PARSEABLE
    storage-state with real cookies (or localStorage origins); anything else - a failed save or
    read, non-JSON, an empty cookie jar - returns "". No string-substring fallback: a bogus file
    must not count as a session."""
    save_ok, _ = await _run(
        session, "recon-browser", "--session", session_name, "state", "save", state_path
    )
    cat_ok, cat = await _run(session, "cat", state_path)
    if not (save_ok and cat_ok):
        return ""
    try:
        data = json.loads(cat)
    except (json.JSONDecodeError, ValueError):
        return ""
    ok = isinstance(data, dict) and (bool(data.get("cookies")) or bool(data.get("origins")))
    return cat if ok else ""


# Query visibility in the browser. Its count command treats unsupported selectors as zero.
_LOGIN_FORM_JS = (
    'Array.from(document.querySelectorAll("input[type=password]"))'
    '.some(x => x.getClientRects().length > 0 && getComputedStyle(x).visibility !== "hidden")'
)


async def visible_sign_in_form(session: Any, session_name: str) -> bool | None:
    ok, result = await _run(
        session, "recon-browser", "--session", session_name, "eval", _LOGIN_FORM_JS
    )
    if not ok or result.strip() not in ("true", "false"):
        return None
    return result.strip() == "true"


async def _verify(  # noqa: PLR0912, PLR0915  # Independent authentication gates fail closed.
    session: Any,
    flow: dict[str, Any],
    session_name: str,
    state_path: str,
    target_url: str,
    url_allowed: UrlAllowed | None = None,
) -> dict[str, Any]:
    """Three-part fail-closed verification. Returns checks and authentication status."""
    checks: dict[str, Any] = {}

    # A session that is still sitting on an identity provider is not an application session, and
    # a provider page can satisfy url_contains/element_present while provider cookies satisfy
    # saved_state. Look BEFORE any probe navigates away, and fail everything if so.
    await _settle(session, session_name)
    on_page, current = await _run(session, "recon-browser", "--session", session_name, "get", "url")
    out_of_scope = bool(on_page) and not _landing_in_scope(current, flow)
    if not on_page or out_of_scope or _is_known_provider_url(current, flow):
        # Fail closed: if the page cannot even be read, we cannot tell that this is not still the
        # provider, and every later check could pass on it.
        return {
            "authenticated": False,
            "state_text": "",
            "checks": {
                "on_identity_provider": bool(on_page) and not out_of_scope,
                "saved_state": False,
                "protected_probe": False,
            },
        }

    # A URL may stay unchanged after an in-place login. Refuse if the form is still
    # visible, or if the browser cannot establish that it is absent.
    if await visible_sign_in_form(session, session_name) is not False:
        return {"authenticated": False, "state_text": "", "checks": {"sign_in_form": True}}

    # (2) NON-EMPTY saved session state (real cookies). This is the AUTHENTICATION GATE, so it is
    # read BEFORE any probe navigates: opening a public target page can itself set an anonymous
    # cookie, and a gate evaluated after that would turn "the site gave us a cookie" into proof
    # of login. (The state handed back for persistence is refreshed after the probes, below.)
    pre_state = await _read_state(session, session_name, state_path)
    cookies_ok = bool(pre_state)
    checks["saved_state"] = cookies_ok

    # (1) semantic success_condition the operator declared.
    raw_condition = flow.get("success_condition")
    # A condition that is PRESENT but not text (a number, list) is a declared gate we cannot
    # evaluate: fail closed, never read it as "absent" and fall back to the weaker probe.
    malformed_condition = raw_condition is not None and not isinstance(raw_condition, str)
    declared = bool(_text(flow, "success_condition")) or malformed_condition
    kind, val = _parse_success_condition(_text(flow, "success_condition"))
    success_ok: bool | None = None
    if kind == "url_contains" and val:
        ok, url = await _run(session, "recon-browser", "--session", session_name, "get", "url")
        success_ok = ok and _url_contains(url.strip(), val, _text(flow, "login_url"))
    elif kind == "element_present" and val:
        ok, snap = await _run(session, "recon-browser", "--session", session_name, "snapshot", "-i")
        success_ok = ok and val.lower() in snap.lower()
    elif kind == "api_ok" and val and target_url:
        success_ok = await _api_ok(
            session, flow, session_name, _api_ok_url(target_url, val), url_allowed
        )
    elif declared:
        # A condition WAS declared but we can't evaluate it (unknown kind / empty value). Fail
        # closed - never silently downgrade a declared gate to probe-only.
        success_ok = False
    if success_ok is not None:
        checks["success_condition"] = success_ok

    # (3) protected probe: load the target under the session; authenticated => not bounced to login.
    probe_ok = False
    if target_url and _may_open(target_url, url_allowed):
        browser = ("recon-browser", "--session", session_name)
        had_url, before = await _run(session, *browser, "get", "url")
        cleared, _ = await _run(session, *browser, "network", "requests", "--clear")
        ok, _ = await _run(session, *browser, "open", target_url)
        await _settle(session, session_name)
        got, url = await _run(session, *browser, "get", "url")
        listed, log = await _run(
            session, *browser, "network", "requests", "--type", "document", "--json"
        )
        status, status_matches = (
            _landing_status(log, url) if cleared and listed and got else (None, False)
        )
        # Leave the document first: reloading a POST-backed login can submit it again.
        if (
            had_url
            and got
            and status is None
            and _page_of(before) == _page_of(target_url)
            and _fragment(before) != _fragment(target_url)
            and _page_of(url) == _page_of(target_url)
            and _fragment(url) == _fragment(target_url)
        ):
            blanked, _ = await _run(session, *browser, "open", "about:blank")
            blank_read, blank_url = await _run(session, *browser, "get", "url")
            cleared, _ = await _run(session, *browser, "network", "requests", "--clear")
            reopened = False
            if blanked and blank_read and blank_url.strip() == "about:blank" and cleared:
                reopened, _ = await _run(session, *browser, "open", target_url)
            await _settle(session, session_name)
            got, url = await _run(session, *browser, "get", "url")
            listed, log = await _run(
                session, *browser, "network", "requests", "--type", "document", "--json"
            )
            status, status_matches = (
                _landing_status(log, url) if cleared and listed and got else (None, False)
            )
            ok = bool(
                ok
                and reopened
                and got
                and status is not None
                and status_matches
                and 200 <= status < 400
                and _page_of(url) == _page_of(target_url)
                and _fragment(url) == _fragment(target_url)
                and kind == "element_present"
                and success_ok is True
            )
        # Positive proof only: the probe lands when it can show it reached the protected
        # target signed in, never because it failed to spot a sign-in screen.
        final_page, target_page = _page_of(url), _page_of(target_url)
        on_target = bool(
            final_page
            and target_page
            and final_page[:3] == target_page[:3]
            and _route(url)[0] == _route(target_url)[0]
            and final_page[4] == target_page[4]
            and _fragment(url) == _fragment(target_url)
        )
        checks["probe_chain_on_target_origin"] = _chain_on_origin(log, target_url)
        checks["probe_on_target"] = on_target
        # Only proof taken now counts: an element the operator named on the landing, or the
        # configured API answering this session and refusing a session without credentials.
        checks["probe_success_proof_declared"] = kind in ("element_present", "api_ok") and bool(val)
        form_absent = await visible_sign_in_form(session, session_name) is False
        probe_ok = bool(
            ok
            and got
            and status is not None
            and 200 <= status < 300
            and status_matches
            and on_target
            and checks["probe_chain_on_target_origin"]
            and checks["probe_success_proof_declared"]
            and not _sign_in_view(url, _text(flow, "login_url"), target_url)
            and not _redirected_to_login(log, _text(flow, "login_url"), target_url)
            and not _is_known_provider_url(url, flow)
            and _landing_in_scope(url, flow)
            and form_absent
        )
        if probe_ok and kind == "element_present":
            fresh, snapshot = await _run(session, *browser, "snapshot", "-i")
            probe_ok = fresh and val.lower() in snapshot.lower()
        elif probe_ok and kind == "api_ok":
            api_url = _api_ok_url(target_url, val)
            checks["probe_api_ok"] = await _api_ok(
                session, flow, session_name, api_url, url_allowed
            )
            checks["probe_api_refuses_anonymous"] = await _api_refuses_anonymous(
                session, flow, session_name, api_url, url_allowed
            )
            probe_ok = checks["probe_api_ok"] and checks["probe_api_refuses_anonymous"]
    checks["protected_probe"] = probe_ok

    # Fail-closed: require saved state AND (the declared success condition, or the probe when none
    # was declared) AND the protected probe. Any missing signal => not authenticated.
    sem_ok = checks.get("success_condition", probe_ok)
    authenticated = bool(cookies_ok and sem_ok and probe_ok)
    state_text = ""
    if authenticated:
        # Only now that every gate has passed: re-save so the state handed back for cross-run
        # persistence reflects the FINAL session (a probe can rotate a cookie or seed
        # localStorage). It never feeds the gate above; if the refresh is unusable, keep the
        # pre-probe state that did pass it.
        state_text = await _read_state(session, session_name, state_path) or pre_state
    return {"authenticated": authenticated, "checks": checks, "state_text": state_text}


_MFA_TIMEOUT_MAX = 600.0
# A re-login runs the whole login, the longest MFA wait and the 3-part check.
RELOGIN_TIMEOUT = _MFA_TIMEOUT_MAX + 300.0


def _safe_mfa_timeout(raw: str | None, default: float = 90.0) -> float:
    """Parse RECON_IMAP_TIMEOUT into a FINITE, bounded wait (guarded so a malformed/inf value
    can't raise past the poller's fail-closed handler or spin the poll loop forever)."""
    try:
        v = float(raw) if raw and raw.strip() else default
    except (TypeError, ValueError):
        return default
    if not math.isfinite(v):
        return default
    return max(1.0, min(v, _MFA_TIMEOUT_MAX))


async def _complete_email_mfa(  # noqa: PLR0911  # Each unsafe MFA outcome is rejected explicitly.
    session: Any,
    flow: dict[str, Any],
    session_name: str,
    since_epoch: float,
    target_url: str,
    baseline: Any,
    url_allowed: UrlAllowed | None = None,
) -> tuple[bool, str]:
    """Complete an email second factor after the form login triggered it.

    The mailbox is polled HOST-SIDE (the credential stays off the sandbox, and the poll
    doesn't need to cross the scoped egress gateway); the retrieved factor is then applied
    IN the browser session:
      - magic-link -> ``recon-browser open <link>`` (only when its origin matches the target).
      - OTP code   -> fill the code field (operator ``otp_selector`` if given, else a
        single-textbox heuristic) and submit with Enter.
    Freshness is guaranteed by the pre-login UID baseline (only messages delivered after login
    are considered), so a stale/pre-planted code is never reused. Returns (ok, note);
    never raises."""
    from strix.runtime import mailbox as mb  # noqa: PLC0415  # Load only for MFA.

    cfg = mb.config_from_env()
    if not cfg.configured:
        return (
            False,
            "email MFA required but no mailbox configured (set RECON_IMAP_HOST/USER/PASSWORD)",
        )
    if baseline is None or not getattr(baseline, "ok", False):
        return (
            False,
            (
                "email MFA: could not baseline the mailbox before login "
                "(IMAP unreachable?) - failing closed"
            ),
        )
    query = mb.build_query(
        flow,
        since_epoch,
        baseline=baseline,
        allowed_origins=mb.origins_for_target(target_url),  # magic-link must point at the target
        # An unparseable target rejects every link.
        require_link_origin=True,
        timeout_s=_safe_mfa_timeout(os.environ.get("RECON_IMAP_TIMEOUT")),
    )
    # imaplib is blocking; run it off the event loop so heartbeats/other roles aren't stalled.
    factor = await asyncio.to_thread(mb.poll_for_factor, cfg, query)
    if not factor.found:
        return False, "email MFA: no code/link arrived in the mailbox within the wait window"
    if factor.link:
        if not _may_open(factor.link, url_allowed):
            return False, "email MFA: the magic link is on an excluded path"
        ok, _ = await _run(session, "recon-browser", "--session", session_name, "open", factor.link)
        return ok, (
            "email MFA: magic-link opened" if ok else "email MFA: failed to open magic-link"
        )
    problem = await _enter_code(session, flow, session_name, lambda: factor.otp)
    if problem:
        return False, f"email MFA: {problem}"
    return True, "email MFA: OTP entered"


async def _count(session: Any, session_name: str, selector: str) -> int:
    ok, out = await _run(
        session, "recon-browser", "--session", session_name, "get", "count", selector
    )
    try:
        return int(out.strip()) if ok else -1
    except ValueError:
        return -1


async def _enter_code(
    session: Any,
    flow: dict[str, Any],
    session_name: str,
    code: Callable[[], str],
) -> str:
    """Fill and submit a one-time code. Returns "" or what stopped it. ``code`` is read only once
    the page is ready, so waiting for it cannot use up a time-based code's window."""
    await _settle(session, session_name)
    selector = _text(flow, "otp_selector")
    if not selector:
        # A rejected password leaves the login form up; typing the code into its username box would
        # submit a second attempt and count toward a lockout.
        if await _count(session, session_name, 'input[type="password"]') != 0:
            return "the page still asks for a password, so no code was entered"
        if await _count(session, session_name, _CODE_FIELD) != 1:
            return "could not find a single code field (set otp_selector on the auth flow)"
        selector = _CODE_FIELD
    filled, _ = await _run(
        session, "recon-browser", "--session", session_name, "fill", selector, code()
    )
    if not filled:
        return "could not fill the code field (set otp_selector on the auth flow)"
    await _run(session, "recon-browser", "--session", session_name, "press", "Enter")
    return ""


def _totp_code(
    seed: str, *, now: float | None = None, step: int = 30, digits: int = 6
) -> str | None:
    """P7 host-side deterministic TOTP code (RFC 6238) from a base32 seed, stdlib only (no pyotp).

    Removes the LLM from the TOTP step: the seed is brokered HOST-SIDE
    (RECON_TOTP_<ROLE> env, set by
    the control plane from the data-collection form, never echoed to the agent), the code is derived
    deterministically, and the preflight fills + submits it exactly like the email-OTP path. Returns
    None on a malformed/absent seed (fail closed -> the agent prompts for it as before)."""
    raw = (seed or "").strip().replace(" ", "")
    if not raw:
        return None
    try:
        key = base64.b32decode(raw.upper() + "=" * (-len(raw) % 8))
    except (ValueError, binascii.Error):
        return None
    counter = int((now if now is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = _hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


async def _complete_totp(
    session: Any,
    flow: dict[str, Any],
    session_name: str,
    seed: str,
) -> tuple[bool, str]:
    """Complete a TOTP second factor deterministically, HOST-SIDE. The caller passes the role's
    brokered seed; it never crosses to the agent and is never logged. Returns (ok, note); never
    raises. Fail-closed: a missing or malformed seed returns False."""
    if not _totp_code(seed):
        return False, "TOTP MFA: no valid seed for this role (set it via the data-collection form)"
    problem = await _enter_code(session, flow, session_name, lambda: _totp_code(seed) or "")
    if problem:
        return False, f"TOTP MFA: {problem}"
    return True, "TOTP MFA: code entered"


@dataclass(frozen=True)
class _RoleCtx:
    """What every step of one role's preflight shares."""

    session: Any
    flow: dict[str, Any]
    role: str
    slug: str
    session_name: str
    state_path: str
    login_url: str
    target_url: str
    url_allowed: UrlAllowed | None = None
    totp_seed: str = ""


async def _verify_ctx(ctx: _RoleCtx) -> dict[str, Any]:
    return await _verify(
        ctx.session, ctx.flow, ctx.session_name, ctx.state_path, ctx.target_url, ctx.url_allowed
    )


def _accept(result: dict[str, Any], ver: dict[str, Any], reason: str) -> dict[str, Any]:
    """Record a verification that passed all three checks."""
    result["checks"] = ver["checks"]
    result["authenticated"] = True
    result["storage_state"] = ver.get("state_text", "")
    result["reason"] = reason
    return result


async def _resume_from_host_state(
    ctx: _RoleCtx,
    result: dict[str, Any],
    external_state: str | None,
    can_prove: bool,
) -> dict[str, Any] | None:
    """Try the HOST-supplied ``external_state`` blob: load it into the live session and run the
    SAME 3-part check before trusting it. A clearly-garbage/tampered blob is rejected before it
    ever reaches the sandbox. The caller resets the browser if verification fails, before
    attempting another login.
    Returns the accepted result, or None to fall through to the normal login."""
    if not (external_state and can_prove and _looks_like_a_session_blob(external_state)):
        return None
    try:
        if not await _write_state_file(ctx.session, ctx.state_path, external_state):
            return None
        result["_state_load_attempted"] = True
        load_ok, _ = await _run(
            ctx.session,
            "recon-browser",
            "--session",
            ctx.session_name,
            "state",
            "load",
            ctx.state_path,
        )
        # An empty or expired jar must not be navigated with: opening even a public page can set
        # an anonymous cookie that would then look like a session.
        if not (load_ok and await _read_state(ctx.session, ctx.session_name, ctx.state_path)):
            return None
        # "state load" restores cookies/local-storage but leaves the browser wherever it already
        # was (a fresh session starts blank) - navigate to the target BEFORE verifying, or
        # success_condition's url_contains/element_present would evaluate against nothing.
        await _run(
            ctx.session, "recon-browser", "--session", ctx.session_name, "open", ctx.target_url
        )
        ver = await _verify_ctx(ctx)
        if ver.get("authenticated"):
            return {
                **_accept(result, ver, "resumed from host-persisted session (no re-login)"),
                "resumed": True,
            }
    except Exception:  # resume is best-effort; never block the full login
        logger.exception("external-state resume failed for role %s", ctx.role)
    return None


async def _resume_from_local_state(
    ctx: _RoleCtx,
    result: dict[str, Any],
    can_prove: bool,
) -> dict[str, Any] | None:
    """P7 cross-run session resume (opt-in): if a storage_state from a PRIOR run of this role
    persists at state_path + RECON_AUTH_STATE_RESUME=1, load it + verify BEFORE the form login. A
    valid session skips the login; an expired/invalid one falls through. Freshness guard: the
    state file's mtime must be within RECON_AUTH_STATE_TTL_HOURS (default 12) so a stale cookie
    never masks a rotated credential. Fail-closed: a load/verify failure is non-fatal."""
    if os.environ.get("RECON_AUTH_STATE_RESUME", "0") != "1":
        return None
    try:
        stale = True
        try:
            age_h = (time.time() - os.path.getmtime(ctx.state_path)) / 3600.0  # noqa: PTH204  # Preserve raw path semantics.
            ttl_h = float(os.environ.get("RECON_AUTH_STATE_TTL_HOURS", "12"))
            stale = age_h > ttl_h
        except (OSError, ValueError):
            stale = True
        if stale or not can_prove:
            return None
        result["_state_load_attempted"] = True
        load_ok, _ = await _run(
            ctx.session,
            "recon-browser",
            "--session",
            ctx.session_name,
            "state",
            "load",
            ctx.state_path,
        )
        if not (load_ok and await _read_state(ctx.session, ctx.session_name, ctx.state_path)):
            return None
        await _run(
            ctx.session, "recon-browser", "--session", ctx.session_name, "open", ctx.target_url
        )
        ver = await _verify_ctx(ctx)
        if ver.get("authenticated"):
            return {
                **_accept(result, ver, "resumed from persisted storage_state (no re-login)"),
                "resumed": True,
            }
    except Exception:  # noqa: BLE001 - resume is best-effort; never block the full login
        pass
    return None


def _login_url_is_idp(flow: dict[str, Any], login_url: str) -> bool:
    try:
        parsed = urlsplit(login_url)
        return bool(
            _oidc_handoff_enabled()
            and _can_prove_login(flow)
            and parsed.scheme.lower() == "https"
            and _is_approved_oidc_host((parsed.hostname or "").lower(), flow)
        )
    except ValueError:  # a malformed login_url just means "not an IdP" - never raise from here
        return False


async def _direct_idp_entry(ctx: _RoleCtx, result: dict[str, Any]) -> dict[str, Any] | None:
    """The target's login_url IS the identity provider - a direct SSO entry point, not a redirect
    seen partway through a form-fill. Checked only AFTER both resume paths had their chance and
    before the form-fill, which has no target-side form to find on a provider page. Open it in
    the named session first (the agent continues in that session) and hand off only if the open
    worked AND the browser is still on an approved HTTPS provider afterward; a failed open, or an
    existing provider session that bounces straight back to a callback, is an ordinary login."""
    opened, _ = await _run(
        ctx.session, "recon-browser", "--session", ctx.session_name, "open", ctx.login_url
    )
    if not opened:
        return None
    got_url, final_url = await _run(
        ctx.session, "recon-browser", "--session", ctx.session_name, "get", "url"
    )
    if got_url and _is_https_approved_provider(final_url, ctx.flow):
        result["needs_agent_oidc"] = True
        result["oidc_provider_url"] = _origin(final_url)
        result["reason"] = _oidc_handoff_reason(_origin(final_url), ctx.session_name)
        return result
    if _text(ctx.flow, "success_condition"):
        # The open landed somewhere else (typically the target's callback because an existing SSO
        # session redirected straight back). That may already be a valid session with no login
        # form left to fill: run the same 3-part check on the landing before a form login.
        ver = await _verify_ctx(ctx)
        if ver.get("authenticated"):
            return _accept(result, ver, "verified via an existing provider session (no re-login)")
    return None


async def _handoff_if_at_idp(ctx: _RoleCtx, result: dict[str, Any]) -> dict[str, Any] | None:
    """If the browser is sitting on an approved identity provider right now, mark the role for the
    agent hand-off. Called at each point BEFORE a verify, never after one: ``_verify``'s probes
    move the browser away from the provider's page."""
    oidc = await _check_oidc_handoff(ctx.session, ctx.session_name, ctx.login_url, ctx.flow)
    if not oidc:
        return None
    result.update(oidc)
    result["reason"] = _oidc_handoff_reason(oidc["oidc_provider_url"], ctx.session_name)
    return result


async def _login_and_verify(ctx: _RoleCtx, result: dict[str, Any]) -> dict[str, Any]:
    """The deterministic form login, the MFA step, and the 3-part verification."""
    flow = ctx.flow
    # username is the label half of the "<role>:<label>" cred key, surfaced on the flow.
    username = _text(flow, "username") or _text(flow, "label")
    # For an email second factor, snapshot the mailbox (UIDNEXT, UIDVALIDITY) baseline right
    # before the login SUBMIT (via the _do_login pre_submit hook, after the recipe is stored),
    # so only a message DELIVERED after is ever consumed and a spoofed Date / pre-planted message
    # can't be mistaken for this login's code. login_started is a weak secondary Date bound only.
    is_email_mfa = _text(flow, "mfa").lower() == "email"
    is_totp_mfa = _text(flow, "mfa").lower() == "totp"
    login_started = time.time()
    email_baseline = None
    pre_submit = None
    if is_email_mfa:
        from strix.runtime import mailbox as mb  # noqa: PLC0415  # Load only for MFA.

        async def _snapshot_baseline() -> None:
            nonlocal email_baseline
            email_baseline = await asyncio.to_thread(mb.uid_baseline, mb.config_from_env())

        pre_submit = _snapshot_baseline

    async def _fail_or_handoff(reason: str) -> dict[str, Any]:
        # The target's login page - or its MFA step - can itself be where the OIDC redirect
        # happens, so a failure is checked for a hand-off before it is reported as a failure.
        handoff = await _handoff_if_at_idp(ctx, result)
        if handoff is not None:
            return handoff
        result["reason"] = reason
        return result

    ran, note = await _do_login(
        ctx.session, flow, ctx.slug, ctx.session_name, username, pre_submit=pre_submit
    )
    if not ran:
        return await _fail_or_handoff(note)
    # The target's OWN login form may have succeeded while ALSO being just step one of an OIDC
    # flow (the redirect to the provider happens right after): check before MFA or verify run.
    early = await _handoff_if_at_idp(ctx, result)
    if early is not None:
        return early
    if is_email_mfa or is_totp_mfa:
        if is_email_mfa:
            mfa_ok, mfa_note = await _complete_email_mfa(
                ctx.session,
                flow,
                ctx.session_name,
                login_started,
                ctx.target_url,
                email_baseline,
                ctx.url_allowed,
            )
        else:
            mfa_ok, mfa_note = await _complete_totp(
                ctx.session, flow, ctx.session_name, ctx.totp_seed
            )
        if not mfa_ok:
            return await _fail_or_handoff(mfa_note)
        # A SUCCESSFUL OTP submit or magic-link open can itself land on an identity provider
        # (command-level success, redirect afterward): check before _verify navigates away.
        after_mfa = await _handoff_if_at_idp(ctx, result)
        if after_mfa is not None:
            return after_mfa
    ver = await _verify_ctx(ctx)
    result["checks"] = ver["checks"]
    result["authenticated"] = ver["authenticated"]
    if ver["authenticated"]:
        result["storage_state"] = ver.get("state_text", "")
        result["reason"] = "verified"
    else:
        result["reason"] = f"login ran but verification failed: {ver['checks']}"
    return result


async def preflight_role(  # noqa: PLR0911  # Each invalid role state fails closed at its own gate.
    session: Any,
    flow: dict[str, Any],
    *,
    target_url: str,
    external_state: str | None = None,
    url_allowed: UrlAllowed | None = None,
    totp_seed: str = "",
) -> dict[str, Any]:
    """Log in + verify ONE role. Returns a result dict (never raises).

    ``external_state`` (optional): a HOST-supplied, previously-saved ``storage_state`` blob for
    THIS role, already freshness-checked by the caller (keying by tenant/target/role is the
    caller's concern, not this module's). Tried first via the same fail-closed ``_verify`` as
    everything else - an invalid/expired blob falls straight through to the normal login below,
    never reported authenticated on its own say-so.

    ``url_allowed``: asked about every URL the host itself would open. A role whose login page,
    target or ``api_ok`` URL it refuses is reported failed with ``blocked`` and nothing is sent.
    ``totp_seed``: the role's base32 seed for ``mfa: totp``."""
    role = _role_of(flow)
    if not isinstance(role, str):
        return {
            "role": str(role),
            "session_name": "",
            "state_path": "",
            "authenticated": False,
            "checks": {},
            "reason": "malformed auth flow: role must be a string",
        }
    slug = _slug(role)
    ctx = _RoleCtx(
        session=session,
        flow=flow,
        role=role,
        slug=slug,
        session_name=_session_name(slug),
        state_path=f"{_STATE_DIR}/{slug}.json",
        login_url=_text(flow, "login_url"),
        target_url=target_url,
        url_allowed=url_allowed,
        totp_seed=totp_seed,
    )
    result: dict[str, Any] = {
        "role": role,
        "session_name": ctx.session_name,
        "state_path": ctx.state_path,
        "authenticated": False,
        "reason": "",
        "checks": {},
    }
    if not ctx.login_url:
        result["reason"] = "no login_url - can't preflight; agent will handle auth"
        return result
    # Without a declared success_condition, _verify's "semantic" check collapses to the protected
    # probe, so a stale nonempty cookie on a target that lands on a public page would pass. A
    # cross-run resume skips the credential login entirely, so it demands explicit semantic proof.
    can_prove = bool(_text(flow, "success_condition"))
    kind, val = _parse_success_condition(_text(flow, "success_condition"))
    planned = [ctx.login_url, target_url]
    if kind == "api_ok" and val and target_url:
        planned.append(_api_ok_url(target_url, val))
    if not all(_may_open(url, url_allowed) for url in planned if url):
        result["blocked"] = True
        result["reason"] = "not attempted: a URL this login check opens is excluded"
        return result
    # Nothing left in this browser session may count as this login.
    # ``close`` succeeds when there was no session, so a failure means one may still be open.
    closed, _ = await _run(session, "recon-browser", "--session", ctx.session_name, "close")
    if not closed:
        result["reason"] = "not attempted: the browser session could not be reset"
        return result
    # Host state uses the same file as local state. A failed host attempt must not be retried
    # as a local session after its browser has already visited the target.
    if external_state and can_prove and _looks_like_a_session_blob(external_state):
        resumed = await _resume_from_host_state(ctx, result, external_state, can_prove)
    else:
        resumed = await _resume_from_local_state(ctx, result, can_prove)
    state_load_attempted = result.pop("_state_load_attempted", False)
    if resumed is not None:
        resumed.pop("_state_load_attempted", None)
        return resumed
    # A rejected resume may have loaded cookies before verification failed. Do not let those
    # cookies prove a subsequent credential login, even when the password was refused.
    if state_load_attempted:
        closed, _ = await _run(session, "recon-browser", "--session", ctx.session_name, "close")
        if not closed:
            result["reason"] = "not attempted: the browser session could not be reset after resume"
            return result
    if _login_url_is_idp(flow, ctx.login_url):
        entered = await _direct_idp_entry(ctx, result)
        if entered is not None:
            return entered
    return await _login_and_verify(ctx, result)


async def reverify_role(
    session: Any,
    flow: dict[str, Any],
    *,
    target_url: str,
    url_allowed: UrlAllowed | None = None,
) -> dict[str, Any]:
    """Re-run the SAME fail-closed 3-part check for a role the agent just finished logging in to
    directly - e.g. after completing an OIDC sign-in that ``preflight_role``
    flagged with ``needs_agent_oidc``. Never trust the agent's own claim of success without this:
    it is the identical ``_verify`` used for a host-driven login, never a weaker check. Returns the
    same result shape as ``preflight_role`` (never raises)."""
    role = _role_of(flow)
    if not isinstance(role, str):
        return {
            "role": str(role),
            "session_name": "",
            "state_path": "",
            "authenticated": False,
            "checks": {},
            "reason": "malformed auth flow: role must be a string",
        }
    slug = _slug(role)
    session_name = _session_name(slug)
    state_path = f"{_STATE_DIR}/{slug}.json"
    if not _text(flow, "success_condition"):
        # Without a declared success_condition, _verify's "semantic" check collapses to the
        # protected probe, and a failed provider sign-in can still pass it (provider cookies make
        # saved_state true, a public target page makes the probe true). An agent-completed login
        # is only believed on explicit semantic proof.
        return {
            "role": role,
            "session_name": session_name,
            "state_path": state_path,
            "authenticated": False,
            "checks": {},
            "reason": "no success_condition declared - an agent-completed login cannot be proven",
        }
    try:
        ver = await _verify(session, flow, session_name, state_path, target_url, url_allowed)
    except Exception:  # best-effort; a crashed re-check is just "not authenticated"
        logger.exception("reverify_role crashed for role %s", role)
        return {
            "role": role,
            "session_name": session_name,
            "state_path": state_path,
            "authenticated": False,
            "reason": "reverify error (host exception)",
            "checks": {},
        }
    result = {
        "role": role,
        "session_name": session_name,
        "state_path": state_path,
        "authenticated": ver["authenticated"],
        "checks": ver["checks"],
        "reason": "verified" if ver["authenticated"] else f"verification failed: {ver['checks']}",
    }
    if ver["authenticated"]:
        result["storage_state"] = ver.get("state_text", "")
    return result


async def clear_role_session(session: Any, role: str) -> bool:
    """Drop a role's saved state and close its browser session, so nothing a failed login left
    behind can be used. True only when both went through."""
    slug = _slug(role)
    removed, _ = await _run(session, "rm", "-f", "--", f"{_STATE_DIR}/{slug}.json")
    closed, _ = await _run(session, "recon-browser", "--session", _session_name(slug), "close")
    return bool(removed and closed)


async def relogin_role(
    session: Any,
    flow: dict[str, Any],
    *,
    target_url: str,
    url_allowed: UrlAllowed | None = None,
    totp_seed: str = "",
) -> dict[str, Any]:
    """Sign ONE role in again after its session was signed out mid-run, with the same login and
    the same 3-part check as ``preflight_role``. Only this role's state file is removed first,
    never the whole state dir, so the other roles' saved sessions survive, and a failed attempt
    leaves neither a state file nor a browser session a specialist could use. Never raises."""
    role = _role_of(flow)
    if not isinstance(role, str):
        return await preflight_role(session, flow, target_url=target_url)
    slug = _slug(role)
    state_path = f"{_STATE_DIR}/{slug}.json"
    removed, _ = await _run(session, "rm", "-f", "--", state_path)
    if not removed:
        return {
            "role": role,
            "session_name": _session_name(slug),
            "state_path": state_path,
            "authenticated": False,
            "checks": {},
            "reason": "not attempted: the role's old session state could not be removed",
        }
    try:
        result = await preflight_role(
            session, flow, target_url=target_url, url_allowed=url_allowed, totp_seed=totp_seed
        )
    except BaseException:
        # A timeout or shutdown can land after the login set cookies or saved state.
        await clear_role_session(session, role)
        raise
    # The check may have saved the refused session before it failed, and the browser still holds
    # its cookies; drop both so no agent can test with what the check rejected.
    if result.get("authenticated") is not True and not await clear_role_session(session, role):
        result = {
            **result,
            "reason": f"{result.get('reason') or 'not authenticated'}; "
            "the refused session could not be cleared, so do not use it",
        }
    return result


def _plan_flows(auth_flows: list[Any]) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Decide, before any login, which flow runs for each role and which roles collide.

    ``chosen``: ONE flow per exact role name - the first that CAN log in (has a login_url), else
    the first. A header/api-key flow listed ahead of the browser flow for the same role must not
    cause the usable browser flow to be skipped.
    ``members``: the distinct role names per credential env var. Roles whose names slug alike, or
    differ only by what upper-casing folds together, share that brokered credential, so
    logging the first in would
    already leave it racing the others' credential; every colliding role is refused up front."""
    chosen: dict[str, dict[str, Any]] = {}
    members: dict[str, list[str]] = {}
    for flow in auth_flows:
        if not isinstance(flow, dict) or not isinstance(_role_of(flow), str):
            continue
        name = _role_of(flow)
        current = chosen.get(name)
        if current is None or (not _text(current, "login_url") and _text(flow, "login_url")):
            chosen[name] = flow
        names = members.setdefault(_cred_env(name), [])
        if name not in names:  # the same role name twice is one identity, not a collision
            names.append(name)
    return chosen, members


def _pre_login_verdict(
    flow: dict[str, Any],
    role: Any,
    chosen: dict[str, dict[str, Any]],
    members: dict[str, list[str]],
) -> tuple[bool, dict[str, Any] | None]:
    """(skip, refusal) for one flow before it may log in. ``skip`` drops a duplicate flow for a
    role (the broker holds ONE credential per role and every flow for a role shares one browser
    session, so a second flow would overwrite the first's session and give contradictory results
    for one role). ``refusal`` is a ready unauthenticated result for a malformed role or a
    session-name collision."""
    if not isinstance(role, str):
        # A malformed flow is recorded on its own; it must not abort the other roles.
        return False, {
            "role": str(role),
            "session_name": "",
            "state_path": "",
            "authenticated": False,
            "checks": {},
            "reason": "malformed auth flow: role must be a string",
        }
    if chosen.get(role) is not flow:
        logger.warning("auth preflight: ignoring a duplicate flow for role %r", role)
        return True, None
    slug = _slug(role)
    if len(members[_cred_env(role)]) > 1:
        others = (
            ", ".join(f"'{r}'" for r in members[_cred_env(role)] if r != role) or "another role"
        )
        logger.error(
            "auth preflight: role %r collides with %s on %s", role, others, _cred_env(role)
        )
        return False, {
            "role": role,
            "session_name": _session_name(slug),
            "state_path": "",
            "authenticated": False,
            "checks": {},
            "session_collision": True,
            "reason": f"role name collides with {others} on {_cred_env(role)}; rename one of them",
        }
    return False, None


async def run_auth_preflight(
    session: Any,
    auth_flows: list[Any],
    *,
    target_url: str,
    external_states: dict[str, str] | None = None,
    url_allowed: UrlAllowed | None = None,
    totp_seeds: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Preflight every flow that has a login_url. Best-effort; returns per-role results.

    ``external_states`` (optional): {role_name: storage_state_text} for a cross-run resume - keyed
    by the ROLE NAME exactly as it appears on each flow dict (not the slug), already
    freshness-checked by the caller. Passed straight through to ``preflight_role``, as are
    ``url_allowed`` and ``totp_seeds`` (also keyed by role name)."""
    if session is None or not auth_flows:
        return []
    # Fresh preflight must not inherit leftover cookies. Resume (opt-in) keeps
    # the persisted storage_state so preflight_role can load it.
    if os.environ.get("RECON_AUTH_STATE_RESUME", "0") != "1":
        await purge_auth_state(session)
    # Ensure the durable state dir exists in the container.
    await _run(session, "mkdir", "-p", _STATE_DIR)
    results = []
    chosen, members = _plan_flows(auth_flows)
    done_roles: set[str] = set()
    for flow in auth_flows:
        if not isinstance(flow, dict):
            continue
        role = _role_of(flow)
        skip, refusal = _pre_login_verdict(flow, role, chosen, members)
        if refusal is not None:
            results.append(refusal)
        if skip or refusal is not None:
            continue
        if role in done_roles:  # the SAME flow object listed twice must not log in twice
            continue
        done_roles.add(role)
        try:
            # Keep the original call shape unless a state exists: a wrapper written for the
            # earlier keyword-only signature must keep working for every ordinary call.
            extra: dict[str, Any] = {}
            ext = (external_states or {}).get(role)
            if ext is not None:
                extra["external_state"] = ext
            if url_allowed is not None:
                extra["url_allowed"] = url_allowed
            seed = (totp_seeds or {}).get(role)
            if seed:
                extra["totp_seed"] = seed
            results.append(await preflight_role(session, flow, target_url=target_url, **extra))
        except Exception:  # one role must never break the others / the scan
            logger.exception("auth preflight crashed for role %s", role)
            # Never let a crashed role DISAPPEAR - record it explicitly unauthenticated so the
            # agent is told, not left to assume it's authenticated.
            results.append(
                {
                    "role": role,
                    "session_name": _session_name(_slug(role)),
                    "state_path": "",
                    "authenticated": False,
                    "reason": "preflight error (host exception)",
                    "checks": {},
                }
            )
    return results


def preflight_instruction(results: list[dict[str, Any]]) -> str:
    """Turn the host's verified results into an authoritative directive for the agent: reuse the
    sessions that authenticated, don't re-login them, and don't make authenticated claims for the
    ones that failed."""
    if not results:
        return ""
    ok = [r for r in results if r.get("authenticated")]
    clash = [r for r in results if r.get("session_collision")]
    blocked = [r for r in results if r.get("blocked")]
    oidc = [r for r in results if not r.get("authenticated") and r.get("needs_agent_oidc")]
    bad = [
        r
        for r in results
        if not r.get("authenticated")
        and not r.get("needs_agent_oidc")
        and not r.get("session_collision")
        and not r.get("blocked")
    ]
    lines = ["\n\n== HOST-ESTABLISHED AUTH (authoritative - the host already logged these in) =="]
    if ok:
        lines.append(
            "These roles are ALREADY authenticated and verified by the host. REUSE the named "
            "session - do NOT log in yourself:"
        )
        lines.extend(
            f"  - Role '{r['role']}': session '{r['session_name']}'. Prefix recon-browser with "
            f"`--session {r['session_name']}` for ALL testing as this identity."
            for r in ok
        )
        lines.append(
            "Never send a role's session cookie or token to a logout or sign-out URL (logout, "
            "signout, sign-out, log-out, a DELETE of a session): it ends the session for every "
            "agent. Leave those paths out of any wordlist or crawl you run with a role's session. "
            "If a role's session is signed out anyway (a page lands on its sign-in page, or its "
            f"login check fails), call `{RELOGIN_TOOL}` with the role name; the host signs it in "
            "again and rewrites its saved state. Then reload that state into your session. Make "
            "no further authenticated claims for the role only if the re-login fails."
        )
    if oidc:
        lines.append(
            "These roles redirect to an external identity provider. The host could not complete "
            "the login deterministically - YOU must complete the provider sign-in yourself, in "
            "the SAME named session (do not open a new one), using recon-browser with "
            "`--session <that session>`. NEVER click or grant any consent or permission "
            'screen ("Accept", "Allow", "Consent", "Grant access"): if the provider '
            "shows one, stop and report the role as NOT authenticated:"
        )
        lines.extend(
            f"  - Role '{r['role']}': session '{r['session_name']}', provider at "
            f"{r.get('oidc_provider_url', '?')}. If the provider asks for a TOTP/MFA code, "
            f"compute and submit it exactly the same way you already do for this role's "
            f"primary login - do not invent a new mechanism and do not ask the operator for "
            f"the code. Once you land back on an authenticated page, the host re-verifies this "
            f"role with the same check it uses everywhere else."
            for r in oidc
        )
    if clash:
        lines.append(
            "These roles share a browser session name with an earlier role. Logging them in "
            "would overwrite that role's cookies, so do NOT log in or test as them at all, and "
            "make no authenticated claims for them:"
        )
        lines.extend(f"  - Role '{r['role']}': {r.get('reason')}." for r in clash)
    if blocked:
        lines.append(
            "Logging these roles in would request a URL the rules of engagement exclude. Do NOT "
            "log in or test as them at all, and make no authenticated claims for them:"
        )
        lines.extend(f"  - Role '{r['role']}'." for r in blocked)
    if bad:
        lines.append(
            "These roles could NOT be pre-authenticated by the host - log in yourself "
            "following the "
            "role's login steps; if that also fails, treat the role as UNAUTHENTICATED and do not "
            "make authenticated claims for it:"
        )
        lines.extend(
            f"  - Role '{r['role']}': {r.get('reason') or 'preflight failed'}." for r in bad
        )
    return "\n".join(lines)
