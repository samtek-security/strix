"""What the host login check accepts as proof, against a fake of the sandbox browser."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from typing import Any

import pytest

from strix.runtime import auth_preflight as ap


TARGET = "https://app.example.test"
LOGIN = TARGET + "/login"
SEED = "JBSWY3DPEHPK3PXP"


class _Result:
    def __init__(self, out: str = "", code: int = 0) -> None:
        self.stdout, self.stderr, self.exit_code = out.encode(), b"", code


class FakeBrowser:
    """One page per ``--session``. ``statuses`` and ``redirects`` decide what an open does."""

    def __init__(
        self,
        after_login: str = TARGET + "/dashboard",
        statuses: dict[str, int] | None = None,
        redirects: dict[str, str] | None = None,
        counts: dict[str, int] | None = None,
    ) -> None:
        self.after_login = after_login
        self.statuses = statuses or {}
        self.redirects = redirects or {}
        self.counts = counts or {}
        self.url = "about:blank"
        self.requests: list[dict[str, Any]] = []
        self.calls: list[tuple[str, ...]] = []
        self.shell: list[str] = []

    async def exec(self, *command: str, shell: bool = False, **_kwargs: Any) -> _Result:
        if shell:
            self.shell.append(command[0])
            return _Result()
        self.calls.append(command)
        if command[0] == "cat":
            return _Result('{"cookies":[{"name":"anon","value":"1"}],"origins":[]}')
        if command[0] != "recon-browser":
            return _Result()
        assert command[1] == "--session", command
        return self._browser(command[3:])

    def _browser(self, args: tuple[str, ...]) -> _Result:
        out = ""
        if args[:2] == ("auth", "login"):
            self.url = self.after_login
        elif args[0] == "open":
            url = self.redirects.get(args[1], args[1])
            request = str(len(self.requests))
            if url != args[1]:
                self.requests.append({"url": args[1], "requestId": request})
            status = self.statuses.get(url, 200)
            self.requests.append({"url": url, "requestId": request, "status": status})
            if status == 204:  # nothing to show: the navigation aborts where it was
                return _Result(code=1)
            self.url = url
        elif args[:2] == ("get", "url"):
            out = self.url
        elif args[:2] == ("get", "count"):
            out = str(self.counts.get(args[2], 0))
        elif args[:1] == ("eval",):
            visible = self.counts.get("login_form", 0)
            out = "true" if visible == 1 else "false" if visible == 0 else "invalid"
        elif args[:2] == ("snapshot", "-i"):
            out = "Sign out"
        elif args[:3] == ("network", "requests", "--clear"):
            self.requests = []
        elif args[:2] == ("network", "requests"):
            out = json.dumps({"data": {"requests": self.requests}})
        return _Result(out)

    def sent(self, verb: str) -> list[tuple[str, ...]]:
        return [c[3:] for c in self.calls if c[0] == "recon-browser" and c[3] == verb]


def _run(browser: FakeBrowser, condition: str, **kwargs: Any) -> dict[str, Any]:
    flow = {"role": "admin", "login_url": LOGIN, "success_condition": condition, "username": "a"}
    flow.update(kwargs.pop("flow", {}))
    return asyncio.run(ap.preflight_role(browser, flow, target_url=TARGET, **kwargs))


@pytest.mark.parametrize(
    ("status", "ok"), [(200, True), (204, True), (401, False), (403, False), (500, False)]
)
def test_api_ok_needs_a_2xx_status(status: int, ok: bool) -> None:
    result = _run(FakeBrowser(statuses={TARGET + "/api/me": status}), "api_ok:/api/me")

    assert result["checks"]["success_condition"] is ok
    # The fake API answers every session alike, so its 2xx proves nothing.
    assert result["authenticated"] is False


def _hop(url: str, request: str, status: int | None = None) -> dict[str, Any]:
    return {"url": TARGET + url, "requestId": request, **({"status": status} if status else {})}


@pytest.mark.parametrize(
    ("documents", "ok"),
    [
        ([_hop("/api/me", "1", 200)], True),
        ([_hop("/api/me", "1", 200), _hop("/frame", "2", 200)], True),
        ([_hop("/api/me", "1"), _hop("/sso", "1"), _hop("/api/me", "1", 200)], False),
        ([_hop("/api/me", "1"), _hop("/api/me", "1", 200)], False),
        ([_hop("/api/me", "1", 401), _hop("/sso", "2", 200), _hop("/api/me", "3", 200)], False),
        ([_hop("/api/me", "1")], False),
        ([], False),
    ],
)
def test_api_ok_refuses_any_redirect_even_one_that_comes_back(
    documents: list[dict[str, Any]], ok: bool
) -> None:
    log = json.dumps({"data": {"requests": documents}})

    assert (ap._direct_status(log, TARGET + "/api/me") == 200) is ok


def test_a_204_reached_through_a_redirect_is_refused() -> None:
    browser = FakeBrowser(
        redirects={TARGET + "/api/me": TARGET + "/api/ping"},
        statuses={TARGET + "/api/ping": 204},
    )

    assert _run(browser, "api_ok:/api/me")["checks"]["success_condition"] is False


@pytest.mark.parametrize(("status", "ok"), [(200, False), (204, True)])
def test_only_a_204_may_pass_when_the_open_fails(status: int, ok: bool) -> None:
    class Aborting(FakeBrowser):
        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            result = await super().exec(*command, shell=shell, **kwargs)
            if command[3:4] == ("open",) and command[4].endswith("/api/me"):
                result.exit_code = 1
            return result

    browser = Aborting(statuses={TARGET + "/api/me": status})

    assert _run(browser, "api_ok:/api/me")["checks"]["success_condition"] is ok


def test_a_204_on_an_identity_provider_is_refused() -> None:
    result = _run(
        FakeBrowser(statuses={TARGET + "/api/me": 204}),
        "api_ok:/api/me",
        flow={"oidc_provider_host": "app.example.test"},
    )

    assert result["authenticated"] is False


def test_a_role_cannot_take_a_specialist_session_name() -> None:
    browser = FakeBrowser()
    flows = [
        {"role": role, "login_url": LOGIN, "success_condition": "url_contains:/dashboard"}
        for role in ("spec bola", "specialist")
    ]

    results = asyncio.run(ap.run_auth_preflight(browser, flows, target_url=TARGET))

    assert [r["session_name"] for r in results] == ["recon_spec-bola", "recon-specialist"]
    assert "--session recon_spec-bola " in browser.shell[0]


def test_a_blocked_role_is_never_handed_to_the_agent_to_log_in() -> None:
    result = _run(FakeBrowser(), "api_ok:/api/me", url_allowed=lambda _url: False)

    text = ap.preflight_instruction([result])

    assert "Do NOT log in or test as them" in text
    assert "Role 'admin'" in text
    assert "log in yourself" not in text


def test_api_ok_accepts_a_path_that_looks_like_a_login_route() -> None:
    assert _run(FakeBrowser(), "api_ok:/api/auth/me")["checks"]["success_condition"] is True


def test_api_ok_refuses_a_redirect_that_ends_in_200() -> None:
    browser = FakeBrowser(redirects={TARGET + "/api/me": TARGET + "/"})

    assert _run(browser, "api_ok:/api/me")["authenticated"] is False


@pytest.mark.parametrize(
    ("probe", "ends_on"),
    [("/api%2Fme", "/api/me"), ("/api/me?next=a%26b", "/api/me?next=a&b")],
)
def test_api_ok_does_not_read_an_escape_as_the_character_it_stands_for(
    probe: str, ends_on: str
) -> None:
    browser = FakeBrowser(redirects={TARGET + probe: TARGET + ends_on})

    assert _run(browser, f"api_ok:{probe}")["authenticated"] is False


def test_api_ok_allows_the_escapes_the_browser_adds() -> None:
    asked, shown = TARGET + "/caf\u00e9?q=a b", TARGET + "/caf%C3%A9?q=a%20b"

    class Encoding(FakeBrowser):
        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            sent = tuple(shown if part == asked else part for part in command)
            return await super().exec(*sent, shell=shell, **kwargs)

    assert _run(Encoding(), "api_ok:/caf\u00e9?q=a b")["checks"]["success_condition"] is True


def test_a_session_that_cannot_be_reset_fails_the_role() -> None:
    class Stuck(FakeBrowser):
        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            result = await super().exec(*command, shell=shell, **kwargs)
            return _Result(code=1) if command[-1] == "close" else result

    browser = Stuck()
    result = _run(browser, "url_contains:/dashboard")

    assert result["authenticated"] is False
    assert "could not be reset" in result["reason"]
    assert browser.shell == []
    assert browser.sent("open") == []


@pytest.mark.parametrize("reset_fails", [False, True])
def test_rejected_host_session_is_cleared_before_fresh_login(
    monkeypatch: pytest.MonkeyPatch, reset_fails: bool
) -> None:
    class BrowserWithState(FakeBrowser):
        def __init__(self) -> None:
            super().__init__()
            self.cookie = False
            self.closes = 0

        async def write(self, _path: Any, _data: Any) -> None:
            pass

        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            if command[0] == "cat":
                return _Result('{"cookies":[{"name":"old"}],"origins":[]}')
            if command[3:] == ("close",):
                self.closes += 1
                if reset_fails and self.closes == 2:
                    return _Result(code=1)
                self.cookie = False
            if command[3:] == ("state", "load", "/workspace/.recon-auth/admin.json"):
                self.cookie = True
            return await super().exec(*command, shell=shell, **kwargs)

    browser = BrowserWithState()

    async def reject_resume(_ctx: Any) -> dict[str, Any]:
        return {"authenticated": False, "checks": {}}

    async def login(ctx: Any, result: dict[str, Any]) -> dict[str, Any]:
        assert ctx.session.cookie is False
        result["reason"] = "fresh login attempted"
        return result

    monkeypatch.setattr(ap, "_verify_ctx", reject_resume)
    monkeypatch.setattr(ap, "_login_and_verify", login)

    async def no_local_retry(_ctx: Any, _result: Any, _can_prove: Any) -> None:
        pytest.fail("a rejected host session must not be retried as a local session")

    monkeypatch.setattr(ap, "_resume_from_local_state", no_local_retry)
    result = _run(browser, "url_contains:/dashboard", external_state='{"cookies":[{"name":"old"}]}')

    assert result["authenticated"] is False
    assert browser.closes == 2
    assert result["reason"] == (
        "not attempted: the browser session could not be reset after resume"
        if reset_fails
        else "fresh login attempted"
    )


def test_verified_host_resume_reports_its_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    class BrowserWithState(FakeBrowser):
        async def write(self, _path: Any, _data: Any) -> None:
            pass

    async def verified(_ctx: Any) -> dict[str, Any]:
        return {"authenticated": True, "checks": {"success_condition": True}, "state_text": "state"}

    monkeypatch.setattr(ap, "_verify_ctx", verified)
    browser = BrowserWithState()
    result = _run(browser, "url_contains:/dashboard", external_state='{"cookies":[{"name":"sid"}]}')

    assert result["authenticated"] is True
    assert result["resumed"] is True
    assert len(browser.sent("close")) == 1
    assert not browser.shell


@pytest.mark.parametrize("invalid_host_state", [True, False])
def test_missing_or_invalid_state_does_not_trigger_a_second_reset(
    monkeypatch: pytest.MonkeyPatch, invalid_host_state: bool
) -> None:
    class NoSecondClose(FakeBrowser):
        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            if command[3:] == ("close",) and self.sent("close"):
                return _Result(code=1)
            return await super().exec(*command, shell=shell, **kwargs)

    monkeypatch.setenv("RECON_AUTH_STATE_RESUME", "1")
    monkeypatch.setattr(
        ap.os.path, "getmtime", lambda _path: (_ for _ in ()).throw(FileNotFoundError())
    )
    browser = NoSecondClose()
    result = _run(
        browser, "element_present:Sign out", external_state="bad" if invalid_host_state else None
    )

    assert result["authenticated"] is True
    assert len(browser.sent("close")) == 1
    assert browser.shell


def test_invalid_host_state_preserves_verified_local_resume(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RECON_AUTH_STATE_RESUME", "1")
    monkeypatch.setattr(ap.os.path, "getmtime", lambda _path: ap.time.time())
    browser = FakeBrowser()

    result = _run(browser, "element_present:Sign out", external_state="bad")

    assert result["authenticated"] is True
    assert result["resumed"] is True
    assert browser.shell == []
    assert not browser.sent("auth")


@pytest.mark.parametrize(
    ("landed", "condition", "ok"),
    [
        ("/dashboard", "url_contains:/dashboard", True),
        ("/#/dashboard", "url_contains:#/dashboard", True),
        ("/login?next=/dashboard", "url_contains:/dashboard", False),
        ("/home?from=/dashboard", "url_contains:/dashboard", False),
        ("/signin/dashboard", "url_contains:/dashboard", False),
        ("/login", "url_contains:/log", False),
    ],
)
def test_url_contains_reads_the_path_off_the_login_page(
    landed: str, condition: str, ok: bool
) -> None:
    result = _run(FakeBrowser(after_login=TARGET + landed), condition)

    assert result["checks"]["success_condition"] is ok


def test_roles_get_isolated_sessions_with_the_engines_names() -> None:
    browser = FakeBrowser()
    flows = [
        {"role": role, "login_url": LOGIN, "success_condition": "element_present:Sign out"}
        for role in ("Team  Lead", "user")
    ]

    results = asyncio.run(ap.run_auth_preflight(browser, flows, target_url=TARGET))

    assert [r["session_name"] for r in results] == ["recon-team--lead", "recon-user"]
    assert "printenv RECON_CRED_TEAM__LEAD |" in browser.shell[0]
    assert "--session recon-team--lead " in browser.shell[0]
    assert not any("--session-name" in part for c in browser.calls for part in c)
    assert "`--session recon-user`" in ap.preflight_instruction(results)


@pytest.mark.parametrize("roles", [("a b", "a-b"), ("ß", "ss")])
def test_roles_that_would_share_a_credential_are_both_refused(roles: tuple[str, str]) -> None:
    browser = FakeBrowser()
    flows = [
        {"role": role, "login_url": LOGIN, "success_condition": "url_contains:/dashboard"}
        for role in roles
    ]

    results = asyncio.run(ap.run_auth_preflight(browser, flows, target_url=TARGET))

    assert [r["session_collision"] for r in results] == [True, True]
    assert browser.shell == []


@pytest.mark.parametrize("excluded", [LOGIN, TARGET, TARGET + "/api/me"])
def test_a_role_that_needs_an_excluded_url_sends_nothing(excluded: str) -> None:
    browser = FakeBrowser()

    result = _run(browser, "api_ok:/api/me", url_allowed=lambda url: url != excluded)

    assert result["authenticated"] is False
    assert result["blocked"] is True
    assert browser.calls == []
    assert browser.shell == []


def test_a_url_check_that_raises_blocks() -> None:
    def broken(url: str) -> bool:
        raise ValueError(url)

    assert _run(FakeBrowser(), "api_ok:/api/me", url_allowed=broken)["blocked"] is True


def test_reverify_never_opens_an_excluded_url() -> None:
    browser = FakeBrowser()
    browser.url = TARGET + "/dashboard"

    result = asyncio.run(
        ap.reverify_role(
            browser,
            {"role": "admin", "success_condition": "api_ok:/api/me"},
            target_url=TARGET,
            url_allowed=lambda _url: False,
        )
    )

    assert result["authenticated"] is False
    assert browser.sent("open") == []


def test_totp_uses_the_seed_it_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ap.time, "time", lambda: 59.0)
    browser = FakeBrowser(counts={ap._CODE_FIELD: 1})
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "mfa": "totp",
        "success_condition": "element_present:Sign out",
    }

    results = asyncio.run(
        ap.run_auth_preflight(browser, [flow], target_url=TARGET, totp_seeds={"admin": SEED})
    )

    assert results[0]["authenticated"] is True
    assert browser.sent("fill") == [("fill", ap._CODE_FIELD, ap._totp_code(SEED, now=59.0))]


def test_totp_code_is_derived_after_the_page_settles(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [59.0]
    monkeypatch.setattr(ap.time, "time", lambda: clock[0])

    class SlowPage(FakeBrowser):
        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            if "networkidle" in command:
                clock[0] += 45
            return await super().exec(*command, shell=shell, **kwargs)

    browser = SlowPage(counts={ap._CODE_FIELD: 1})
    asyncio.run(ap._complete_totp(browser, {}, "recon-admin", SEED))

    assert browser.sent("fill") == [("fill", ap._CODE_FIELD, ap._totp_code(SEED, now=104.0))]


def test_totp_ignores_the_host_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECON_TOTP_ADMIN", SEED)
    browser = FakeBrowser(counts={ap._CODE_FIELD: 1})

    result = _run(browser, "url_contains:/dashboard", flow={"mfa": "totp"})

    assert result["authenticated"] is False
    assert browser.sent("fill") == []


@pytest.mark.parametrize(
    "counts",
    [{'input[type="password"]': 1, ap._CODE_FIELD: 1}, {ap._CODE_FIELD: 0}, {ap._CODE_FIELD: 2}],
)
def test_no_code_is_typed_without_exactly_one_code_page(counts: dict[str, int]) -> None:
    browser = FakeBrowser(counts=counts)

    result = _run(browser, "url_contains:/dashboard", flow={"mfa": "totp"}, totp_seed=SEED)

    assert result["authenticated"] is False
    assert browser.sent("fill") == []
    assert browser.sent("press") == []


def test_in_place_target_is_refused_with_success_element() -> None:
    browser = FakeBrowser(after_login=LOGIN)
    result = asyncio.run(
        ap.preflight_role(
            browser,
            {
                "role": "admin",
                "login_url": LOGIN,
                "success_condition": "element_present:Sign out",
                "username": "a",
            },
            target_url=LOGIN,
        )
    )
    assert result["authenticated"] is False


def test_visible_login_form_rejects_in_place_login() -> None:
    browser = FakeBrowser(after_login=LOGIN, counts={"login_form": 1})
    result = _run(browser, "element_present:Sign out")
    assert result["authenticated"] is False


def test_failed_login_form_query_refuses_the_login() -> None:
    browser = FakeBrowser(after_login=LOGIN, counts={"login_form": -1})
    result = _run(browser, "element_present:Sign out")
    assert result["authenticated"] is False


def test_login_route_without_declared_success_is_not_confirmed() -> None:
    browser = FakeBrowser(after_login=LOGIN, redirects={TARGET: LOGIN})
    result = _run(browser, "")
    assert result["authenticated"] is False


def test_redirect_to_login_route_stays_unconfirmed() -> None:
    browser = FakeBrowser(after_login=LOGIN, redirects={TARGET: LOGIN})
    result = _run(browser, "element_present:Sign out")
    assert result["authenticated"] is False


def test_login_route_comparison_includes_origin() -> None:
    assert not ap._on_login_page(TARGET + "/", "https://idp.example.test/")


def test_in_place_login_rejects_redirect_to_another_fragment() -> None:
    target = TARGET + "/#/dashboard"
    login = TARGET + "/#/login"
    browser = FakeBrowser(after_login=target, redirects={target: login})
    flow = {
        "role": "admin",
        "login_url": login,
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))
    assert result["authenticated"] is False


@pytest.mark.parametrize(
    ("actual", "configured"),
    [
        ("https://example.test/custom", "https://example.test:443/custom"),
        ("http://example.test/custom", "http://example.test:80/custom"),
    ],
)
def test_login_origin_normalizes_default_ports(actual: str, configured: str) -> None:
    assert ap._on_login_page(actual, configured)
    assert not ap._url_contains(actual, "custom", configured)


def test_visible_form_query_includes_form_associated_passwords() -> None:
    assert 'document.querySelectorAll("input[type=password]")' in ap._LOGIN_FORM_JS
    assert "getClientRects()" in ap._LOGIN_FORM_JS


def test_in_place_target_is_refused_with_api_proof() -> None:
    browser = FakeBrowser(after_login=LOGIN)
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "api_ok:/api/me",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN))
    assert result["authenticated"] is False
    assert len([c for c in browser.sent("open") if c[1] == LOGIN + "/api/me"]) == 1


def test_in_place_login_rejects_api_proof_that_turns_stale() -> None:
    class StaleAPI(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("open", LOGIN + "/api/me"):
                count = sum(c[3:5] == args[:2] for c in self.calls)
                if count > 1:
                    self.statuses[LOGIN + "/api/me"] = 401
            return super()._browser(args)

    browser = StaleAPI(after_login=LOGIN)
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "api_ok:/api/me",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN))
    assert result["authenticated"] is False


@pytest.mark.parametrize("suffix", ["?lang=en", "#/dashboard", "?lang=en#/dashboard"])
def test_api_url_drops_target_query_and_fragment(suffix: str) -> None:
    assert ap._api_ok_url(LOGIN + suffix, "/api/me") == LOGIN + "/api/me"


def test_in_place_api_proof_rejects_denied_target_reload() -> None:
    browser = FakeBrowser(after_login=LOGIN, statuses={LOGIN: 401})
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "api_ok:/api/me",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN))
    assert result["authenticated"] is False


def test_in_place_target_is_refused_after_settling() -> None:
    browser = FakeBrowser(after_login=LOGIN)
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN))
    assert result["authenticated"] is False


@pytest.mark.parametrize("status", [401, 403, 500])
def test_in_place_element_proof_rejects_denied_target(status: int) -> None:
    browser = FakeBrowser(after_login=LOGIN, statuses={LOGIN: status})
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN))
    assert result["checks"]["success_condition"] is True
    assert result["authenticated"] is False


def test_login_at_home_refuses_stale_url_proof_after_return() -> None:
    browser = FakeBrowser(after_login=TARGET + "/dashboard")
    flow = {
        "role": "admin",
        "login_url": TARGET,
        "success_condition": "url_contains:/dashboard",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=TARGET))
    assert result["authenticated"] is False


def test_encoded_login_target_is_refused() -> None:
    class EncodedBrowser(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("open", LOGIN + "/café"):
                args = ("open", LOGIN + "/caf%C3%A9")
            return super()._browser(args)

    browser = EncodedBrowser(after_login=LOGIN + "/caf%C3%A9")
    flow = {
        "role": "admin",
        "login_url": LOGIN + "/café",
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN + "/café"))
    assert result["authenticated"] is False


def test_passwordless_login_probe_does_not_reuse_url_proof() -> None:
    browser = FakeBrowser(after_login=TARGET + "/dashboard")
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "url_contains:/dashboard",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=LOGIN))
    assert result["checks"]["success_condition"] is True
    assert result["authenticated"] is False


def test_url_condition_cannot_land_the_probe() -> None:
    browser = FakeBrowser(after_login=TARGET + "/dashboard")
    result = _run(browser, "url_contains:/dashboard")
    assert result["checks"]["success_condition"] is True
    assert result["checks"]["probe_success_proof_declared"] is False
    assert result["checks"]["protected_probe"] is False
    assert result["authenticated"] is False


def test_success_url_can_differ_from_protected_target() -> None:
    browser = FakeBrowser(after_login=TARGET + "/dashboard")
    result = _run(browser, "element_present:Sign out")
    assert result["checks"]["protected_probe"] is True
    assert result["authenticated"] is True


def test_redirect_through_login_and_back_to_target_is_refused() -> None:
    class LoginHop(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:2] == ("open", TARGET):
                request = self.requests[-1]["requestId"]
                self.requests.insert(-1, {"url": LOGIN, "requestId": request, "status": 302})
            return result

    assert _run(LoginHop(), "element_present:Sign out")["authenticated"] is False


@pytest.mark.parametrize("status", [300, 302, 401, 403, 500])
def test_protected_target_requires_success_status(status: int) -> None:
    result = _run(FakeBrowser(statuses={TARGET: status}), "element_present:Sign out")
    assert result["authenticated"] is False


def test_protected_target_accepts_trailing_slash_redirect() -> None:
    target = TARGET + "/settings"
    browser = FakeBrowser(redirects={target: target + "/"})
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))
    assert result["checks"]["protected_probe"] is True
    assert result["authenticated"] is True


# The final URL must be the configured target; a hash route the target does not name differs.
@pytest.mark.parametrize(
    ("landing", "expected"), [("/", True), ("/#/dashboard", False), ("/#/login", False)]
)
def test_protected_target_without_fragment_checks_hash_route(landing: str, expected: bool) -> None:
    browser = FakeBrowser(redirects={TARGET + "/": TARGET + landing})
    flow = {
        "role": "admin",
        "login_url": TARGET + "/#/login",
        "success_condition": "element_present:Sign out",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=TARGET + "/"))
    assert result["checks"]["protected_probe"] is expected
    assert result["authenticated"] is expected


@pytest.mark.parametrize(
    "view", ["?view=login", "?action=signin", "?page=sign-in", "#/?view=login"]
)
def test_protected_target_refuses_query_selected_sign_in_view(view: str) -> None:
    browser = FakeBrowser(redirects={TARGET: TARGET + "/" + view})
    assert _run(browser, "url_contains:/dashboard")["authenticated"] is False


@pytest.mark.parametrize(
    "provider", ["https://login.partner.test/", "https://signin.partner.test/start"]
)
def test_redirect_through_unknown_provider_host_is_refused(provider: str) -> None:
    class ProviderHop(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:2] == ("open", TARGET):
                request = self.requests[-1]["requestId"]
                self.requests.insert(-1, {"url": provider, "requestId": request, "status": 302})
            return result

    assert ap._sign_in_view(provider, LOGIN) is True
    assert _run(ProviderHop(), "element_present:Sign out")["authenticated"] is False


def test_incidental_sign_in_text_in_target_host_is_not_a_sign_in_view() -> None:
    target = "https://logistics-login-tools.example.test/home"
    assert ap._sign_in_view(target, "https://logistics-login-tools.example.test/login") is False
    assert ap._sign_in_view("https://sso-2.partner.test/", LOGIN) is True
    console = "https://auth-console.example.test/settings"
    assert ap._sign_in_view(console, "https://auth-console.example.test/login", console) is False
    assert ap._sign_in_view("https://auth.partner.test/", LOGIN, console) is True
    assert ap._sign_in_view("https://auth-console.example.test:8443/", LOGIN, console) is True


def test_protected_target_refuses_different_hash_route() -> None:
    target = TARGET + "/#/settings"
    browser = FakeBrowser(redirects={target: TARGET + "/#/home"})
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "success_condition": "url_contains:/dashboard",
        "username": "a",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))
    assert result["checks"]["protected_probe"] is False
    assert result["authenticated"] is False


def test_visible_password_outside_form_refuses_login() -> None:
    browser = FakeBrowser(counts={"login_form": 1})
    result = _run(browser, "element_present:Sign out")
    assert result["authenticated"] is False


def _node(script: str) -> str:
    """What ``node`` prints for ``script``. A node that cannot run fails with its own message."""
    node = shutil.which("node")
    assert node is not None, "no node on PATH"
    result = subprocess.run(  # noqa: S603 - fixed test script
        [node, "-e", script], check=False, capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_formless_visible_password_is_a_sign_in_screen() -> None:
    script = (
        "global.document = {querySelectorAll: () => [{form: null, getClientRects: () => [1]}]};"
        'global.getComputedStyle = () => ({visibility: "visible"});'
        "console.log(" + ap._LOGIN_FORM_JS + ");"
    )
    assert _node(script) == "true"


def test_protected_probe_refuses_different_path_redirect() -> None:
    dashboard = TARGET + "/dashboard"
    browser = FakeBrowser(after_login=dashboard, redirects={TARGET: dashboard})
    result = _run(browser, "element_present:Sign out")
    assert result["authenticated"] is False


def test_protected_probe_refuses_redirect_to_denied_page() -> None:
    dashboard = TARGET + "/dashboard"
    browser = FakeBrowser(
        after_login=dashboard, redirects={TARGET: dashboard}, statuses={dashboard: 401}
    )
    result = _run(browser, "element_present:Sign out")
    assert result["authenticated"] is False


@pytest.mark.parametrize(
    ("status", "landing", "form", "expected"),
    [
        (200, "#/dashboard", 0, True),
        (401, "#/dashboard", 0, False),
        (403, "#/dashboard", 0, False),
        (200, "#/login", 0, False),
        (200, "#/dashboard", 1, False),
        (200, "https://outside.test/", 0, False),
        (200, "#/dashboard?workspace=other", 0, False),
        (200, "#/dashboard%23section", 0, False),
    ],
)
def test_fragment_only_probe_requires_fresh_document_and_final_route(
    status: int, landing: str, form: int, expected: bool
) -> None:
    target = TARGET + ("/#/dashboard#section" if landing.endswith("%23section") else "/#/dashboard")

    class FragmentBrowser(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("open", target) and ap._page_of(self.url) == ap._page_of(target):
                self.url = target
                return _Result()
            if args[:2] == ("open", target) and self.url == "about:blank":
                self.url = TARGET + "/" + landing if landing.startswith("#") else landing
                self.requests.append({"url": self.url, "requestId": "fresh", "status": status})
                self.counts["login_form"] = form
                return _Result()
            return super()._browser(args)

    browser = FragmentBrowser(after_login=TARGET + "/#/home")
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "username": "a",
        "scope_hosts": ["app.example.test"],
        "success_condition": "element_present:Sign out",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))

    assert result["authenticated"] is expected
    assert not browser.sent("reload")
    assert ("open", "about:blank") in browser.sent("open")
    assert len(browser.sent("auth")) == 1


def test_fragment_only_probe_refuses_when_leaving_document_fails() -> None:
    target = TARGET + "/#/dashboard"

    class CannotLeave(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("open", target) and ap._page_of(self.url) == ap._page_of(target):
                self.url = target
                return _Result()
            if args[:2] == ("open", "about:blank"):
                return _Result(code=1)
            return super()._browser(args)

    browser = CannotLeave(after_login=TARGET + "/#/home")
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "username": "a",
        "success_condition": "element_present:Sign out",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))

    assert result["authenticated"] is False
    assert browser.sent("open").count(("open", target)) == 1
    assert not browser.sent("reload")


def test_fragment_only_probe_rejects_public_shell_with_url_proof() -> None:
    target = TARGET + "/#/dashboard"

    class PublicShell(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("open", target) and ap._page_of(self.url) == ap._page_of(target):
                self.url = target
                return _Result()
            if args[:2] == ("open", target) and self.url == "about:blank":
                self.url = target
                self.requests.append({"url": self.url, "requestId": "fresh", "status": 200})
                return _Result()
            return super()._browser(args)

    browser = PublicShell(after_login=TARGET + "/#/home")
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "username": "a",
        "success_condition": "url_contains:/home",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))

    assert result["authenticated"] is False
    assert not browser.sent("reload")
    assert ("open", "about:blank") in browser.sent("open")


def test_fragment_only_probe_rejects_open_without_document_response() -> None:
    target = TARGET + "/#/dashboard"

    class MissingDocument(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("open", target) and ap._page_of(self.url) == ap._page_of(target):
                self.url = target
                return _Result()
            if args[:2] == ("open", target) and self.url == "about:blank":
                self.url = target
                return _Result()
            return super()._browser(args)

    browser = MissingDocument(after_login=TARGET + "/#/home")
    flow = {
        "role": "admin",
        "login_url": LOGIN,
        "username": "a",
        "success_condition": "element_present:Sign out",
    }
    result = asyncio.run(ap.preflight_role(browser, flow, target_url=target))

    assert result["authenticated"] is False
    assert not browser.sent("reload")
    assert ("open", "about:blank") in browser.sent("open")


def test_hidden_new_password_does_not_hide_visible_password() -> None:
    script = (
        'const fields = [{autocomplete:"current-password",getClientRects:()=>[1]},'
        '{autocomplete:"new-password",getClientRects:()=>[]}];'
        "global.document = {querySelectorAll: () => fields};"
        'global.getComputedStyle = () => ({visibility: "visible"});'
        "console.log(" + ap._LOGIN_FORM_JS + ");"
    )
    assert _node(script) == "true"


@pytest.mark.parametrize("mechanism", ["javascript", "meta-refresh"])
def test_client_side_redirect_to_different_path_is_refused(mechanism: str) -> None:
    class ClientRedirect(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:3] == ("wait", "--load", "networkidle") and self.url == TARGET:
                self.url = TARGET + "/dashboard"
                self.requests.append({"url": self.url, "requestId": mechanism, "status": 200})
            return result

    browser = ClientRedirect(after_login=TARGET + "/dashboard")
    assert _run(browser, "element_present:Sign out")["authenticated"] is False


def test_client_side_redirect_back_to_login_is_refused() -> None:
    class ClientRedirect(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:3] == ("wait", "--load", "networkidle") and self.url == TARGET:
                self.url = LOGIN
                self.requests.append({"url": LOGIN, "requestId": "redirect", "status": 200})
            return result

    browser = ClientRedirect(after_login=TARGET + "/dashboard")
    assert _run(browser, "element_present:Sign out")["authenticated"] is False


def test_no_document_log_refuses_even_fresh_element_proof() -> None:
    class NoLog(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("network", "requests") and "--json" in args:
                return _Result('{"data":{"requests":[]}}')
            return super()._browser(args)

    browser = NoLog(after_login=TARGET + "/dashboard")
    assert _run(browser, "element_present:Sign out")["authenticated"] is False
    browser = NoLog(after_login=TARGET + "/dashboard")
    assert _run(browser, "url_contains:/dashboard")["authenticated"] is False


def test_last_document_status_refuses_denied_landing() -> None:
    class ClientRedirect(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:3] == ("wait", "--load", "networkidle") and self.url == TARGET:
                self.url = TARGET + "/dashboard"
                self.requests.append({"url": self.url, "requestId": "client", "status": 401})
            return result

    browser = ClientRedirect(after_login=TARGET + "/dashboard")
    assert _run(browser, "element_present:Sign out")["authenticated"] is False


def test_missing_target_log_refuses_even_fresh_api_proof() -> None:
    class NoTargetLog(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            if args[:2] == ("network", "requests") and "--json" in args and self.url == TARGET:
                return _Result('{"data":{"requests":[]}}')
            return super()._browser(args)

    browser = NoTargetLog(after_login=TARGET + "/dashboard")
    result = _run(browser, "api_ok:/api/me")
    assert result["authenticated"] is False
    assert len([c for c in browser.sent("open") if c[1] == TARGET + "/api/me"]) == 1


@pytest.mark.parametrize("status", [401, 403, 500])
def test_denied_landing_cannot_be_masked_by_later_iframe(status: int) -> None:
    class WithIframe(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:2] == ("network", "requests") and "--json" in args:
                log = json.loads(result.stdout)
                log["data"]["requests"].append(
                    {"url": TARGET + "/frame", "requestId": "iframe", "status": 200}
                )
                return _Result(json.dumps(log))
            return result

    browser = WithIframe(statuses={TARGET: status})
    assert _run(browser, "element_present:Sign out")["authenticated"] is False


def test_denied_iframe_conservatively_refuses_landing() -> None:
    class WithIframe(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:2] == ("network", "requests") and "--json" in args:
                log = json.loads(result.stdout)
                log["data"]["requests"].append(
                    {"url": TARGET + "/frame", "requestId": "iframe", "status": 403}
                )
                return _Result(json.dumps(log))
            return result

    assert _run(WithIframe(), "element_present:Sign out")["authenticated"] is False


def test_matching_denial_wins_over_same_url_iframe() -> None:
    log = json.dumps(
        {
            "data": {
                "requests": [
                    {"url": TARGET, "requestId": "top", "status": 403},
                    {"url": TARGET, "requestId": "iframe", "status": 200},
                ]
            }
        }
    )
    assert ap._landing_status(log, TARGET) == (403, True)


def test_invalid_matching_status_cannot_hide_denial() -> None:
    log = json.dumps(
        {
            "data": {
                "requests": [
                    {"url": TARGET, "requestId": "top", "status": 403},
                    {"url": TARGET, "requestId": "iframe", "status": "bad"},
                ]
            }
        }
    )
    status, matches = ap._landing_status(log, TARGET)
    assert matches and status == 0


def test_denial_survives_url_only_change() -> None:
    log = json.dumps(
        {
            "data": {
                "requests": [
                    {"url": TARGET, "requestId": "top", "status": 403},
                    {"url": TARGET + "/frame", "requestId": "iframe", "status": 200},
                ]
            }
        }
    )
    assert ap._landing_status(log, TARGET + "/dashboard") == (403, True)


def test_earlier_denial_refuses_ambiguous_reload() -> None:
    log = json.dumps(
        {
            "data": {
                "requests": [
                    {"url": TARGET, "requestId": "first", "status": 403},
                    {"url": TARGET, "requestId": "reload", "status": 200},
                ]
            }
        }
    )
    assert ap._landing_status(log, TARGET) == (403, True)


def test_pending_latest_navigation_does_not_reuse_earlier_success() -> None:
    log = json.dumps(
        {
            "data": {
                "requests": [
                    {"url": TARGET, "requestId": "previous", "status": 200},
                    {"url": TARGET, "requestId": "pending"},
                ]
            }
        }
    )
    assert ap._landing_status(log, TARGET) == (None, False)


def test_pending_landing_rejects_stale_url_proof() -> None:
    class PendingLanding(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:2] == ("network", "requests") and "--json" in args:
                log = json.loads(result.stdout)
                log["data"]["requests"].append({"url": self.url, "requestId": "pending"})
                return _Result(json.dumps(log))
            return result

    result = _run(PendingLanding(), "url_contains:/dashboard")
    assert result["checks"]["success_condition"] is True
    assert result["authenticated"] is False


@pytest.mark.parametrize("kind", ["matching_iframe", "pending_elsewhere"])
def test_ambiguous_document_log_rejects_stale_url_proof(kind: str) -> None:
    class AmbiguousLanding(FakeBrowser):
        def _browser(self, args: tuple[str, ...]) -> _Result:
            result = super()._browser(args)
            if args[:2] == ("network", "requests") and "--json" in args:
                log = json.loads(result.stdout)
                if kind == "matching_iframe":
                    log["data"]["requests"] = [
                        {"url": TARGET + "/initial", "requestId": "top", "status": 200},
                        {"url": self.url, "requestId": "frame", "status": 200},
                    ]
                else:
                    log["data"]["requests"].append(
                        {"url": TARGET + "/next", "requestId": "pending"}
                    )
                return _Result(json.dumps(log))
            return result

    result = _run(AmbiguousLanding(), "url_contains:/dashboard")
    assert result["checks"]["success_condition"] is True
    assert result["authenticated"] is False


class SignInScreens(FakeBrowser):
    """Pages named in ``screens`` show no signed-in element; ``hops`` add redirect documents."""

    def __init__(
        self, screens: tuple[str, ...] = (), hops: dict[str, list[str]] | None = None, **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self.screens = screens
        self.hops = hops or {}

    def _browser(self, args: tuple[str, ...]) -> _Result:
        result = super()._browser(args)
        if args[0] == "open" and args[1] in self.hops:
            request = self.requests[-1]["requestId"]
            for hop in reversed(self.hops[args[1]]):
                self.requests.insert(-1, {"url": hop, "requestId": request, "status": 302})
        if args[:2] == ("snapshot", "-i") and self.url in self.screens:
            return _Result("textbox Email  button Continue")
        return result


def test_unlabelled_identity_provider_hop_is_refused() -> None:
    hop = "https://accounts.partner.test/authorize?client_id=app"
    browser = SignInScreens(hops={TARGET: [hop]})
    result = _run(browser, "element_present:Sign out")
    assert result["checks"]["probe_chain_on_target_origin"] is False
    assert result["authenticated"] is False


def test_one_time_code_step_on_the_target_is_refused() -> None:
    code_step = TARGET + "/?step=code"
    browser = SignInScreens(screens=(code_step,), redirects={TARGET: code_step})
    result = _run(browser, "url_contains:/dashboard")
    assert result["checks"]["probe_on_target"] is False
    assert result["authenticated"] is False


def test_passwordless_email_entry_on_another_route_is_refused() -> None:
    email_entry = TARGET + "/#/enter-email"
    browser = SignInScreens(screens=(email_entry,), redirects={TARGET: email_entry})
    result = _run(browser, "url_contains:/dashboard")
    assert result["checks"]["probe_on_target"] is False
    assert result["authenticated"] is False


def test_passwordless_email_entry_on_the_target_is_refused() -> None:
    for condition in ("url_contains:/dashboard", "element_present:Sign out"):
        result = _run(SignInScreens(screens=(TARGET,)), condition)
        assert result["checks"]["protected_probe"] is False, condition
        assert result["authenticated"] is False, condition


class SessionApi(FakeBrowser):
    """The API at ``/api/me`` answers the signed-in session with ``signed_in`` (in turn) and a
    session that never signed in with ``anonymous``."""

    def __init__(
        self, signed_in: tuple[int, ...] = (200,), anonymous: int = 401, **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self.signed_in = list(signed_in)
        self.anonymous = anonymous
        self.session = ""

    async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
        if command[:2] == ("recon-browser", "--session"):
            self.session = command[2]
        return await super().exec(*command, shell=shell, **kwargs)

    def _browser(self, args: tuple[str, ...]) -> _Result:
        if args[:2] == ("open", TARGET + "/api/me"):
            anonymous = self.session.startswith("recon_anon_")
            if anonymous:
                status = self.anonymous
            else:
                status = self.signed_in.pop(0) if len(self.signed_in) > 1 else self.signed_in[0]
            request = str(len(self.requests))
            self.requests.append({"url": args[1], "requestId": request, "status": status})
            if status != 204:
                self.url = args[1]
            return _Result(code=1 if status == 204 else 0)
        return super()._browser(args)


def _api_sessions(browser: FakeBrowser) -> list[str]:
    return [
        c[2]
        for c in browser.calls
        if c[0] == "recon-browser" and c[3:5] == ("open", TARGET + "/api/me")
    ]


@pytest.mark.parametrize("anonymous", [401, 403])
def test_api_ok_lands_on_fresh_differential_proof(anonymous: int) -> None:
    browser = SessionApi(anonymous=anonymous)
    result = _run(browser, "api_ok:/api/me")
    assert result["checks"]["probe_api_ok"] is True
    assert result["checks"]["probe_api_refuses_anonymous"] is True
    assert result["authenticated"] is True
    # The success check, then this probe's own signed-in and anonymous requests.
    assert _api_sessions(browser) == ["recon-admin", "recon-admin", "recon_anon_recon-admin"]
    anonymous_calls = [
        c[3:] for c in browser.calls if c[0] == "recon-browser" and c[2] == "recon_anon_recon-admin"
    ]
    assert anonymous_calls[0] == ("close",)
    assert anonymous_calls[-1] == ("close",)


@pytest.mark.parametrize("anonymous", [200, 204, 302, 404, 500])
def test_api_ok_answering_without_credentials_proves_nothing(anonymous: int) -> None:
    result = _run(SessionApi(anonymous=anonymous), "api_ok:/api/me")
    assert result["checks"]["probe_api_refuses_anonymous"] is False
    assert result["authenticated"] is False


@pytest.mark.parametrize("later", [401, 403, 500])
def test_api_ok_is_asked_again_in_the_probe(later: int) -> None:
    result = _run(SessionApi(signed_in=(200, later)), "api_ok:/api/me")
    assert result["checks"]["success_condition"] is True
    assert result["checks"]["probe_api_ok"] is False
    assert result["authenticated"] is False


def test_api_ok_probe_still_needs_the_target_landing() -> None:
    result = _run(SessionApi(statuses={TARGET: 401}), "api_ok:/api/me")
    assert "probe_api_ok" not in result["checks"]
    assert result["authenticated"] is False


def test_anonymous_api_session_is_not_a_role_session() -> None:
    names = {
        ap._session_name(ap._slug(role))
        for role in ("Admin Anon", "admin_anon", "anon", "Spec Anon")
    }
    assert not any(name.startswith("recon_anon_") for name in names)


def test_anonymous_api_request_needs_a_fresh_session() -> None:
    class StuckAnonymous(SessionApi):
        async def exec(self, *command: str, shell: bool = False, **kwargs: Any) -> _Result:
            if command[2:4] == ("recon_anon_recon-admin", "close"):
                self.calls.append(command)
                return _Result(code=1)
            return await super().exec(*command, shell=shell, **kwargs)

    browser = StuckAnonymous()
    result = _run(browser, "api_ok:/api/me")
    assert result["checks"]["probe_api_refuses_anonymous"] is False
    assert result["authenticated"] is False
    assert "recon_anon_recon-admin" not in _api_sessions(browser)
