# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The managed browser policy refuses everything outside the engagement's scope."""
# ruff: noqa: S603, S607  (fixed node argv)

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from typing import Any

import pytest

from strix.runtime.browser_scope import (
    REFUSAL_ROUTE,
    BrowserScopeError,
    browser_policy,
    canonical_host,
)


IN = "PROXY 10.0.0.5:8080"
SCOPE: dict[str, Any] = {
    "allow_hosts": [
        ".example.gov",
        "app.example.gov",
        "10.1.2.3",
        "2001:db8::1",
        "xn--bcher-kva.gov",
    ],
    "deny_hosts": ["admin.example.gov", ".internal.example.gov"],
    "allow_ports": [
        {"host": ".example.gov", "ports": {"ports": [443]}},
        {"host": "app.example.gov", "ports": {"ports": [8443]}},
        {"host": "10.1.2.3", "ports": {"all": True}},
        {"host": "2001:db8::1", "ports": {"ports": [80]}},
        {"host": "xn--bcher-kva.gov", "ports": {"ports": [443]}},
    ],
}

# (url, in scope). The gateway's rules: deny wins, the most specific port entry decides.
CASES = [
    ("https://example.gov/", True),
    ("https://www.example.gov/a?b=c", True),
    ("https://WWW.Example.GOV./", True),
    ("wss://www.example.gov/socket", True),
    ("http://www.example.gov:443/", True),
    ("http://www.example.gov/", False),
    ("https://www.example.gov:8443/", False),
    ("https://app.example.gov:8443/", True),
    ("https://app.example.gov/", False),
    ("https://admin.example.gov/", False),
    ("https://x.internal.example.gov/", False),
    ("https://internal.example.gov/", False),
    ("https://example.gov.evil.test/", False),
    ("https://notexample.gov/", False),
    ("https://evil.test/?u=https://example.gov/", False),
    ("https://user@evil.test/", False),
    ("https://example.gov@evil.test/", False),
    ("http://10.1.2.3:9999/", True),
    ("http://10.1.2.4/", False),
    ("http://[2001:db8::1]/", True),
    ("http://[2001:db8::1]:8080/", False),
    ("http://[2001:db8::2]/", False),
    ("https://xn--bcher-kva.gov/", True),
    ("ftp://example.gov/", False),
    ("ftp://www.example.gov:443/", False),
    ("file:///etc/passwd", False),
    ("https://www.example.gov:0/", False),
    ("https://www.example.gov:99999/", False),
    ("garbage", False),
]


def _pac(policy: dict[str, Any]) -> str:
    url = policy["ProxySettings"]["ProxyPacUrl"]
    prefix = "data:application/x-ns-proxy-autoconfig;base64,"
    assert url.startswith(prefix)
    return base64.b64decode(url[len(prefix) :]).decode("ascii")


def _run_pac(pac: str, urls: list[str]) -> list[str]:
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    driver = pac + (
        "\nconsole.log(JSON.stringify("
        "JSON.parse(process.argv[1]).map(u => FindProxyForURL(u, ''))));"
    )
    done = subprocess.run(
        ["node", "-e", driver, json.dumps(urls)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(done.stdout)


def test_pac_routes_exactly_the_scope() -> None:
    routes = _run_pac(_pac(browser_policy(SCOPE, IN)), [u for u, _ in CASES])
    assert {u: r for (u, _), r in zip(CASES, routes, strict=True)} == {
        u: IN if ok else REFUSAL_ROUTE for u, ok in CASES
    }


def test_pac_never_goes_direct_and_resolves_nothing() -> None:
    pac = _pac(browser_policy(SCOPE, IN))
    assert "DIRECT" not in pac
    for name in (
        "dnsResolve",
        "isInNet",
        "isResolvable",
        "myIpAddress",
        "dnsDomainIs",
        "isPlainHostName",
    ):
        assert name not in pac
    # An error inside the script refuses: a URL object whose String() throws.
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    driver = pac + "\nconsole.log(FindProxyForURL({toString() { throw new Error('x'); }}, ''));"
    done = subprocess.run(
        ["node", "-e", driver], capture_output=True, text=True, check=True, timeout=30
    )
    assert done.stdout.strip() == REFUSAL_ROUTE


def test_url_lists_block_everything_but_the_scope() -> None:
    policy = browser_policy(SCOPE, IN)
    assert policy["URLBlocklist"] == [
        "*",
        ".admin.example.gov",
        "internal.example.gov",
        ".app.example.gov",
    ]
    assert policy["URLAllowlist"] == [
        f"{s}://{h}"
        for h in (
            "example.gov:443",
            ".app.example.gov:8443",
            "10.1.2.3",
            "[2001:db8::1]:80",
            ".xn--bcher-kva.gov:443",
        )
        for s in ("http", "https", "ws", "wss")
    ]


def test_udp_paths_are_closed() -> None:
    policy = browser_policy(SCOPE, IN)
    assert policy["WebRtcIPHandling"] == "disable_non_proxied_udp"
    assert policy["QuicAllowed"] is False
    assert policy["DnsOverHttpsMode"] == "off"
    assert policy["ProxySettings"]["ProxyPacMandatory"] is True


def test_a_scope_without_signed_ports_allows_any_port() -> None:
    policy = browser_policy({"allow_hosts": ["app.example.gov"]}, IN)
    assert policy["URLAllowlist"] == [
        f"{s}://.app.example.gov" for s in ("http", "https", "ws", "wss")
    ]
    assert _run_pac(_pac(policy), ["http://app.example.gov:1/", "http://www.app.example.gov/"]) == [
        IN,
        REFUSAL_ROUTE,
    ]


def test_a_signed_port_narrower_than_its_allow_host_gets_its_own_rule() -> None:
    """The gateway takes a host's ports from the most specific signed entry, listed host or not."""
    scope = {
        "allow_hosts": [".example.gov"],
        "allow_ports": [
            {"host": ".example.gov", "ports": {"ports": [443]}},
            {"host": "app.example.gov", "ports": {"ports": [8443]}},
            {"host": ".other.gov", "ports": {"ports": [443]}},
        ],
    }
    policy = browser_policy(scope, IN)
    urls = {
        "https://www.example.gov/": True,
        "https://app.example.gov/": False,
        "https://app.example.gov:8443/": True,
        "https://x.app.example.gov/": True,
        "https://www.other.gov/": False,
    }
    assert _run_pac(_pac(policy), list(urls)) == [
        IN if ok else REFUSAL_ROUTE for ok in urls.values()
    ]
    assert policy["URLBlocklist"] == ["*", ".app.example.gov"]
    assert "https://.app.example.gov:8443" in policy["URLAllowlist"]
    assert not any("other.gov" in entry for entry in policy["URLAllowlist"])


def test_an_allow_host_inside_a_deny_is_dropped() -> None:
    policy = browser_policy({"allow_hosts": ["a.x.gov", ".b.x.gov"], "deny_hosts": [".x.gov"]}, IN)
    assert policy["URLAllowlist"] == []
    assert _run_pac(_pac(policy), ["https://a.x.gov/", "https://c.b.x.gov/"]) == [REFUSAL_ROUTE] * 2


@pytest.mark.parametrize(
    "scope",
    [
        None,
        {"allow_hosts": []},
        {"allow_hosts": ["*"]},
        {"allow_hosts": ["*.example.gov"]},
        {"allow_hosts": ["bücher.gov"]},
        {"allow_hosts": [".10.1.2.3"]},
        {"allow_hosts": ["1.2.3"]},
        {"allow_hosts": ["example.gov/path"]},
        {"allow_hosts": [7]},
        {"allow_hosts": ["example.gov"], "deny_hosts": ["*"]},
        {"allow_hosts": ["example.gov"], "allow_ports": []},
        {
            "allow_hosts": ["example.gov"],
            "allow_ports": [{"host": "other.gov", "ports": {"all": True}}],
        },
        {
            "allow_hosts": ["example.gov"],
            "allow_ports": [{"host": "example.gov", "ports": {"ports": [0]}}],
        },
        {
            "allow_hosts": ["example.gov"],
            "allow_ports": [{"host": "example.gov", "ports": {"ports": [True]}}],
        },
        {"allow_hosts": [f"h{i}.gov" for i in range(300)]},
    ],
)
def test_a_scope_with_no_exact_browser_form_refuses(scope: Any) -> None:
    with pytest.raises(BrowserScopeError):
        browser_policy(scope, IN)


@pytest.mark.parametrize("route", ["", "DIRECT", "PROXY a:1; DIRECT", REFUSAL_ROUTE, 'PROXY a"b:1'])
def test_the_in_scope_route_is_one_proxy(route: str) -> None:
    with pytest.raises(BrowserScopeError):
        browser_policy(SCOPE, route)


def test_canonical_host_mirrors_hostfold() -> None:
    assert canonical_host(" WWW.Example.GOV. ") == "www.example.gov"
    assert canonical_host("[2001:DB8:0::1]") == "2001:db8::1"
    assert canonical_host("010.1.2.3") is None
    assert canonical_host("fe80::1%eth0") is None
    assert canonical_host("a..b") is None
    assert re.fullmatch(r"[a-z0-9_.-]+", canonical_host("under_score.gov") or "")
