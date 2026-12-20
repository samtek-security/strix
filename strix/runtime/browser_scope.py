# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The managed Chromium policy that keeps the sandbox browser inside an engagement's scope.

Two parts of one policy file, each refusing on its own:

- ``ProxySettings`` holds a PAC script that sees every request the browser makes, subresources,
  iframes, page and worker WebSockets included. An in-scope request goes to the run's own proxy;
  anything else goes to a loopback refusal listener, which records it and answers 403. The script
  never returns ``DIRECT`` and calls no DNS function, so a dead listener means refused and an
  out-of-scope name is never resolved from the browser.
- ``URLBlocklist`` ``["*"]`` with a ``URLAllowlist`` of the scope refuses out-of-scope navigation
  and redirects (``ERR_BLOCKED_BY_ADMINISTRATOR``). It does not see subresources, which is why the
  PAC exists.

A policy outranks the browser's command line, so ``--proxy-server`` cannot undo either part. The
host rules mirror Recon's shared host normaliser (``hostfold.Normalize``) and the egress gateway's
``host_matches`` and ``port_allowed``. An entry either cannot express exactly raises
``BrowserScopeError``: the browser must never start under a policy wider than the scope.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from typing import Any


POLICY_PATH = "/etc/chromium/policies/managed/recon-scope.json"
REFUSAL_PORT = 48081
REFUSAL_ROUTE = f"PROXY 127.0.0.1:{REFUSAL_PORT}"
# Where the Docker sandbox's entrypoint has the refusal listener record.
DOCKER_REFUSALS = "/var/lib/recon-sandbox/browser-refusals.jsonl"
# Reading a record: at most 10000 records of under 200 bytes from the listener, so anything longer
# was not written by it. A non-regular file or a stalled read gives up within 3 s, so a teardown
# that reads it still fits its own deadline.
RECORD_READ_LIMIT = 4 * 1024 * 1024
# The read's exit status when the listener never wrote a record file. Anything else non-zero is a
# failed read, which must never count as an empty record.
RECORD_ABSENT = 3


def read_record_command(path: str) -> list[str]:
    """Reads the record, deciding in the same exec whether the file is there at all. Absent means
    the directory listed without error and the name is not in it: a lookup that fails (EIO, a
    directory the read cannot enter) gives no listing, so it exits non-zero, never RECORD_ABSENT.
    Globbing is off and names are compared whole, so no other entry can hide this one."""
    script = (
        'set -f; d="${1%/*}"; n="${1##*/}"; listing=$(ls -A -- "$d") || exit 1; found=""; '
        'for f in $listing; do if test "$f" = "$n"; then found=1; fi; done; '
        f'test -n "$found" || exit {RECORD_ABSENT}; '
        f'test -f "$1" && test ! -L "$1" && exec head -c {RECORD_READ_LIMIT} -- "$1"'
    )
    return ["timeout", "3", "sh", "-c", script, "sh", path]


# Chromium reads at most 1000 entries from either list and ignores the rest. A blocklist cut short
# would allow what it dropped, so a scope that needs more refuses to start.
_MAX_LIST_ENTRIES = 1000
_SCHEMES = ("http", "https", "ws", "wss")
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")


class BrowserScopeError(ValueError):
    """The scope cannot be written as a browser policy no wider than the scope."""


def canonical_host(host: str) -> str | None:
    """hostfold.Normalize for a scope entry with no port: ASCII only, ASCII lowercase, one
    trailing dot and IPv6 brackets dropped, all-numeric labels a strict IPv4 literal. None for
    anything else."""
    h = host.strip(" \t\n\v\f\r") if isinstance(host, str) else ""
    if not h or not h.isascii() or "%" in h:
        return None
    h = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in h)
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    elif h.endswith("."):
        h = h[:-1]
    if not h:
        return None
    labels = h.split(".")
    if ":" in h or all(label.isdigit() for label in labels):
        try:
            return str(ipaddress.ip_address(h))
        except ValueError:
            return None
    if any(not label or any(c not in _LABEL_CHARS for c in label) for label in labels):
        return None
    return h


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _pattern(entry: object) -> tuple[str, bool]:
    """(canonical host, covers subdomains) for a scope entry; ``.example.gov`` covers both
    the domain and its subdomains."""
    if not isinstance(entry, str):
        raise BrowserScopeError("scope host entry is not a string")
    suffix = entry.startswith(".")
    host = canonical_host(entry[1:] if suffix else entry)
    if host is None or (suffix and _is_ip(host)):
        raise BrowserScopeError(f"scope host entry {entry!r} has no exact browser form")
    return host, suffix


def _covers(outer: tuple[str, bool], inner: tuple[str, bool]) -> bool:
    """Every host inner matches is also matched by outer."""
    (o, o_sub), (i, i_sub) = outer, inner
    if not o_sub:
        return not i_sub and o == i
    return i == o or i.endswith("." + o)


def _filter_host(pattern: tuple[str, bool]) -> str:
    """Chromium's URL filter host: a leading dot turns subdomain matching off, and a bare
    domain matches its subdomains. An IP literal never matches subdomains."""
    host, suffix = pattern
    if ":" in host:
        return f"[{host}]"
    if _is_ip(host) or suffix:
        return host
    return "." + host


def _signed_ports(scope: dict[str, Any]) -> list[tuple[tuple[str, bool], list[int] | None]] | None:
    """The scope's signed port entries as (pattern, ports), ports None for any port; None when the
    scope signs no ports at all."""
    entries = scope.get("allow_ports")
    if entries is None:
        return None
    if not isinstance(entries, list) or not entries:
        raise BrowserScopeError("scope.allow_ports is malformed")
    signed: list[tuple[tuple[str, bool], list[int] | None]] = []
    for entry in entries:
        ports = entry.get("ports") if isinstance(entry, dict) else None
        if not isinstance(ports, dict):
            raise BrowserScopeError("scope.allow_ports is malformed")
        if ports.get("all") is True and not ports.get("ports"):
            signed.append((_pattern(entry.get("host")), None))
            continue
        nums = ports.get("ports")
        if (
            not isinstance(nums, list)
            or not nums
            or any(type(n) is not int or not 1 <= n <= 65535 for n in nums)
        ):
            raise BrowserScopeError("scope.allow_ports holds an invalid port")
        signed.append((_pattern(entry.get("host")), sorted(set(nums))))
    return signed


def _ports(
    signed: list[tuple[tuple[str, bool], list[int] | None]] | None,
    patterns: list[tuple[str, bool]],
) -> dict[tuple[str, bool], list[int] | None]:
    """The ports each pattern's own hosts may use: None for any port. A host takes the most
    specific signed entry that matches it, an exact entry before a suffix and then the longest,
    as the gateway's port_allowed does. A spec that signs no ports keeps any port."""
    if signed is None:
        return dict.fromkeys(patterns)
    result: dict[tuple[str, bool], list[int] | None] = {}
    for pattern in patterns:
        matches = [(p, ports) for p, ports in signed if _covers(p, pattern)]
        if not matches:
            raise BrowserScopeError(f"allow host {pattern[0]!r} has no signed ports")
        result[pattern] = max(matches, key=lambda m: (not m[0][1], len(m[0][0])))[1]
    return result


def _pac(
    allow: list[tuple[str, bool]],
    deny: list[tuple[str, bool]],
    ports: dict[tuple[str, bool], list[int] | None],
    in_scope_route: str,
) -> str:
    rules = [[h, s, ports[(h, s)]] for h, s in allow]
    data = json.dumps(
        {
            "allow": rules,
            "deny": [[h, s] for h, s in deny],
            "in": in_scope_route,
            "out": REFUSAL_ROUTE,
        },
        sort_keys=True,
    )
    # Ports follow the gateway: the most specific allow entry that matches the host decides.
    return f"""var S = {data};
var DEFAULT_PORTS = {{"http": 80, "https": 443, "ws": 80, "wss": 443}};
function covers(h, p, sub) {{
  return h === p || (sub && h.length > p.length && h.slice(-(p.length + 1)) === "." + p);
}}
function route(url) {{
  var m = /^([a-z][a-z0-9+.-]*):\\/\\/([^\\/?#]*)/.exec(url);
  if (!m || !DEFAULT_PORTS.hasOwnProperty(m[1])) return S.out;
  var auth = m[2].slice(m[2].lastIndexOf("@") + 1), host, port;
  var v6 = /^\\[([0-9a-f:.]+)\\](?::([0-9]{{1,5}}))?$/.exec(auth);
  var name = /^([a-z0-9_.-]+)(?::([0-9]{{1,5}}))?$/.exec(auth);
  if (v6) {{ host = v6[1]; port = v6[2]; }}
  else if (name) {{ host = name[1]; port = name[2]; }}
  else return S.out;
  if (host.charAt(host.length - 1) === ".") host = host.slice(0, -1);
  port = port === undefined ? DEFAULT_PORTS[m[1]] : parseInt(port, 10);
  if (!host || !(port > 0 && port < 65536)) return S.out;
  var i, best = null;
  for (i = 0; i < S.deny.length; i++) if (covers(host, S.deny[i][0], S.deny[i][1])) return S.out;
  for (i = 0; i < S.allow.length; i++) {{
    var a = S.allow[i];
    if (!covers(host, a[0], a[1])) continue;
    if (best === null || (!a[1] && best[1]) ||
        (a[1] === best[1] && a[0].length > best[0].length)) best = a;
  }}
  if (best === null) return S.out;
  if (best[2] !== null && best[2].indexOf(port) < 0) return S.out;
  return S.in;
}}
function FindProxyForURL(url, host) {{
  try {{ return route(String(url).toLowerCase()); }} catch (e) {{ return S.out; }}
}}
"""


def browser_policy(scope: object, in_scope_route: str) -> dict[str, Any]:
    """The managed policy for ``scope`` (an engagement's ``scope`` object). ``in_scope_route`` is
    the PAC result for in-scope traffic, ``PROXY host:port`` of the gateway or the sandbox's own
    proxy; anything else is refused, because the browser must never go direct."""
    if not isinstance(scope, dict):
        raise BrowserScopeError("engagement has no scope")
    route = in_scope_route.strip() if isinstance(in_scope_route, str) else ""
    host_port = route[len("PROXY ") :] if route.startswith("PROXY ") else ""
    if not host_port or any(c in host_port for c in ' ;"\\') or route == REFUSAL_ROUTE:
        raise BrowserScopeError("in-scope route must be a single PROXY host:port")
    raw_allow, raw_deny = scope.get("allow_hosts"), scope.get("deny_hosts") or []
    if not isinstance(raw_allow, list) or not raw_allow or not isinstance(raw_deny, list):
        raise BrowserScopeError("scope.allow_hosts is empty or malformed")
    deny = list(dict.fromkeys(_pattern(e) for e in raw_deny))
    allow = list(dict.fromkeys(_pattern(e) for e in raw_allow))
    signed = _signed_ports(scope)
    # A signed port entry narrower than an allow pattern sets its own hosts' ports at the gateway,
    # so the browser needs a rule of its own for it, or it would apply the broader entry's ports.
    rules = allow + [
        p for p, _ in signed or [] if p not in allow and any(_covers(a, p) for a in allow)
    ]
    rules = list(dict.fromkeys(rules))
    ports = _ports(signed, rules)
    live = [p for p in rules if not any(_covers(d, p) for d in deny)]

    blocklist = ["*"] + [_filter_host(d) for d in deny]
    allowlist: list[str] = []
    for pattern in live:
        # A broader allow pattern with other ports would also match this one's hosts; block them
        # here so only this pattern's own entries allow them. A host-only block loses to an entry
        # on the same host that also names a scheme and port.
        if any(o != pattern and _covers(o, pattern) and ports[o] != ports[pattern] for o in live):
            blocklist.append(_filter_host(pattern))
        host, own = _filter_host(pattern), ports[pattern]
        for scheme in _SCHEMES:
            if own is None:
                allowlist.append(f"{scheme}://{host}")
            else:
                allowlist.extend(f"{scheme}://{host}:{port}" for port in own)
    blocklist = list(dict.fromkeys(blocklist))
    if len(blocklist) > _MAX_LIST_ENTRIES or len(allowlist) > _MAX_LIST_ENTRIES:
        raise BrowserScopeError("scope needs more URL filter entries than Chromium reads")

    pac = _pac(live, deny, ports, route)
    return {
        "URLBlocklist": blocklist,
        "URLAllowlist": allowlist,
        "ProxySettings": {
            "ProxyMode": "pac_script",
            "ProxyPacUrl": "data:application/x-ns-proxy-autoconfig;base64,"
            + base64.b64encode(pac.encode("ascii")).decode("ascii"),
            "ProxyPacMandatory": True,
        },
        # A proxy carries no UDP: keep WebRTC, QUIC and DNS-over-HTTPS off it entirely.
        "WebRtcIPHandling": "disable_non_proxied_udp",
        "QuicAllowed": False,
        "DnsOverHttpsMode": "off",
    }


def policy_json(scope: object, in_scope_route: str) -> str:
    return json.dumps(browser_policy(scope, in_scope_route), indent=1, sort_keys=True) + "\n"
