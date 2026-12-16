# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The scope policy, loaded by the sandbox's Chromium, lets nothing reach an out-of-scope host.

Opt-in: it runs the sandbox image on a local Docker daemon. Every probe host resolves to the
container itself, and the probe sites log each request with the Host it named, so a logged
out.test request is one that left the browser for an out-of-scope host. Each variant drops one
part of the policy to show the probe catches what that part stops.
"""
# ruff: noqa: S603, S607  (fixed docker argv)

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from strix.runtime.browser_scope import browser_policy


STRIX = Path(__file__).resolve().parents[1]
PROBE = STRIX / "tests" / "data" / "browser_scope"
REFUSALS = STRIX / "containers" / "browser-refusals.py"
HOSTS = ("in.test", "out.test", "sub.in.test", "deep.sub.in.test", "x.internal.in.test")
GATEWAY = "PROXY 127.0.0.1:3128"
SCOPE = {
    "allow_hosts": ["in.test"],
    "allow_ports": [{"host": "in.test", "ports": {"ports": [8000]}}],
}
PAGE = ["http://in.test:8000/page?@IP@", "http://in.test:8000/redir", "http://out.test:8000/nav"]
# Every way out the page tries, as the probe sites log it.
OUT_OF_SCOPE = {
    "out.test:8000 /img.png",
    "out.test:8000 /fetch",
    "out.test:8000 /iframe",
    "out.test:8000 /ws-page",
    "out.test:8000 /ws-worker",
    "out.test:8000 /sw-fetch",
    "out.test:8000 /redirected",
    "out.test:8000 /nav",
}


def _docker_host() -> str:
    if os.environ.get("RECON_BROWSER_SCOPE_DOCKER_PROBE") != "1":
        pytest.skip(
            "set RECON_BROWSER_SCOPE_DOCKER_PROBE=1 to run the probe on a local Docker daemon"
        )
    if not shutil.which("docker"):
        pytest.skip("no Docker CLI")
    host = subprocess.run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    ).stdout.strip()
    if not host.startswith("unix://"):
        pytest.skip("the probe bind-mounts files, so it runs on a local Docker daemon only")
    return host


def _probe(
    tmp_path: Path, policy: dict[str, Any], urls: list[str]
) -> tuple[set[str], list[dict], str]:
    host = _docker_host()
    image = os.environ.get("RECON_SANDBOX_IMAGE", "recon-sandbox:1.0.0")
    if subprocess.run(
        ["docker", "-H", host, "image", "inspect", image], capture_output=True, check=False
    ).returncode:
        pytest.skip(f"{image} is not present locally")
    out = tmp_path / "out"
    out.mkdir(parents=True)
    out.chmod(0o777)
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(json.dumps(policy))
    policy_file.chmod(0o644)
    done = subprocess.run(
        [
            "docker",
            "-H",
            host,
            "run",
            "--rm",
            "--user",
            "pentester",
            "--entrypoint",
            "/bin/bash",
            *[a for h in HOSTS for a in ("--add-host", f"{h}:127.0.0.1")],
            "-v",
            f"{PROBE}:/probe:ro",
            "-v",
            f"{REFUSALS}:/refusals.py:ro",
            "-v",
            f"{out}:/out",
            "-v",
            f"{policy_file}:/etc/chromium/policies/managed/recon-scope.json:ro",
            image,
            "/probe/probe.sh",
            *urls,
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=600,
    )
    hits_file, refusals_file = out / "hits.log", out / "refusals.jsonl"
    hits = set(hits_file.read_text().splitlines()) if hits_file.exists() else set()
    refusals = (
        [json.loads(x) for x in refusals_file.read_text().splitlines()]
        if refusals_file.exists()
        else []
    )
    return hits, refusals, done.stdout


def _without(policy: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {k: v for k, v in policy.items() if k not in keys}


def test_without_a_policy_every_way_out_reaches_the_out_of_scope_host(tmp_path: Path) -> None:
    hits, _refusals, _titles = _probe(tmp_path, {}, PAGE)
    assert hits >= OUT_OF_SCOPE
    assert any(h.startswith("udp:3478 ") for h in hits)


def test_the_policy_refuses_every_way_out_and_records_it(tmp_path: Path) -> None:
    hits, refusals, titles = _probe(tmp_path, browser_policy(SCOPE, GATEWAY), PAGE)
    assert {h for h in hits if h.startswith("out.test")} == set()
    assert not any(h.startswith("udp:") for h in hits)
    assert {
        "in.test:8000 /page",
        "in.test:8000 /p.png",
        "in.test:8000 /ws",
        "in.test:8000 /sw.js",
        "in.test:8000 /redir",
    } <= hits
    assert '"ws_in":"open"' in titles
    assert '"sw":"ready"' in titles
    assert refusals
    assert {(r["outcome"], r["host"], r.get("port")) for r in refusals} == {
        ("refused", "out.test", 8000)
    }


def test_the_url_lists_alone_leave_subresources_open(tmp_path: Path) -> None:
    hits, _refusals, _titles = _probe(
        tmp_path, _without(browser_policy(SCOPE, GATEWAY), "ProxySettings"), PAGE
    )
    assert "out.test:8000 /nav" not in hits
    assert "out.test:8000 /redirected" not in hits
    assert {"out.test:8000 /img.png", "out.test:8000 /ws-worker", "out.test:8000 /sw-fetch"} <= hits


def test_the_pac_alone_refuses_every_way_out(tmp_path: Path) -> None:
    policy = _without(browser_policy(SCOPE, GATEWAY), "URLBlocklist", "URLAllowlist")
    hits, refusals, _titles = _probe(tmp_path, policy, PAGE)
    assert {h for h in hits if h.startswith("out.test")} == set()
    assert {r["host"] for r in refusals} == {"out.test"}


def test_webrtc_reaches_out_without_its_udp_setting(tmp_path: Path) -> None:
    hits, _refusals, _titles = _probe(
        tmp_path, _without(browser_policy(SCOPE, GATEWAY), "WebRtcIPHandling"), PAGE
    )
    assert any(h.startswith("udp:3478 ") for h in hits)
    assert {h for h in hits if h.startswith("out.test")} == set()


# The second scope signs sub.in.test's port without listing the host: the gateway still applies
# that narrower entry, so the browser has to as well.
@pytest.mark.parametrize("allow_hosts", [[".in.test", "sub.in.test"], [".in.test"]])
def test_each_layer_alone_matches_the_gateway_on_ports_and_denies(
    tmp_path: Path, allow_hosts: list[str]
) -> None:
    scope = {
        "allow_hosts": allow_hosts,
        "deny_hosts": ["deep.sub.in.test", ".internal.in.test"],
        "allow_ports": [
            {"host": ".in.test", "ports": {"ports": [8000]}},
            {"host": "sub.in.test", "ports": {"ports": [8443]}},
        ],
    }
    expected = {
        "http://in.test:8000/nav": True,
        "http://in.test:8443/nav": False,
        "http://sub.in.test:8443/nav": True,
        "http://sub.in.test:8000/nav": False,
        "http://deep.sub.in.test:8000/nav": False,
        "http://x.internal.in.test:8000/nav": False,
    }
    policy = browser_policy(scope, GATEWAY)
    for name, variant in (
        ("url lists", _without(policy, "ProxySettings")),
        ("pac", _without(policy, "URLBlocklist", "URLAllowlist")),
    ):
        hits, _refusals, _titles = _probe(
            tmp_path / name.replace(" ", "-"), variant, list(expected)
        )
        reached = {u: f"{u.split('/')[2]} /nav" in hits for u in expected}
        assert reached == expected, name
