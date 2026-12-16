"""Caido's start-up call to its cloud must never reach the sandbox's proxy.

The egress gateway counts that call as an out-of-scope host toward the engagement's RoE-violation
stop, so every engagement started with one violation spent before the agent acted. The entrypoint
runs Caido's own client behind a proxy that refuses every connection. These tests run the
entrypoint's launch block against a stand-in caido-cli that records the environment it was given.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path

import pytest


ENTRYPOINT = Path(__file__).resolve().parents[1] / "containers" / "docker-entrypoint.sh"
PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
SANDBOX_PROXY = "http://recon-egress-scan:8888"


def _launch_block() -> str:
    """The entrypoint from its first line through the line that records Caido's PID, minus the CA
    file check, which needs the image's /app."""
    text = ENTRYPOINT.read_text(encoding="utf-8")
    end = text.index("CAIDO_PID=$!")
    block = text[: end + len("CAIDO_PID=$!")]
    block = re.sub(
        r"if \[ ! -f /app/certs/ca\.p12 \]; then.*?\nfi\n", "", block, count=1, flags=re.S
    )
    assert "caido-cli" in block
    return block + '\nwait "$CAIDO_PID"\n'


@pytest.fixture
def caido_env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    dump = tmp_path / "caido.env"
    fake = bindir / "caido-cli"
    fake.write_text(f"#!/bin/sh\nenv > '{dump}'\n", encoding="utf-8")
    fake.chmod(0o755)
    script = tmp_path / "launch.sh"
    script.write_text(_launch_block().replace('"$CAIDO_LOG"', "/dev/null"), encoding="utf-8")
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}",
        **dict.fromkeys(PROXY_VARS, SANDBOX_PROXY),
        "NO_PROXY": "localhost,127.0.0.1,.caido.io",
        "no_proxy": "localhost,127.0.0.1,.caido.io",
    }
    bash = shutil.which("bash")
    assert bash
    subprocess.run([bash, str(script)], env=env, check=True, timeout=30)  # noqa: S603
    recorded: dict[str, str] = {}
    for line in dump.read_text(encoding="utf-8").splitlines():
        name, _, value = line.partition("=")
        recorded[name] = value
    return recorded


def test_caido_never_inherits_the_sandbox_proxy(caido_env: dict[str, str]) -> None:
    leaked = [name for name in PROXY_VARS if caido_env.get(name) == SANDBOX_PROXY]
    assert not leaked, f"caido-cli would send its cloud call to the egress gateway through {leaked}"


def test_every_proxy_variable_is_the_in_container_refusing_proxy(caido_env: dict[str, str]) -> None:
    # Loopback inside the sandbox, where nothing listens on the discard port, so every connection
    # Caido's client tries is refused before it leaves the container.
    for name in PROXY_VARS:
        url = urllib.parse.urlsplit(caido_env.get(name, ""))
        assert (url.scheme, url.hostname, url.port) == ("http", "127.0.0.1", 9), (
            f"{name} is {caido_env.get(name)!r}, not the refusing loopback proxy"
        )


def test_no_host_is_exempt_from_the_refusing_proxy(caido_env: dict[str, str]) -> None:
    # A NO_PROXY entry would let Caido reach that host directly, around the refusing proxy.
    assert caido_env.get("NO_PROXY", "") == ""
    assert caido_env.get("no_proxy", "") == ""
