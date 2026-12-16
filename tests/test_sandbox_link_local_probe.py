# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The contained agent's network has no route off it, so the link-local addresses Chromium sends
outside any proxy (the cloud metadata address among them) are unreachable from the sandbox.

The browser policy cannot cover those: Chromium resolves loopback and link-local destinations
without consulting the PAC. This probe shows the network layer does, on the network shape the
contained Docker backend creates. An ordinary bridge is the control: there the same attempts
leave the container.
"""
# ruff: noqa: S603, S607  (fixed docker argv)

from __future__ import annotations

import json
import os
import subprocess
import uuid
from typing import Any

import pytest

from strix.runtime import host_isolation
from tests.test_browser_scope_probe import _docker_host


# Each address gets one connection attempt, reported by its outcome. ENETUNREACH means the kernel
# had no route and nothing left the container; anything else (a timeout, a refusal, a connection)
# means the packet went out, which is what the ordinary bridge shows for the same addresses.
PROBE = r"""
import errno, json, socket, sys
def reach(addr):
    try:
        socket.create_connection((addr, 80), timeout=3).close()
        return "connected"
    except OSError as e:
        return errno.errorcode.get(e.errno, type(e).__name__)
with open("/proc/net/route") as f:
    default = any(line.split()[1] == "00000000" for line in f.readlines()[1:])
print(json.dumps({
    "default_route": default,
    "metadata": reach("169.254.169.254"),
    "link_local": reach("169.254.1.1"),
    "off_network": reach(sys.argv[1]),
}))
"""


def _run(host: str, image: str, network: str) -> dict[str, Any]:
    done = subprocess.run(
        [
            "docker",
            "-H",
            host,
            "run",
            "--rm",
            "--network",
            network,
            "--entrypoint",
            "/usr/bin/python3",
            image,
            "-I",
            "-c",
            PROBE,
            "192.0.2.10",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_contained_network_reaches_no_link_local_address() -> None:
    host = _docker_host()
    image = os.environ.get("RECON_SANDBOX_IMAGE", "recon-sandbox:1.0.0")
    if subprocess.run(
        ["docker", "-H", host, "image", "inspect", image], capture_output=True, check=False
    ).returncode:
        pytest.skip(f"{image} is not present locally")

    suffix = uuid.uuid4().hex[:8]
    contained, ordinary = f"recon-probe-internal-{suffix}", f"recon-probe-bridge-{suffix}"
    options = [f"--opt={k}={v}" for k, v in host_isolation.isolated_options().items()]
    try:
        # The contained backend's own network shape: internal, with isolated gateways.
        subprocess.run(
            ["docker", "-H", host, "network", "create", "--internal", *options, contained],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["docker", "-H", host, "network", "create", ordinary], check=True, capture_output=True
        )
        routed = _run(host, image, ordinary)
        inside = _run(host, image, contained)
    finally:
        for network in (contained, ordinary):
            subprocess.run(
                ["docker", "-H", host, "network", "rm", network], capture_output=True, check=False
            )

    # The control: on an ordinary bridge the same attempts leave the container.
    assert routed["default_route"] is True, routed
    assert all(routed[k] != "ENETUNREACH" for k in ("metadata", "link_local", "off_network")), (
        routed
    )
    # The contained network: no route, so none of them leaves.
    assert inside == {
        "default_route": False,
        "metadata": "ENETUNREACH",
        "link_local": "ENETUNREACH",
        "off_network": "ENETUNREACH",
    }
