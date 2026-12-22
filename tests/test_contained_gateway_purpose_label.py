# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""gateway_purpose, when a caller sets it, is stamped onto the gateway container as its own
recon.purpose label - the one thing that tells a short-lived caller's gateway (a reachability
preflight, say) apart from the engagement's lasting one, since every other label they carry is
otherwise identical."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import docker
import pytest

from strix.runtime import backends, gateway_staging


class _StopError(Exception):
    pass


def _gateway_labels(monkeypatch: pytest.MonkeyPatch, tmp_path: Any, **backend_kwargs: Any) -> dict[str, str]:
    spec = tmp_path / "gateway.json"
    spec.write_text("{}")
    spec.chmod(0o600)
    scan_id = "scan-1"
    boundary = {
        "recon.sandbox": "true",
        "recon.scan_id": scan_id,
        "recon.owner": "contained-egress",
    }
    net_name = f"recon-net-{scan_id}"

    net = MagicMock()
    net.attrs = {
        "Name": net_name,
        "Driver": "bridge",
        "Internal": True,
        "Labels": {**boundary, "recon.role": "agent-gateway-network"},
        "Containers": {},
        "Options": backends.host_isolation.isolated_options(),
    }
    volume = MagicMock()
    volume.attrs = {"Labels": {**boundary, "recon.role": "gateway-ca-volume"}}
    client = MagicMock()
    client.version.return_value = {"Version": "29.9.2"}
    client.networks.create.return_value = net
    client.volumes.create.return_value = volume
    client.containers.run.side_effect = _StopError
    client.networks.list.return_value = []
    client.containers.list.return_value = []
    client.volumes.get.side_effect = docker.errors.NotFound("no such volume")
    monkeypatch.setattr(docker, "from_env", lambda: client)
    monkeypatch.setattr(gateway_staging, "needs_staging", lambda *_a, **_k: False)
    monkeypatch.delenv("RECON_GATEWAY_CAPTURE", raising=False)
    token = tmp_path / "reporter-token"
    token.write_text("t" * 32)
    token.chmod(0o600)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", "http://control-plane.test:4001")
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", str(token))

    with pytest.raises(_StopError):
        asyncio.run(
            backends._contained_docker_backend(
                image="agent:1",
                manifest=SimpleNamespace(),
                exposed_ports=(),
                scan_id=scan_id,
                gateway_spec_path=str(spec),
                **backend_kwargs,
            )
        )
    labels: dict[str, str] = client.containers.run.call_args.kwargs["labels"]
    return labels


def test_a_preflight_gateway_carries_its_own_purpose_label(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    labels = _gateway_labels(monkeypatch, tmp_path, gateway_purpose="preflight")
    assert labels["recon.purpose"] == "preflight"


def test_a_gateway_with_no_purpose_given_carries_an_empty_label(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    labels = _gateway_labels(monkeypatch, tmp_path)
    assert labels["recon.purpose"] == ""
