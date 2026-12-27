# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The contained gateway gets lab host names from a reviewed file, and nothing else does."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import docker
import pytest

from strix.runtime import backends, gateway_hosts, gateway_staging
from tests.test_contained_gateway_staging import AUTHORITY_CA


class _StopError(Exception):
    pass


def _run_backend(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    reporter_url: str = "http://control-plane.test:4001",
    authority_url: str = "",
) -> MagicMock:
    spec = tmp_path / "gateway.json"
    spec.write_text("{}")
    spec.chmod(0o600)
    scan_id = "scan-1"
    boundary = {
        "recon.sandbox": "true",
        "recon.scan_id": scan_id,
        "recon.owner": "contained-egress",
    }
    net = MagicMock()
    net.attrs = {
        "Name": f"recon-net-{scan_id}",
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
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", reporter_url)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", str(token))
    authority = tmp_path / "authority-token"
    authority.write_text("a" * 40)
    authority.chmod(0o600)
    certificate = tmp_path / "authority-ca.pem"
    certificate.write_text(AUTHORITY_CA)
    certificate.chmod(0o644)
    with pytest.raises((_StopError, ValueError)) as raised:
        asyncio.run(
            backends._contained_docker_backend(
                image="agent:1",
                manifest=SimpleNamespace(),
                exposed_ports=(),
                scan_id=scan_id,
                gateway_spec_path=str(spec),
                authority_token_path=str(authority) if authority_url else "",
                authority_url=authority_url,
                authority_ca_path=str(certificate) if authority_url else "",
            )
        )
    client.raised = raised.value
    return client


_PINNED: dict[str, pytest.MonkeyPatch] = {}


@pytest.fixture(autouse=True)
def _checked_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that was checked: the lab address is cleared and _hosts_file pins what it writes."""
    monkeypatch.setenv(gateway_hosts.ADDRESSES_ENV, "100.113.176.2")
    # A well-formed pin no file matches, for the tests that never get as far as hashing.
    monkeypatch.setenv(gateway_hosts.SHA256_ENV, "0" * 64)
    _PINNED["mp"] = monkeypatch


def _hosts_file(tmp_path: Any, text: str, mode: int = 0o644) -> str:
    path = tmp_path / "bench-hosts"
    path.write_text(text)
    path.chmod(mode)
    _PINNED["mp"].setenv(gateway_hosts.SHA256_ENV, hashlib.sha256(path.read_bytes()).hexdigest())
    return str(path)


def test_a_file_edited_after_the_run_was_checked_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    path = _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\n")
    monkeypatch.setenv(gateway_hosts.ENV, path)
    assert gateway_hosts.load_from_env() == {"sqli.lab.test": "100.113.176.2"}
    with Path(path).open("a") as handle:
        handle.write("xss.lab.test 100.113.176.2\n")
    with pytest.raises(ValueError, match="not the file this run was checked against"):
        gateway_hosts.load_from_env()
    client = _run_backend(monkeypatch, tmp_path)
    assert isinstance(client.raised, ValueError)
    client.containers.run.assert_not_called()


@pytest.mark.parametrize("pin", ["", "0" * 63, "A" * 64])
def test_a_file_with_no_usable_pin_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, pin: str
) -> None:
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\n"))
    monkeypatch.setenv(gateway_hosts.SHA256_ENV, pin)
    with pytest.raises(ValueError, match="names no SHA-256"):
        gateway_hosts.load_from_env()


def test_an_address_outside_the_cleared_lab_set_stops_the_run_whatever_the_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    # The pin matches this very file, so only the address check stands between it and the scan.
    monkeypatch.setenv(
        gateway_hosts.ENV,
        _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\nxss.lab.test 198.51.100.7\n"),
    )
    with pytest.raises(ValueError, match=r"198\.51\.100\.7, not a cleared lab address"):
        gateway_hosts.load_from_env()
    client = _run_backend(monkeypatch, tmp_path)
    assert isinstance(client.raised, ValueError)
    client.containers.run.assert_not_called()


@pytest.mark.parametrize("cleared", ["", " , ", "not-an-address"])
def test_a_file_with_no_cleared_addresses_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, cleared: str
) -> None:
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\n"))
    monkeypatch.setenv(gateway_hosts.ADDRESSES_ENV, cleared)
    with pytest.raises(ValueError, match=gateway_hosts.ADDRESSES_ENV):
        gateway_hosts.load_from_env()


def test_the_gateway_gets_each_listed_name(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    text = (
        "# lab targets\nsqli.lab.test 100.113.176.2\nxss.lab.test 100.113.176.2  # same address\n"
    )
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, text))
    client = _run_backend(monkeypatch, tmp_path)
    assert isinstance(client.raised, _StopError)
    assert client.containers.run.call_args.kwargs["extra_hosts"] == {
        "sqli.lab.test": "100.113.176.2",
        "xss.lab.test": "100.113.176.2",
    }


def test_without_the_file_the_gateway_gets_no_extra_names(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.delenv(gateway_hosts.ENV, raising=False)
    client = _run_backend(monkeypatch, tmp_path)
    assert isinstance(client.raised, _StopError)
    assert client.containers.run.call_args.kwargs["extra_hosts"] is None


@pytest.mark.parametrize(
    ("text", "mode"),
    [
        ("models.example.com 100.113.176.2\n", 0o644),
        ("lab.test.evil.com 100.113.176.2\n", 0o644),
        ("Sqli.lab.test 100.113.176.2\n", 0o644),
        ("sqli.lab.test 127.0.0.1\n", 0o644),
        ("sqli.lab.test 169.254.169.254\n", 0o644),
        ("sqli.lab.test 100.100.100.200\n", 0o644),
        ("sqli.lab.test fd00:ec2::254\n", 0o644),
        ("sqli.lab.test fd20:ce::254\n", 0o644),
        ("sqli.lab.test 192.0.0.192\n", 0o644),
        ("sqli.lab.test 64:ff9b::a9fe:a9fe\n", 0o644),
        ("sqli.lab.test 64:ff9b:1::1\n", 0o644),
        ("sqli.lab.test ::ffff:100.113.176.2\n", 0o644),
        ("sqli.lab.test 0.0.0.0\n", 0o644),
        ("sqli.lab.test 224.0.0.1\n", 0o644),
        ("sqli.lab.test 240.0.0.1\n", 0o644),
        ("sqli.bench..test 100.113.176.2\n", 0o644),
        ("test 100.113.176.2\n", 0o644),
        ("lab.test 100.113.176.2\n", 0o644),
        ("sqli.bench.test 100.113.176.2\n", 0o644),
        ("sqli.notlab.test 100.113.176.2\n", 0o644),
        ("sqli.lab.test not-an-address\n", 0o644),
        ("sqli.lab.test 100.113.176.2 extra\n", 0o644),
        ("sqli.lab.test 100.113.176.2\nsqli.lab.test 100.113.176.3\n", 0o644),
        ("sqli.lab.test 100.113.176.2\n", 0o666),
        ("sqli.lab.test 100.113.176.2\n", 0o664),
    ],
)
def test_a_bad_file_stops_the_run_before_any_docker_resource(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, text: str, mode: int
) -> None:
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, text, mode))
    client = _run_backend(monkeypatch, tmp_path)
    assert isinstance(client.raised, ValueError)
    client.networks.create.assert_not_called()
    client.volumes.create.assert_not_called()
    client.containers.run.assert_not_called()


def test_a_missing_or_linked_file_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv(gateway_hosts.ENV, str(tmp_path / "absent"))
    with pytest.raises(ValueError, match="not readable"):
        gateway_hosts.load_from_env()
    real = _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\n")
    link = tmp_path / "link"
    link.symlink_to(real)
    monkeypatch.setenv(gateway_hosts.ENV, str(link))
    with pytest.raises(ValueError, match="not readable"):
        gateway_hosts.load_from_env()


def test_the_file_is_capped(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    text = "".join(f"t{i}.lab.test 100.113.176.2\n" for i in range(gateway_hosts.MAX_ENTRIES + 1))
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, text))
    with pytest.raises(ValueError, match="more than"):
        gateway_hosts.load_from_env()


def test_a_directory_or_an_oversized_file_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    folder = tmp_path / "hosts.d"
    folder.mkdir()
    monkeypatch.setenv(gateway_hosts.ENV, str(folder))
    with pytest.raises(ValueError, match="not a regular file"):
        gateway_hosts.load_from_env()
    big = "# " + "x" * (64 * 1024) + "\nsqli.lab.test 100.113.176.2\n"
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, big))
    with pytest.raises(ValueError, match="larger than"):
        gateway_hosts.load_from_env()


def test_the_size_limit_counts_bytes_not_characters(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    # Two bytes a character: under 64 Ki characters, over 64 KiB on disk.
    wide = "# " + "\u00e9" * (33 * 1024) + "\nsqli.lab.test 100.113.176.2\n"
    assert len(wide) < 64 * 1024 < len(wide.encode("utf-8"))
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, wide))
    with pytest.raises(ValueError, match="larger than"):
        gateway_hosts.load_from_env()


@pytest.mark.parametrize("line", ["sqli.lab.test", "sqli.lab.test 100.113.176.2 extra"])
def test_a_line_that_is_not_a_name_and_an_address_is_named(line: str) -> None:
    with pytest.raises(ValueError, match="is not 'name address'"):
        gateway_hosts.parse(line + "\n")


@pytest.mark.timeout(10)
def test_a_fifo_is_refused_without_waiting_for_a_writer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    fifo = tmp_path / "hosts.fifo"
    os.mkfifo(fifo, 0o644)
    monkeypatch.setenv(gateway_hosts.ENV, str(fifo))
    with pytest.raises(ValueError, match="not a regular file"):
        gateway_hosts.load_from_env()


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("RECON_TARGET_HEALTH_REPORTER_URL", "http://sqli.lab.test:4001"),
        ("RECON_MODEL_HOSTS", "models.example, sqli.lab.test:443"),
        ("RECON_PENTEST_SUPPORT_HOSTS", "*.lab.test"),
        ("authority_url", "https://sqli.lab.test:8443"),
    ],
)
def test_a_name_that_is_a_service_host_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, variable: str, value: str
) -> None:
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\n"))
    if variable == "RECON_TARGET_HEALTH_REPORTER_URL":
        client = _run_backend(monkeypatch, tmp_path, reporter_url=value)
    elif variable == "authority_url":
        client = _run_backend(
            monkeypatch, tmp_path, "https://control-plane.test:4001", authority_url=value
        )
    else:
        monkeypatch.setenv(variable, value)
        client = _run_backend(monkeypatch, tmp_path)
    assert isinstance(client.raised, ValueError)
    assert "service host" in str(client.raised)
    client.networks.create.assert_not_called()
    client.containers.run.assert_not_called()


def test_the_authority_url_host_is_a_service_host() -> None:
    hosts = {"auth.lab.test": "100.113.176.2"}
    with pytest.raises(ValueError, match="service host"):
        gateway_hosts._refuse_service_names(hosts, ["https://auth.lab.test:8443"])
    with pytest.raises(ValueError, match="service host"):
        gateway_hosts._refuse_service_names(hosts, ["[::1]:80", "AUTH.lab.test."])
    gateway_hosts._refuse_service_names(hosts, ["other.lab.test", "", "*.example"])


def test_a_file_owned_by_another_user_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv(gateway_hosts.ENV, _hosts_file(tmp_path, "sqli.lab.test 100.113.176.2\n"))
    monkeypatch.setattr(gateway_hosts.os, "geteuid", lambda: os.getuid() + 1)
    if os.getuid() == 0:
        pytest.skip("root owns every file it writes")
    with pytest.raises(ValueError, match="not owned"):
        gateway_hosts.load_from_env()
