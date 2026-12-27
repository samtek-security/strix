# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A worker whose UID is not the gateway's can still start the contained backend.

The worker-side checks stay strict (own the files, closed to group and other). The gateway reads
copies staged for its own UID in a per-launch volume that the agent never mounts.
"""

from __future__ import annotations

import asyncio
import io
import os
import sys
import tarfile
import tempfile
import time
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import docker
import pytest
from agents.sandbox.sandboxes.docker import DockerSandboxClient

from strix.runtime import backends, gateway_staging, host_isolation
from strix.runtime.docker_client import StrixDockerSandboxClient


URL = "http://control-plane.test:4001"
OTHER_UID = os.geteuid() + 1


class _Volume:
    def __init__(self, name: str, labels: dict[str, str]) -> None:
        self.name = name
        self.attrs = {"Labels": labels, "CreatedAt": f"created-{name}"}
        # Volumes have no ID: the backend removes one only if the daemon still holds this same one.
        self.client = SimpleNamespace(volumes=SimpleNamespace(get=lambda _name: self))
        self.removed = False

    def reload(self) -> None:
        pass

    def remove(self, **_kw: Any) -> None:
        self.removed = True


class _Network:
    def __init__(self, name: str, labels: dict[str, str]) -> None:
        self.attrs = {
            "Name": name,
            "Driver": "bridge",
            "Internal": True,
            "Labels": labels,
            "Containers": {},
            "Options": host_isolation.isolated_options(),
            "IPAM": {"Config": [{"Subnet": "10.250.97.0/29"}]},
        }
        self.removed = False

    def reload(self) -> None:
        pass

    def remove(self) -> None:
        self.removed = True


class _FakeDocker:
    def __init__(self) -> None:
        self.helper_calls: list[dict[str, Any]] = []
        self.gateway_calls: list[dict[str, Any]] = []
        self.volumes_made: list[_Volume] = []
        self.networks_made: list[_Network] = []
        self.stale: list[_Volume] = []
        self.list_filters: list[dict[str, Any]] = []
        self.helper_error: Exception | None = None
        self.helper_status = 0
        self.version = lambda: {"Version": "29.9.2"}
        self.networks = SimpleNamespace(create=self._net, list=lambda **_kw: [])
        self.volumes = SimpleNamespace(create=self._vol, list=self._list, get=self._no_volume)
        self.images = SimpleNamespace(pull=self._pull)
        self.containers = SimpleNamespace(
            run=self._run, create=self._create, list=self._list_containers
        )
        self.stale_helpers: list[SimpleNamespace] = []
        self.container_filters: list[dict[str, Any]] = []
        self.helpers_removed = 0
        self.authority_seen: list[bytes] = []
        self.authority_modes: list[int] = []
        self.certificates_seen: list[tuple[int, bytes]] = []
        self.image_cached = True
        self.pulled: list[str] = []
        self.helper_events: list[str] = []
        self.upload_status = 200
        self.api = self._make_api("http+docker://localhost", None)
        self.helper_run = self._helper_run

    def _no_volume(self, _name: str) -> Any:
        raise docker.errors.NotFound("no such volume")

    def _net(self, name: str, **kw: Any) -> _Network:
        net = _Network(name, kw["labels"])
        self.networks_made.append(net)
        return net

    def _vol(self, name: str, labels: dict[str, str] | None = None, **_kw: Any) -> _Volume:
        volume = _Volume(name, labels or {})
        self.volumes_made.append(volume)
        return volume

    def _list(self, filters: dict[str, Any] | None = None) -> list[_Volume]:
        filters = filters or {}
        if filters.get("label") != [f"recon.role={gateway_staging.STAGE_ROLE}"]:
            return []  # the orphan reaper's own lookup
        self.list_filters.append(filters)
        return self.stale

    def _list_containers(self, filters: dict[str, Any] | None = None, **_kw: Any) -> list:
        filters = filters or {}
        if filters.get("label") != [f"recon.role={gateway_staging.HELPER_ROLE}"]:
            return []  # the orphan reaper's own lookups
        self.container_filters.append(filters)
        return self.stale_helpers

    def _pull(self, image: str) -> None:
        self.pulled.append(image)
        self.image_cached = True

    def _create(self, _image: str, **kw: Any) -> Any:
        """A helper that is created, given an archive, then started, as the worker does it."""
        if not self.image_cached:
            raise docker.errors.ImageNotFound("no such image")
        self.helper_calls.append({"image": _image, **kw})
        if self.helper_error is not None:
            raise self.helper_error
        return self.helper_run()

    def _make_api(self, base_url: str, verify: object) -> Any:
        def put(_url: str, **kw: Any) -> Any:
            assert kw["allow_redirects"] is False
            assert kw["params"] == {"path": "/stage"}
            self.helper_events.append("upload")
            with tarfile.open(fileobj=io.BytesIO(kw["data"])) as tar:
                sent = {m.name: (m.mode, tar.extractfile(m).read()) for m in tar.getmembers()}  # type: ignore[union-attr]
            assert set(sent) == {gateway_staging.AUTHORITY_NAME, gateway_staging.AUTHORITY_CA_NAME}
            mode, token = sent[gateway_staging.AUTHORITY_NAME]
            self.authority_modes.append(mode)
            self.authority_seen.append(token)
            self.certificates_seen.append(sent[gateway_staging.AUTHORITY_CA_NAME])
            return SimpleNamespace(status_code=self.upload_status)

        return SimpleNamespace(
            base_url=base_url,
            verify=verify,
            timeout=60,
            _put=put,
            _url=lambda fmt, *a: fmt.format(*a),
        )

    def _helper_run(self) -> Any:
        return SimpleNamespace(
            id="helper1",
            start=lambda: self.helper_events.append("start"),
            wait=lambda **_kw: {"StatusCode": self.helper_status},
            remove=lambda **_kw: setattr(self, "helpers_removed", self.helpers_removed + 1),
        )

    def _run(self, _image: str, **kw: Any) -> Any:
        self.gateway_calls.append(kw)
        return SimpleNamespace(
            remove=lambda **_: None, exec_run=lambda _cmd: (0, b""), name=kw.get("name")
        )


@pytest.fixture
def fake_docker(monkeypatch: pytest.MonkeyPatch) -> _FakeDocker:
    fake = _FakeDocker()
    monkeypatch.setattr(docker, "from_env", lambda: fake)
    monkeypatch.setattr(backends, "_wait_gateway_ready", lambda *_a, **_k: False)
    monkeypatch.setattr(gateway_staging, "gateway_uid", lambda: OTHER_UID)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", URL)
    monkeypatch.delenv("RECON_GATEWAY_CAPTURE", raising=False)
    monkeypatch.delenv("RECON_ENGAGEMENT_ID", raising=False)
    return fake


@pytest.fixture
def files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    spec = tmp_path / "engagement.json"
    spec.write_text("{}")
    spec.chmod(0o600)
    token = tmp_path / "reporter-token"
    token.write_text("t" * 32)
    token.chmod(0o600)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", str(token))
    return str(spec), str(token.resolve())


def _start(spec: str, scan_id: str = "s1") -> None:
    asyncio.run(
        backends._contained_docker_backend(
            image="agent:test",
            manifest=SimpleNamespace(),
            exposed_ports=(),
            scan_id=scan_id,
            gateway_spec_path=spec,
        )
    )


def test_staged_launch_gives_the_gateway_its_own_read_only_copies(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    spec, token = files
    with pytest.raises(RuntimeError, match="not ready"):
        _start(spec)

    (helper,) = fake_docker.helper_calls
    assert helper["user"] == "0"
    assert helper["network_mode"] == "none"
    assert helper["cap_drop"] == ["ALL"]
    assert set(helper["cap_add"]) == {"CHOWN", "DAC_OVERRIDE", "FOWNER"}
    assert helper["security_opt"] == ["no-new-privileges"]
    assert helper["read_only"] is True
    assert "auto_remove" not in helper
    assert fake_docker.helpers_removed == 1
    assert helper["command"][-1] == str(OTHER_UID)
    script = helper["command"][0]
    assert "umask 0277" in script
    assert "chmod 0400" in script
    assert helper["volumes"][spec]["mode"] == "ro"
    assert helper["volumes"][token]["mode"] == "ro"

    (gateway,) = fake_docker.gateway_calls
    (stage,) = [v for v in fake_docker.volumes_made if v.name.startswith("recon-gwstage-")]
    assert gateway["volumes"][stage.name] == {"bind": gateway_staging.STAGE_MOUNT, "mode": "ro"}
    # Neither worker-owned file is mounted into the gateway directly.
    assert spec not in gateway["volumes"]
    assert token not in gateway["volumes"]
    env = gateway["environment"]
    assert env["RECON_ENGAGEMENT_SPEC"] == f"{gateway_staging.STAGE_MOUNT}/engagement.json"
    assert env["RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE"].startswith(gateway_staging.STAGE_MOUNT)


def test_stock_gateway_image_does_the_staging(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RECON_EGRESS_GATEWAY_IMAGE", "recon/egress-gateway:stock")
    monkeypatch.setenv("RECON_GATEWAY_UID", str(OTHER_UID))
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])
    assert fake_docker.helper_calls[0]["image"] == "recon/egress-gateway:stock"


def test_every_launch_stages_into_a_new_labelled_volume(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RECON_ENGAGEMENT_ID", "eng-9")
    for _ in range(2):
        with pytest.raises(RuntimeError, match="not ready"):
            _start(files[0], scan_id="s7")

    staged = [v for v in fake_docker.volumes_made if v.name.startswith("recon-gwstage-")]
    assert len(staged) == 2
    assert staged[0].name != staged[1].name
    for volume in staged:
        labels = volume.attrs["Labels"]
        assert labels["recon.role"] == gateway_staging.STAGE_ROLE
        assert labels["recon.scan_id"] == "s7"
        assert labels["recon.engagement_id"] == "eng-9"
        assert labels["recon.run_id"] in volume.name
        assert labels["recon.sandbox"] == "true"
        assert volume.removed, "a failed launch must not leave staged secrets behind"


def test_stale_staging_volumes_of_this_engagement_are_swept_on_the_next_launch(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    leftover = _Volume("recon-gwstage-s1-dead", {"recon.scan_id": "s1"})
    fake_docker.stale = [leftover]
    dead_helper = SimpleNamespace(
        attrs={"Config": {"Labels": {"recon.scan_id": "s1"}}},
        remove=lambda **_kw: setattr(leftover, "helper_gone", True),
    )
    fake_docker.stale_helpers = [dead_helper]
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])

    assert leftover.removed
    assert getattr(leftover, "helper_gone", False)
    (helper_filters,) = fake_docker.container_filters
    assert helper_filters["label"] == [f"recon.role={gateway_staging.HELPER_ROLE}"]
    (filters,) = fake_docker.list_filters
    assert filters["label"] == [f"recon.role={gateway_staging.STAGE_ROLE}"]


def test_staging_failure_fails_closed_before_the_gateway_exists(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    fake_docker.helper_status = 1
    with pytest.raises(RuntimeError, match="could not stage"):
        _start(files[0])

    assert fake_docker.gateway_calls == []
    assert all(v.removed for v in fake_docker.volumes_made)
    assert all(n.removed for n in fake_docker.networks_made)


def test_helper_start_error_fails_closed_too(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    fake_docker.helper_error = docker.errors.APIError("daemon down")
    with pytest.raises(RuntimeError, match="could not stage"):
        _start(files[0])
    assert fake_docker.gateway_calls == []
    assert all(v.removed for v in fake_docker.volumes_made)


def test_capture_setup_error_leaves_no_staged_volume(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_token(_scan_id: str) -> str:
        raise RuntimeError("token generation failed")

    package = types.ModuleType("recon_engine.backends.capture_token")
    package.CaptureSecretMissing = ValueError  # type: ignore[attr-defined]
    package.capture_token_for = broken_token  # type: ignore[attr-defined]
    for name in ("recon_engine", "recon_engine.backends"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "recon_engine.backends.capture_token", package)
    monkeypatch.setenv("RECON_GATEWAY_CAPTURE", "1")
    monkeypatch.setenv("RECON_CAPTURE_TOKEN_KEY", "c" * 32)
    monkeypatch.delenv("RECON_SESSION_SECRET", raising=False)

    with pytest.raises(RuntimeError, match="token generation failed"):
        _start(files[0])

    assert fake_docker.helper_calls == []
    assert fake_docker.gateway_calls == []
    assert fake_docker.networks_made == []
    assert fake_docker.volumes_made == []


def test_capture_uses_the_engine_capture_key_without_the_session_secret(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def capture_token_for(scan_id: str) -> str:
        assert os.environ["RECON_CAPTURE_TOKEN_KEY"] == "c" * 32
        assert "RECON_SESSION_SECRET" not in os.environ
        seen.append(scan_id)
        return f"token-for-{scan_id}"

    package = types.ModuleType("recon_engine.backends.capture_token")
    package.CaptureSecretMissing = ValueError  # type: ignore[attr-defined]
    package.capture_token_for = capture_token_for  # type: ignore[attr-defined]
    for name in ("recon_engine", "recon_engine.backends"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "recon_engine.backends.capture_token", package)
    monkeypatch.setenv("RECON_GATEWAY_CAPTURE", "1")
    monkeypatch.setenv("RECON_CAPTURE_TOKEN_KEY", "c" * 32)
    monkeypatch.delenv("RECON_SESSION_SECRET", raising=False)

    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0], scan_id="eng-capture-1")

    assert seen == ["eng-capture-1"]
    (gateway,) = fake_docker.gateway_calls
    assert gateway["environment"]["RECON_CAPTURE_TOKEN"] == f"token-for-{seen[0]}"


def test_capture_refuses_without_the_capture_key_even_with_a_session_secret(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    class CaptureSecretMissing(ValueError):  # noqa: N818  # Matches the Recon engine API.
        pass

    called = False

    def capture_token_for(_scan_id: str) -> str:
        nonlocal called
        called = True
        return "session-secret-fallback-token"

    package = types.ModuleType("recon_engine.backends.capture_token")
    package.CaptureSecretMissing = CaptureSecretMissing  # type: ignore[attr-defined]
    package.capture_token_for = capture_token_for  # type: ignore[attr-defined]
    for name in ("recon_engine", "recon_engine.backends"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "recon_engine.backends.capture_token", package)
    monkeypatch.setenv("RECON_GATEWAY_CAPTURE", "1")
    monkeypatch.delenv("RECON_CAPTURE_TOKEN_KEY", raising=False)
    monkeypatch.setenv("RECON_SESSION_SECRET", "s" * 32)

    with pytest.raises(RuntimeError, match="capture token key is missing"):
        _start(files[0], scan_id="eng-capture-1")

    assert not called
    assert fake_docker.helper_calls == []
    assert fake_docker.gateway_calls == []
    assert fake_docker.networks_made == []
    assert fake_docker.volumes_made == []


def test_worker_side_checks_are_not_loosened(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    spec, _token = files
    Path(spec).chmod(0o640)
    with pytest.raises(ValueError, match="must not be accessible by group or other"):
        _start(spec)
    assert fake_docker.helper_calls == []
    assert fake_docker.gateway_calls == []


def test_a_worker_that_is_the_gateway_uid_mounts_in_place(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gateway_staging, "gateway_uid", os.geteuid)
    spec, token = files
    with pytest.raises(RuntimeError, match="not ready"):
        _start(spec)

    assert fake_docker.helper_calls == []
    (gateway,) = fake_docker.gateway_calls
    assert gateway["volumes"][spec] == {"bind": "/etc/recon/engagement.json", "mode": "ro"}
    assert gateway["volumes"][token]["mode"] == "ro"
    assert "RECON_ENGAGEMENT_SPEC" not in gateway["environment"]


@pytest.mark.parametrize("raw", ["abc", "0", "-5"])
def test_invalid_gateway_uid_is_rejected(raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECON_GATEWAY_UID", raw)
    with pytest.raises(ValueError, match="RECON_GATEWAY_UID"):
        gateway_staging.gateway_uid()


def test_gateway_uid_defaults_to_the_stock_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RECON_GATEWAY_UID", raising=False)
    assert gateway_staging.gateway_uid() == 10001


def test_teardown_removes_the_staging_volume() -> None:
    client = StrixDockerSandboxClient.__new__(StrixDockerSandboxClient)
    client.docker_client = MagicMock()
    client.recon_gateway_stage_volume = MagicMock()
    session = SimpleNamespace(_inner=SimpleNamespace(state=SimpleNamespace(container_id=None)))

    with patch.object(DockerSandboxClient, "delete", new=AsyncMock(return_value=session)):
        asyncio.run(client.delete(session))  # type: ignore[arg-type]

    client.recon_gateway_stage_volume.remove.assert_called_once_with(force=True)


@pytest.mark.parametrize("raw", ["abc", "0", "-5"])
def test_bad_gateway_uid_fails_before_any_docker_resource(
    raw: str, fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.undo()
    monkeypatch.setattr(docker, "from_env", lambda: fake_docker)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", URL)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", files[1])
    monkeypatch.setenv("RECON_GATEWAY_UID", raw)
    with pytest.raises(ValueError, match="RECON_GATEWAY_UID"):
        _start(files[0])
    assert fake_docker.networks_made == []
    assert fake_docker.volumes_made == []


def test_sweep_removes_expired_volumes_of_other_engagements_but_not_live_ones(
    fake_docker: _FakeDocker,
) -> None:
    now = time.time()
    expired = _Volume("old", {"recon.scan_id": "other", "recon.ttl_deadline": str(int(now - 5))})
    live = _Volume("live", {"recon.scan_id": "other2", "recon.ttl_deadline": str(int(now + 600))})
    fake_docker.stale = [expired, live]

    gateway_staging.sweep_stale(fake_docker, {"recon.scan_id": "s1"})

    assert expired.removed
    assert not live.removed


def test_staging_volume_carries_a_ttl_deadline(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])
    (volume,) = [v for v in fake_docker.volumes_made if v.name.startswith("recon-gwstage-")]
    labels = volume.attrs["Labels"]
    assert int(labels["recon.ttl_deadline"]) > int(labels["recon.created_at"])


def test_uid_1000_worker_with_the_stock_10001_gateway_stages_for_10001(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gateway_staging, "gateway_uid", lambda: 10001)
    # Only the staging module sees UID 1000; the worker-side file checks still use the real UID.
    monkeypatch.setattr(
        gateway_staging, "os", SimpleNamespace(geteuid=lambda: 1000, environ=os.environ)
    )
    assert gateway_staging.needs_staging() is True

    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])

    (helper,) = fake_docker.helper_calls
    assert helper["command"][-1] == "10001"
    (gateway,) = fake_docker.gateway_calls
    assert files[0] not in gateway["volumes"]
    assert gateway["environment"]["RECON_ENGAGEMENT_SPEC"].startswith(gateway_staging.STAGE_MOUNT)


def test_sweep_removes_expired_helpers_of_other_engagements_but_not_live_ones(
    fake_docker: _FakeDocker,
) -> None:
    now = time.time()
    gone: list[str] = []

    def helper(name: str, deadline: float) -> SimpleNamespace:
        labels = {"recon.scan_id": "other", "recon.ttl_deadline": str(int(deadline))}
        return SimpleNamespace(
            name=name,
            attrs={"Config": {"Labels": labels}},
            remove=lambda **_kw: gone.append(name),
        )

    fake_docker.stale_helpers = [helper("old", now - 5), helper("live", now + 600)]
    gateway_staging.sweep_stale(fake_docker, {"recon.scan_id": "s1"})
    assert gone == ["old"]


def test_staging_helper_carries_ttl_and_run_labels(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])
    labels = fake_docker.helper_calls[0]["labels"]
    assert labels["recon.role"] == gateway_staging.HELPER_ROLE
    assert int(labels["recon.ttl_deadline"]) > int(labels["recon.created_at"])
    assert labels["recon.run_id"]


def _custom_image(fake_docker: _FakeDocker, user: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RECON_EGRESS_GATEWAY_IMAGE", "registry.example/custom-gateway:1")
    monkeypatch.delenv("RECON_GATEWAY_UID", raising=False)
    fake_docker.images = SimpleNamespace(
        get=lambda _name: SimpleNamespace(attrs={"Config": {"User": user}})
    )


def test_custom_gateway_image_stages_for_its_own_numeric_user(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _custom_image(fake_docker, "20001:20001", monkeypatch)
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])
    assert fake_docker.helper_calls[0]["command"][-1] == "20001"


@pytest.mark.parametrize("user", ["", "root", "0", "appuser"])
def test_custom_gateway_image_without_a_numeric_user_must_state_its_uid(
    user: str, fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _custom_image(fake_docker, user, monkeypatch)
    with pytest.raises(ValueError, match="RECON_GATEWAY_UID"):
        _start(files[0])
    assert fake_docker.networks_made == []
    assert fake_docker.helper_calls == []


def test_a_stock_image_tag_set_through_the_override_is_still_accepted(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _custom_image(fake_docker, "10001", monkeypatch)
    monkeypatch.setenv("RECON_EGRESS_GATEWAY_IMAGE", "recon/egress-gateway:1.4.0")
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])
    assert fake_docker.helper_calls[0]["command"][-1] == "10001"


def test_an_uncached_custom_image_is_pulled_before_its_user_is_read(
    fake_docker: _FakeDocker, files: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _custom_image(fake_docker, "", monkeypatch)
    pulled: list[str] = []

    def missing(_name: str) -> Any:
        raise docker.errors.ImageNotFound("absent")

    def pull(name: str) -> Any:
        pulled.append(name)
        return SimpleNamespace(attrs={"Config": {"User": "30001"}})

    fake_docker.images = SimpleNamespace(get=missing, pull=pull)
    with pytest.raises(RuntimeError, match="not ready"):
        _start(files[0])
    assert pulled == ["registry.example/custom-gateway:1"]
    assert fake_docker.helper_calls[0]["command"][-1] == "30001"


AUTHORITY_URL = "https://10.250.97.1:4001"
AUTHORITY_SECRET = "dgw1." + "A" * 60
# Two public certificates made for this file, their keys thrown away: one that can vouch for a server,
# and one that says it cannot.
AUTHORITY_CA = """-----BEGIN CERTIFICATE-----
MIIBajCCARCgAwIBAgIUaOT9ZF8Vh64w60bKTS8cLn3tKrUwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPc3RhZ2UgdGVzdCByb290MCAXDTI2MTIyNzAzMzkzNVoYDzIx
MjYxMjAzMDMzOTM1WjAaMRgwFgYDVQQDDA9zdGFnZSB0ZXN0IHJvb3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAARwioJxlDDF0Ig9EKLQT6raavhTsJctOcvGcRWG
1EO/YYVjNfqphftGPFE3HgyuOBE4U4NwP4utfiHrDFd2J8jMozIwMDAdBgNVHQ4E
FgQUVW7SAJGkjdFr+JF8g9VehOfKsfYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNIADBFAiA9hlySKfBSfHBjUh2QMmJ16c5Fy0KC3Rz9awt7hp49MQIhAJgO
2FYXYJH9bAMnH1ZTy+yx3fuWdI+ubzh07Zhowkoz
-----END CERTIFICATE-----
"""
NO_ROOT = """-----BEGIN CERTIFICATE-----
MIIBVzCB/aADAgECAhRQ4UBn29K5j4ma/GoEf3YAvUVgtjAKBggqhkjOPQQDAjAS
MRAwDgYDVQQDDAdubyByb290MCAXDTI2MTIyNzAzMzkzNVoYDzIxMjYxMjAzMDMz
OTM1WjASMRAwDgYDVQQDDAdubyByb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD
QgAERkKwoZJkGgaPiHkXfSntmiouPsXw/5acjALziB8UaCM8K76CE4VuXEsi9FL2
2NTQ+bviLWK4zzlvWFBeWkrJKKMvMC0wHQYDVR0OBBYEFNiYqI1wXNtl4R3e7JMg
lmHYrDciMAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0EAwIDSQAwRgIhAIOD2cMXv1cg
4bSd0bmZizKinkcIgohEcl137rNH257WAiEAjc4/q9IP7jcapYbnDODBR9S2mo1O
15A8iwxwIEJuTMg=
-----END CERTIFICATE-----
"""


@pytest.fixture
def authority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", "https://10.250.97.1:4002")
    path = tmp_path / "authority-token"
    path.write_text(AUTHORITY_SECRET)
    path.chmod(0o600)
    certificate = tmp_path / "authority-ca.pem"
    certificate.write_text(AUTHORITY_CA)
    certificate.chmod(0o644)
    return str(path.resolve())


def _start_with_authority(
    spec: str, token: str | None, url: str | None, certificate: str | None = "beside the token"
) -> None:
    if certificate == "beside the token":
        certificate = str(Path(token).with_name("authority-ca.pem")) if token else ""
    asyncio.run(
        backends._contained_docker_backend(
            image="agent:test",
            manifest=SimpleNamespace(),
            exposed_ports=(),
            scan_id="s1",
            gateway_spec_path=spec,
            authority_token_path=token or "",
            authority_url=url or "",
            authority_ca_path=certificate or "",
        )
    )


def test_a_token_with_a_trailing_newline_is_accepted(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    spec, _token = files
    Path(authority).write_text(AUTHORITY_SECRET + "\n")
    with pytest.raises(RuntimeError, match="not ready"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert len(fake_docker.helper_calls) == 1


def test_authority_token_is_staged_for_the_gateway_alone(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    spec, token = files
    with pytest.raises(RuntimeError, match="not ready"):
        _start_with_authority(spec, authority, AUTHORITY_URL)

    (helper,) = fake_docker.helper_calls
    # The helper mounts no host file for the token: the bytes were uploaded into its volume.
    assert not [v for v in helper["volumes"].values() if v["bind"].startswith("/src/authority")]
    assert fake_docker.authority_seen == [AUTHORITY_SECRET.encode()]
    assert fake_docker.authority_modes == [0o400]
    assert fake_docker.helper_events == ["upload", "start"]
    assert gateway_staging.AUTHORITY_NAME not in helper["command"][0]
    assert "umask 0277" in helper["command"][0]
    (gateway,) = fake_docker.gateway_calls
    env = gateway["environment"]
    assert env["RECON_BROWSER_AUTHORITY_URL"] == AUTHORITY_URL
    assert env["RECON_RECEIPT_KEYS_WAIT_SECONDS"] == "0"
    assert env["RECON_BROWSER_AUTHORITY_TOKEN_FILE"] == f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.AUTHORITY_NAME}"
    # It talks to the control plane over TLS alone, and trusts the certificate given for it.
    assert fake_docker.certificates_seen == [(0o400, AUTHORITY_CA.encode())]
    assert env["RECON_GATEWAY_CA_FILE"] == f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.AUTHORITY_CA_NAME}"
    assert env["RECON_GATEWAY_REQUIRE_TLS"] == "1"
    # The worker's copy is never mounted into the gateway, and the secret is in no env, argv or label.
    assert authority not in gateway["volumes"]
    everything = repr((gateway, helper, [v.attrs for v in fake_docker.volumes_made]))
    assert AUTHORITY_SECRET not in everything
    assert AUTHORITY_SECRET[:12] not in everything


def test_authority_token_is_staged_even_for_a_worker_that_is_the_gateway_uid(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, _token = files
    monkeypatch.setattr(gateway_staging, "gateway_uid", os.geteuid)
    with pytest.raises(RuntimeError, match="not ready"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    # A bind mount would hand the worker's own file to a second container.
    assert len(fake_docker.helper_calls) == 1
    (gateway,) = fake_docker.gateway_calls
    assert authority not in gateway["volumes"]
    assert authority not in fake_docker.helper_calls[0]["volumes"]


def test_a_launch_without_an_authority_token_sets_no_authority_variables(
    fake_docker: _FakeDocker, files: tuple[str, str]
) -> None:
    spec, _token = files
    with pytest.raises(RuntimeError, match="not ready"):
        _start(spec)
    (helper,) = fake_docker.helper_calls
    (gateway,) = fake_docker.gateway_calls
    assert gateway_staging.AUTHORITY_NAME not in helper["command"][0]
    assert "RECON_BROWSER_AUTHORITY_URL" not in gateway["environment"]
    assert "RECON_RECEIPT_KEYS_WAIT_SECONDS" not in gateway["environment"]
    assert "RECON_BROWSER_AUTHORITY_TOKEN_FILE" not in gateway["environment"]
    assert "RECON_GATEWAY_CA_FILE" not in gateway["environment"]
    assert "RECON_GATEWAY_REQUIRE_TLS" not in gateway["environment"]


@pytest.mark.parametrize(
    "case", ["no url", "no token", "group readable", "empty", "blank", "two lines", "inner space", "too long", "token then padding then more", "non-ascii", "directory", "missing", "bare host", "url with path", "url with credentials", "no tls"]
)
def test_a_bad_authority_token_fails_before_any_docker_resource(
    case: str, fake_docker: _FakeDocker, files: tuple[str, str], authority: str, tmp_path: Path
) -> None:
    spec, _token = files
    token: str | None = authority
    url: str | None = AUTHORITY_URL
    if case == "no url":
        url = None
    elif case == "no token":
        token = None
    elif case == "group readable":
        os.chmod(authority, 0o640)
    elif case == "empty":
        Path(authority).write_text("")
    elif case == "blank":
        Path(authority).write_text(" \n\n")
    elif case == "two lines":
        Path(authority).write_text(AUTHORITY_SECRET + "\nsecond\n")
    elif case == "inner space":
        Path(authority).write_text("dgw1.abc def")
    elif case == "token then padding then more":
        Path(authority).write_text(AUTHORITY_SECRET + " " * 6000 + "second")
    elif case == "non-ascii":
        Path(authority).write_text("dgw1.\u20ac")
    elif case == "too long":
        Path(authority).write_text("a" * 5000)
    elif case == "bare host":
        url = "10.250.97.1:4001"
    elif case == "url with path":
        url = AUTHORITY_URL + "/api"
    elif case == "url with credentials":
        url = "https://user:pw@10.250.97.1:4001"
    elif case == "no tls":
        url = "http://10.250.97.1:4001"
    elif case == "directory":
        token = str(tmp_path)
    elif case == "missing":
        token = str(tmp_path / "absent")
    with pytest.raises(ValueError, match="authority_token_path|authority_url"):
        _start_with_authority(spec, token, url)
    assert not fake_docker.helper_calls
    assert not fake_docker.gateway_calls
    assert not fake_docker.volumes_made
    assert not fake_docker.networks_made


def test_a_gateway_that_cannot_read_its_authority_token_stops_the_launch(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec, _token = files
    monkeypatch.setattr(backends, "_wait_gateway_ready", lambda *_a, **_k: True)
    seen: list[str] = []

    def readable(_gateway: Any, mount: str = "") -> bool:
        seen.append(mount)
        return not mount.endswith(gateway_staging.AUTHORITY_NAME)

    monkeypatch.setattr(backends, "_gateway_can_read_token", readable)
    with pytest.raises(RuntimeError, match="cannot read its authority token"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert any(m.endswith(gateway_staging.AUTHORITY_NAME) for m in seen)


def test_a_token_that_changes_after_validation_is_not_what_gets_staged(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    spec, _token = files
    original = fake_docker._create

    def swap_then_create(*args: Any, **kwargs: Any) -> Any:
        Path(authority).write_text("a different token")
        return original(*args, **kwargs)

    fake_docker.containers.create = swap_then_create
    with pytest.raises(RuntimeError, match="not ready"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert fake_docker.authority_seen == [AUTHORITY_SECRET.encode()]


def test_staging_the_authority_token_writes_no_host_file(
    fake_docker: _FakeDocker,
    files: tuple[str, str],
    authority: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec, _token = files
    written: list[str] = []
    staging = {"on": False}
    real_open, real_os_open, real_mkdtemp = io.open, os.open, tempfile.mkdtemp

    def spy_open(file: Any, mode: str = "r", *a: Any, **k: Any) -> Any:
        if staging["on"] and any(c in str(mode) for c in "wax+"):
            written.append(str(file))
        return real_open(file, mode, *a, **k)

    def spy_os_open(path: Any, flags: int, *a: Any, **k: Any) -> int:
        if staging["on"] and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            written.append(str(path))
        return real_os_open(path, flags, *a, **k)

    def spy_mkdtemp(*a: Any, **k: Any) -> str:
        made = real_mkdtemp(*a, **k)
        if staging["on"]:
            written.append(made)
        return made

    # Path.write_bytes and the builtin both go through io.open.
    monkeypatch.setattr(io, "open", spy_open)
    monkeypatch.setattr("builtins.open", spy_open)
    monkeypatch.setattr(os, "open", spy_os_open)
    monkeypatch.setattr(tempfile, "mkdtemp", spy_mkdtemp)
    staging["on"] = True
    with pytest.raises(RuntimeError, match="not ready"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    staging["on"] = False
    monkeypatch.undo()
    assert written == []
    assert fake_docker.authority_seen == [AUTHORITY_SECRET.encode()]


def test_a_host_without_the_gateway_image_pulls_it_before_staging(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    spec, _token = files
    fake_docker.image_cached = False
    with pytest.raises(RuntimeError, match="not ready"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert len(fake_docker.pulled) == 1
    assert len(fake_docker.helper_calls) == 1


@pytest.mark.parametrize(
    ("base_url", "verify", "sent"),
    [
        ("http+docker://localhost", None, True),
        ("http+docker://localnpipe", None, False),
        ("https://daemon.example:2376", "/certs/ca.pem", True),
        ("https://daemon.example:2376", True, True),
        ("http://daemon.example:2375", None, False),
        ("https://daemon.example:2376", False, False),
        ("https://daemon.example:2376", None, False),
        ("http+docker://ssh", None, False),
        ("", None, False),
    ],
)
def test_the_authority_token_is_sent_only_over_a_local_socket_or_verified_tls(
    fake_docker: _FakeDocker,
    files: tuple[str, str],
    authority: str,
    base_url: str,
    verify: object,
    sent: bool,
) -> None:
    spec, _token = files
    fake_docker.api = fake_docker._make_api(base_url, verify)  # noqa: SLF001
    expected = "not ready" if sent else "refusing to send the authority token"
    with pytest.raises((RuntimeError, gateway_staging.StagingError), match=expected):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert (fake_docker.authority_seen == [AUTHORITY_SECRET.encode()]) is sent
    if not sent:
        assert fake_docker.helper_calls == []
        assert not [v for v in fake_docker.volumes_made if v.name.startswith("recon-gwstage-")]
        assert fake_docker.gateway_calls == []


def test_a_redirect_answer_to_the_token_upload_fails_the_launch(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    spec, _token = files
    fake_docker.upload_status = 307
    with pytest.raises(gateway_staging.StagingError):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert fake_docker.helper_events == ["upload"]
    assert fake_docker.helpers_removed == 1
    assert fake_docker.gateway_calls == []


def test_a_failed_token_upload_removes_the_helper_and_volume(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    spec, _token = files
    fake_docker.upload_status = 500
    with pytest.raises(gateway_staging.StagingError):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert fake_docker.helper_events == ["upload"]
    assert fake_docker.helpers_removed == 1
    assert all(v.removed for v in fake_docker.volumes_made if v.name.startswith("recon-gwstage-"))
    assert fake_docker.gateway_calls == []


def test_an_authority_token_that_is_a_symlink_is_refused(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str, tmp_path: Path
) -> None:
    spec, _token = files
    link = tmp_path / "link"
    link.symlink_to(authority)
    with pytest.raises(ValueError, match="authority_token_path"):
        _start_with_authority(spec, str(link), AUTHORITY_URL, str(tmp_path / "authority-ca.pem"))
    assert not fake_docker.helper_calls


def test_a_rejected_authority_url_never_reaches_a_traceback(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str
) -> None:
    import traceback

    spec, _token = files
    # Built here so the test's own source line, which a traceback prints, never holds it.
    secret = "s3" + "cret" + "-value"
    with pytest.raises(ValueError) as caught:
        _start_with_authority(spec, authority, f"https://user:{secret}@10.250.97.1:4001?token={secret}")
    rendered = "".join(traceback.format_exception(caught.value))
    assert secret not in rendered


def test_a_named_pipe_is_refused_without_waiting_for_a_writer(
    fake_docker: _FakeDocker, files: tuple[str, str], tmp_path: Path
) -> None:
    spec, _token = files
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ValueError, match="not a regular file"):
        _start_with_authority(spec, str(fifo), AUTHORITY_URL)
    assert not fake_docker.helper_calls


@pytest.mark.parametrize(
    "case",
    ["none", "missing", "empty", "no certificate", "cannot vouch", "with a private key", "too long", "writable by others", "symlink", "directory"],
)
def test_a_bad_certificate_fails_before_any_docker_resource(
    case: str, fake_docker: _FakeDocker, files: tuple[str, str], authority: str, tmp_path: Path
) -> None:
    spec, _token = files
    path = tmp_path / "authority-ca.pem"
    certificate = str(path)
    if case == "none":
        certificate = ""
    elif case == "missing":
        certificate = str(tmp_path / "absent")
    elif case == "directory":
        certificate = str(tmp_path)
    elif case == "symlink":
        link = tmp_path / "ca-link"
        link.symlink_to(path)
        certificate = str(link)
    elif case == "writable by others":
        path.chmod(0o666)
    else:
        path.write_text(
            {
                "empty": "",
                "no certificate": "hello",
                "cannot vouch": NO_ROOT,
                "with a private key": AUTHORITY_CA + "-----BEGIN " + "PRIVATE KEY-----\n",
                "too long": AUTHORITY_CA + "#" * 70000,
            }[case]
        )
    with pytest.raises(ValueError, match="authority_ca_path"):
        _start_with_authority(spec, authority, AUTHORITY_URL, certificate)
    assert not (fake_docker.helper_calls or fake_docker.gateway_calls or fake_docker.volumes_made)
    assert not fake_docker.networks_made


def test_a_reporter_without_tls_is_refused_beside_an_authority(
    fake_docker: _FakeDocker, files: tuple[str, str], authority: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The gateway would refuse that address itself, and no rule violation would be reported."""
    spec, _token = files
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", URL)
    with pytest.raises(ValueError, match="REPORTER_URL must be https"):
        _start_with_authority(spec, authority, AUTHORITY_URL)
    assert not (fake_docker.helper_calls or fake_docker.gateway_calls or fake_docker.networks_made)


def test_a_token_is_never_staged_without_its_servers_certificate(fake_docker: _FakeDocker) -> None:
    for token, certificate in ((b"token", None), (None, b"certificate")):
        with pytest.raises(gateway_staging.StagingError, match="go in together"):
            gateway_staging.stage(
                fake_docker,
                image="gw",
                boundary_labels={},
                spec_path="s",
                token_path="t",
                authority_token=token,
                authority_ca=certificate,
            )
    assert not fake_docker.volumes_made
