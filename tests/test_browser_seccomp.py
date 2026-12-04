# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The Docker agent container requires Chromium's sandbox and carries a narrow seccomp profile."""
# ruff: noqa: S603, S607  (fixed docker argv in the integration probe)

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import types
from pathlib import Path
from typing import Any

import pytest

from strix.runtime import docker_client
from strix.runtime.docker_client import (
    _apply_browser_sandbox,
    _require_supported_architecture,
    load_browser_seccomp_profile,
)
from tests.test_recon_runtime_merge import _docker_client


PROFILE = Path(docker_client.__file__).with_name("seccomp") / "recon-chromium.json"
CLONE_REFUSED = 0x02020080
UNSHARE_OTHER = 0xFFFFFFFF & ~0x7C000000


def _profile() -> dict[str, Any]:
    return json.loads(PROFILE.read_text())


_BUILTIN = ("name=seccomp,profile=builtin", "name=cgroupns")


def _daemon(arch: str = "x86_64", options: tuple[str, ...] = _BUILTIN) -> Any:
    return types.SimpleNamespace(
        info=lambda: {"Architecture": arch, "SecurityOptions": list(options)}
    )


def _write(tmp_path: Path, profile: Any) -> Path:
    path = tmp_path / "p.json"
    path.write_text(profile if isinstance(profile, str) else json.dumps(profile))
    return path


def test_profile_adds_only_the_masked_namespace_calls_and_chroot() -> None:
    base = [
        r
        for r in _profile()["syscalls"]
        if r.get("includes", {}).get("arches") == ["amd64", "arm64"]
    ]
    assert sorted(n for r in base for n in r["names"]) == ["chroot", "clone", "unshare"]
    want = {"clone": CLONE_REFUSED, "unshare": UNSHARE_OTHER}
    for rule in base:
        if rule["names"] != ["chroot"]:
            expected = [{"index": 0, "value": want[rule["names"][0]], "op": "SCMP_CMP_MASKED_EQ"}]
            assert rule["args"] == expected
    # clone refuses CLONE_NEWNS, CLONE_NEWCGROUP and CLONE_NEWTIME; unshare allows five flags only
    assert CLONE_REFUSED == 0x00020000 | 0x02000000 | 0x00000080
    assert UNSHARE_OTHER & 0x7C000000 == 0


def test_clone3_stays_enosys_and_is_never_allowed() -> None:
    rules = [r for r in _profile()["syscalls"] if "clone3" in r["names"]]
    assert any(r["action"] == "SCMP_ACT_ERRNO" and r["errnoRet"] == 38 for r in rules)
    assert all(
        r.get("includes", {}).get("caps") == ["CAP_SYS_ADMIN"]
        for r in rules
        if r["action"] == "SCMP_ACT_ALLOW"
    )


def test_profile_is_compact_json_and_goes_to_docker_inline() -> None:
    kwargs: dict[str, Any] = {"environment": {}}
    _apply_browser_sandbox(kwargs, _daemon())
    assert kwargs["security_opt"][0] == "no-new-privileges"
    assert kwargs["security_opt"][1] == "seccomp=" + load_browser_seccomp_profile()
    assert "unconfined" not in "".join(kwargs["security_opt"])


def test_an_older_engine_reporting_the_default_profile_passes() -> None:
    _require_supported_architecture(_daemon(options=("name=seccomp,profile=default",)))


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_supported_architectures_pass(arch: str) -> None:
    _require_supported_architecture(_daemon(arch))


@pytest.mark.parametrize("arch", ["s390x", "armv7l", "ppc64le", ""])
def test_other_architectures_refuse(arch: str) -> None:
    with pytest.raises(RuntimeError, match="amd64 and arm64"):
        _require_supported_architecture(_daemon(arch))


def test_unreadable_daemon_architecture_refuses() -> None:
    def boom() -> dict[str, str]:
        raise OSError("no daemon")

    with pytest.raises(RuntimeError, match="architecture"):
        _require_supported_architecture(types.SimpleNamespace(info=boom))


def test_missing_profile_refuses(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="unreadable"):
        load_browser_seccomp_profile(tmp_path / "absent.json")


@pytest.mark.parametrize("text", ["", "not json", "[]", "{}", '{"syscalls": []}'])
def test_empty_or_malformed_profile_refuses(tmp_path: Path, text: str) -> None:
    with pytest.raises(RuntimeError):
        load_browser_seccomp_profile(_write(tmp_path, text))


def _without(profile: dict[str, Any], name: str) -> dict[str, Any]:
    out = copy.deepcopy(profile)
    out["syscalls"] = [
        r
        for r in out["syscalls"]
        if not (name in r["names"] and r.get("includes", {}).get("arches") == ["amd64", "arm64"])
    ]
    return out


@pytest.mark.parametrize("name", ["clone", "unshare", "chroot"])
def test_profile_without_an_added_rule_refuses(tmp_path: Path, name: str) -> None:
    with pytest.raises(RuntimeError, match=name):
        load_browser_seccomp_profile(_write(tmp_path, _without(_profile(), name)))


def test_an_extra_unrestricted_rule_beside_the_masked_ones_refuses(tmp_path: Path) -> None:
    profile = _profile()
    profile["syscalls"].append({"names": ["unshare"], "action": "SCMP_ACT_ALLOW"})
    with pytest.raises(RuntimeError, match="differs from the reviewed one"):
        load_browser_seccomp_profile(_write(tmp_path, profile))


def test_widened_namespace_mask_refuses(tmp_path: Path) -> None:
    profile = _profile()
    for rule in profile["syscalls"]:
        if rule["names"] == ["unshare"] and rule.get("includes", {}).get("arches"):
            rule["args"][0]["value"] = 0
    with pytest.raises(RuntimeError, match="unshare"):
        load_browser_seccomp_profile(_write(tmp_path, profile))


@pytest.mark.parametrize("name", ["clone3", "mount", "setns", "pivot_root", "bpf", "keyctl"])
def test_profile_allowing_a_dangerous_call_outright_refuses(tmp_path: Path, name: str) -> None:
    profile = _profile()
    profile["syscalls"].append({"names": [name], "action": "SCMP_ACT_ALLOW"})
    with pytest.raises(RuntimeError, match=name):
        load_browser_seccomp_profile(_write(tmp_path, profile))


def test_profile_that_allows_by_default_refuses(tmp_path: Path) -> None:
    profile = _profile()
    profile["defaultAction"] = "SCMP_ACT_ALLOW"
    with pytest.raises(RuntimeError, match="deny by default"):
        load_browser_seccomp_profile(_write(tmp_path, profile))


def test_profile_without_clone3_enosys_refuses(tmp_path: Path) -> None:
    profile = _profile()
    profile["syscalls"] = [
        r
        for r in profile["syscalls"]
        if not (r["names"] == ["clone3"] and r["action"] == "SCMP_ACT_ERRNO")
    ]
    with pytest.raises(RuntimeError, match="clone3"):
        load_browser_seccomp_profile(_write(tmp_path, profile))


def test_environment_cannot_turn_the_sandbox_off() -> None:
    kwargs: dict[str, Any] = {
        "environment": {
            "RECON_CHROMIUM_SANDBOX": "off",
            "AGENT_BROWSER_EXECUTABLE_PATH": "/usr/bin/chromium",
            "KEEP": "1",
        }
    }
    _apply_browser_sandbox(kwargs, _daemon())
    assert kwargs["environment"] == {
        "RECON_CHROMIUM_SANDBOX": "required",
        "AGENT_BROWSER_EXECUTABLE_PATH": "/usr/local/bin/recon-chromium",
        "KEEP": "1",
    }


def test_a_missing_environment_still_pins_the_sandbox() -> None:
    kwargs: dict[str, Any] = {"environment": None}
    _apply_browser_sandbox(kwargs, _daemon())
    assert kwargs["environment"]["RECON_CHROMIUM_SANDBOX"] == "required"


def test_no_profile_means_no_container_call(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(docker_client, "_SECCOMP_PROFILE", tmp_path / "absent.json")
    kwargs: dict[str, Any] = {"environment": {}}
    with pytest.raises(RuntimeError, match="unreadable"):
        _apply_browser_sandbox(kwargs, _daemon())
    assert "security_opt" not in kwargs


@pytest.mark.parametrize("env", ["STRIX_SECCOMP_PROFILE", "STRIX_DOCKER_SECCOMP"])
def test_environment_cannot_replace_the_profile(monkeypatch: pytest.MonkeyPatch, env: str) -> None:
    monkeypatch.setenv(env, "unconfined")
    kwargs: dict[str, Any] = {"environment": {}}
    _apply_browser_sandbox(kwargs, _daemon())
    assert "unconfined" not in kwargs["security_opt"][1]


def _docker_runs() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        done = subprocess.run(["docker", "info"], capture_output=True, check=False, timeout=10)
    except subprocess.TimeoutExpired:
        return False
    return done.returncode == 0


PROBE = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def call(flags):
    pid = os.fork()
    if pid == 0:
        os._exit(0 if libc.unshare(flags) == 0 else ctypes.get_errno())
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
NEWUSER, NEWPID, NEWNET, NEWIPC, NEWUTS, NEWNS, NEWCGROUP, NEWTIME = (
    0x10000000, 0x20000000, 0x40000000, 0x08000000, 0x04000000, 0x00020000, 0x02000000, 0x80)
print(call(NEWUSER), call(NEWUSER | NEWPID | NEWNET | NEWIPC | NEWUTS), call(NEWNS),
      call(NEWCGROUP), call(NEWUSER | NEWNS), call(NEWUSER | NEWCGROUP), call(NEWTIME),
      call(NEWUSER | NEWTIME))
"""


def test_namespace_flags_outside_the_allowed_set_fail_inside_a_container(tmp_path: Path) -> None:
    if os.environ.get("RECON_SECCOMP_DOCKER_PROBE") != "1":
        pytest.skip("set RECON_SECCOMP_DOCKER_PROBE=1 to run the probe on a local Docker daemon")
    if not _docker_runs():
        pytest.skip("no Docker daemon")
    # The CLI resolves its endpoint from the active context (DOCKER_CONTEXT included), so ask it,
    # require a unix socket, and pin every probe command to that same endpoint.
    host = subprocess.run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    ).stdout.strip()
    if not host.startswith("unix://"):
        pytest.skip("the probe runs on a local Docker daemon only")
    image = os.environ.get("RECON_SANDBOX_IMAGE", "python:3.12-slim")
    if subprocess.run(
        ["docker", "-H", host, "image", "inspect", image], capture_output=True, check=False
    ).returncode:
        pytest.skip(f"{image} is not present locally")
    # The CLI reads a file and sends its content; the SDK path sends the content as the
    # engine does, which the daemon test below covers.
    profile = tmp_path / "profile.json"
    profile.write_text(load_browser_seccomp_profile())
    done = subprocess.run(
        [
            "docker",
            "-H",
            host,
            "run",
            "--rm",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--security-opt",
            f"seccomp={profile}",
            "--user",
            "1000:1000",
            "--entrypoint",
            "python3",
            image,
            "-c",
            PROBE,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    user, five, *refused = (int(x) for x in done.stdout.split())
    assert (user, five) == (0, 0)
    assert refused == [1] * 6  # EPERM for NEWNS, NEWCGROUP, NEWTIME and each beside NEWUSER


class _Image:
    def __init__(self, files: dict[str, tuple[Any, ...]]) -> None:
        self.files = files
        self.removed = False
        self.chunks: list[int | None] = []

    def get_archive(
        self, path: str, chunk_size: int | None = 2097152
    ) -> tuple[list[bytes], dict[str, Any]]:
        self.chunks.append(chunk_size)
        entry = self.files.get(path)
        if entry is None:
            raise FileNotFoundError(path)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            info = tarfile.TarInfo(Path(path).name)
            info.size, info.mode = len(entry[1]), entry[0] & 0o7777
            info.uid = entry[2] if len(entry) > 2 else 0
            info.gid = entry[3] if len(entry) > 3 else 0
            tar.addfile(info, io.BytesIO(entry[1]))
        data = out.getvalue()
        step = chunk_size or len(data)
        return [data[i : i + step] for i in range(0, len(data), step)], {
            "mode": entry[0],
            "size": len(entry[1]),
        }


WRAPPER = (Path(__file__).parent / "data" / "recon-chromium").read_bytes()
WRAPPER_PATH = "/usr/local/bin/recon-chromium"
DIRS = dict.fromkeys(
    ("/usr/local/bin", "/usr/local", "/usr/bin", "/usr", "/"), (1 << 31 | 493, b"")
)
GOOD = {WRAPPER_PATH: (0o755, WRAPPER), "/usr/bin/chromium": (0o755, b"x"), **DIRS}


def test_the_reviewed_wrapper_matches_the_pinned_digest() -> None:
    assert hashlib.sha256(WRAPPER).hexdigest() == docker_client._BROWSER_WRAPPER_SHA256


def test_a_root_owned_0755_image_with_the_wrapper_and_chromium_passes() -> None:
    docker_client._require_browser_wrapper(_Image(GOOD))


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({"/usr/bin/chromium": (0o755, b"x")}, "no /usr/local/bin/recon-chromium"),
        ({**GOOD, WRAPPER_PATH: (0o700, WRAPPER)}, "no /usr/local/bin/recon-chromium"),
        ({**GOOD, WRAPPER_PATH: (1 << 27 | 0o777, WRAPPER)}, "no /usr/local/bin/recon-chromium"),
        ({**GOOD, WRAPPER_PATH: (0o755, WRAPPER + b"# changed\n")}, "not the reviewed wrapper"),
        # a wrapper that only mentions the markers and forwards every argument
        (
            {
                **GOOD,
                WRAPPER_PATH: (0o755, b'# RECON_CHROMIUM_SANDBOX\nexec /usr/bin/chromium "$@"\n'),
            },
            "not the reviewed wrapper",
        ),
        ({**GOOD, WRAPPER_PATH: (0o755, WRAPPER * 400)}, "no /usr/local/bin/recon-chromium"),
        ({k: v for k, v in GOOD.items() if k != "/usr/bin/chromium"}, "no /usr/bin/chromium"),
        ({**GOOD, "/usr/local/bin": (1 << 31 | 0o777, b"")}, "root-owned directory"),
        ({**GOOD, "/usr/local": (1 << 31 | 0o775, b"")}, "root-owned directory"),
        ({**GOOD, "/usr": (1 << 31 | 0o757, b"")}, "root-owned directory"),
        ({**GOOD, "/": (1 << 31 | 0o757, b"")}, "root-owned directory"),
        ({**GOOD, "/": (1 << 31 | 0o755, b"", 1000)}, "root-owned directory"),
        ({**GOOD, "/usr/bin": (0o755, b"")}, "root-owned directory"),
        ({k: v for k, v in GOOD.items() if k != "/usr/local"}, "root-owned directory"),
        ({**GOOD, "/usr/bin/chromium": (0o644, b"x")}, "no /usr/bin/chromium"),
        ({**GOOD, "/usr/bin/chromium": (0o750, b"x")}, "no /usr/bin/chromium"),
        ({**GOOD, WRAPPER_PATH: (0o777, WRAPPER)}, "no /usr/local/bin/recon-chromium"),
        ({**GOOD, WRAPPER_PATH: (0o775, WRAPPER)}, "no /usr/local/bin/recon-chromium"),
        ({**GOOD, "/usr/bin/chromium": (0o757, b"x")}, "no /usr/bin/chromium"),
    ],
)
def test_an_image_without_a_working_wrapper_is_refused(files: dict[str, Any], message: str) -> None:
    with pytest.raises(RuntimeError, match=message):
        docker_client._require_browser_wrapper(_Image(files))


@pytest.mark.parametrize(
    ("files", "message"),
    [
        # mode bits alone pass these: 0755 and no write beyond the owner, but the owner is the agent
        ({**GOOD, WRAPPER_PATH: (0o755, WRAPPER, 1000)}, "no /usr/local/bin/recon-chromium"),
        ({**GOOD, "/usr/bin/chromium": (0o755, b"x", 1000)}, "no /usr/bin/chromium"),
        *[({**GOOD, d: (1 << 31 | 0o755, b"", 1000)}, "root-owned directory") for d in DIRS],
        ({**GOOD, WRAPPER_PATH: (0o755, WRAPPER, 1)}, "no /usr/local/bin/recon-chromium"),
    ],
)
def test_a_file_or_directory_the_agent_could_rewrite_is_refused(
    files: dict[str, Any], message: str
) -> None:
    with pytest.raises(RuntimeError, match=message):
        docker_client._require_browser_wrapper(_Image(files))


@pytest.mark.parametrize("directory", DIRS)
def test_a_root_owned_0700_launcher_directory_is_refused(directory: str) -> None:
    files = {**GOOD, directory: (1 << 31 | 0o700, b"")}

    with pytest.raises(
        RuntimeError,
        match=rf"^{directory} .* not traversable by sandbox user 1000:1000 "
        r"\(missing applicable execute permission\)$",
    ):
        docker_client._require_browser_wrapper(_Image(files))


@pytest.mark.parametrize(("mode", "message"), [(0o741, "execute permission"), (0o750, "ACL")])
def test_group_only_traversal_is_refused_when_effective_access_is_unknown(
    mode: int, message: str
) -> None:
    files = {**GOOD, "/usr/local/bin": (1 << 31 | mode, b"", 0, 1000)}

    with pytest.raises(RuntimeError, match=message):
        docker_client._require_browser_wrapper(_Image(files))


def test_group_owned_path_with_group_and_other_traversal_passes() -> None:
    files = {**GOOD, "/usr/local/bin": (1 << 31 | 0o751, b"", 0, 1000)}

    docker_client._require_browser_wrapper(_Image(files))


def test_the_owner_comes_from_the_first_header_and_only_one_block_is_read() -> None:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo("bin")
        info.type, info.uid, info.gid = tarfile.DIRTYPE, 0, 1000
        tar.addfile(info)
        inner = tarfile.TarInfo("bin/x")
        inner.uid = 1000
        tar.addfile(inner, io.BytesIO(b""))
    pulled: list[int] = []

    def chunks() -> Any:
        data = out.getvalue()
        for start in range(0, len(data), 512):
            pulled.append(start)
            yield data[start : start + 512]

    assert docker_client._first_entry_identity(chunks()) == (0, 1000)
    assert pulled == [0]


@pytest.mark.parametrize(
    "kind", [tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.SYMTYPE, tarfile.LNKTYPE]
)
def test_a_first_header_that_is_not_a_plain_entry_has_no_owner(kind: bytes) -> None:
    info = tarfile.TarInfo("x")
    info.type, info.uid = kind, 0
    assert docker_client._first_entry_owner([info.tobuf(tarfile.GNU_FORMAT)]) is None
    assert docker_client._first_entry_owner([b"short"]) is None
    assert docker_client._first_entry_owner([]) is None


class _ACLProbe:
    def __init__(self, status: int, stderr: bytes = b"") -> None:
        self.status = status
        self.stderr = stderr
        self.removed = False
        self.started = False

    def start(self) -> None:
        self.started = True

    def wait(self, timeout: int) -> dict[str, int]:
        assert timeout == 10
        return {"StatusCode": self.status}

    def logs(self, **kwargs: Any) -> bytes:
        assert kwargs == {"stdout": False, "stderr": True, "tail": 1}
        return self.stderr

    def remove(self, force: bool = False) -> None:
        self.removed = force


@pytest.mark.parametrize(
    ("status", "stderr", "message"),
    [
        (0, b"", None),
        (1, b"/usr/local/bin\n", "/usr/local/bin carries the system.posix_acl_access POSIX ACL"),
        (2, b"cannot inspect\n", "ACLs could not be inspected"),
    ],
)
def test_launcher_directory_acl_probe_fails_closed(
    status: int, stderr: bytes, message: str | None
) -> None:
    probe = _ACLProbe(status, stderr)
    created: list[dict[str, Any]] = []

    def create(**kwargs: Any) -> _ACLProbe:
        created.append(kwargs)
        return probe

    containers = types.SimpleNamespace(create=create)
    client = types.SimpleNamespace(containers=containers)

    problem = docker_client._image_acl_problem(client, "sha256:image")

    if message is None:
        assert problem is None
    else:
        assert message in problem
    assert probe.started is True
    assert probe.removed is True
    [kwargs] = created
    assert kwargs["image"] == "sha256:image"
    assert kwargs["network_disabled"] is True
    assert kwargs["read_only"] is True
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["security_opt"] == ["no-new-privileges"]
    assert kwargs["command"][0] == "-c"
    assert "system.posix_acl_access" in kwargs["command"][1]
    assert kwargs["command"][2:] == list(docker_client._WRAPPER_DIRS)


@pytest.mark.asyncio
async def test_a_labelled_image_without_the_wrapper_is_refused_and_its_container_removed() -> None:
    client, containers = _docker_client(contained=False)
    del containers.created.files[WRAPPER_PATH]
    with pytest.raises(RuntimeError, match="no /usr/local/bin/recon-chromium"):
        await client._create_container("img", exposed_ports=())
    assert containers.created.removed is True


@pytest.mark.asyncio
async def test_an_image_without_the_wrapper_label_is_refused() -> None:
    client, containers = _docker_client(contained=False)
    client.docker_client.images = types.SimpleNamespace(
        get=lambda _image: types.SimpleNamespace(
            labels={"recon.sandbox.unprivileged": "1"}, id="sha256:x"
        )
    )
    with pytest.raises(RuntimeError, match="chromium-wrapper"):
        await client._create_container("img", exposed_ports=())
    assert containers.kwargs == {}


@pytest.mark.parametrize(
    "options",
    [
        (),
        ("name=cgroupns",),
        ("name=seccomp,profile=/etc/docker/strict.json",),
        ("name=seccomp,profile=unconfined",),
    ],
)
def test_a_daemon_without_the_builtin_default_profile_refuses(options: tuple[str, ...]) -> None:
    with pytest.raises(RuntimeError, match="default seccomp profile"):
        _require_supported_architecture(_daemon(options=options))


@pytest.mark.parametrize("name", ["CHROMIUM_FLAGS", "chromium_flags"])
def test_an_environment_chromium_flags_value_is_dropped(name: str) -> None:
    kwargs: dict[str, Any] = {
        "environment": {name: "--no-sandbox --disable-seccomp-filter-sandbox", "KEEP": "1"}
    }
    _apply_browser_sandbox(kwargs, _daemon())
    assert name not in kwargs["environment"]
    assert kwargs["environment"]["KEEP"] == "1"


def test_directory_and_chromium_checks_ask_for_one_header_sized_chunk() -> None:
    image = _Image(GOOD)
    docker_client._require_browser_wrapper(image)
    # the wrapper is read whole; every directory and /usr/bin/chromium asks for 512-byte chunks
    assert image.chunks.count(512) == len(DIRS) + 1


def _run_wrapper(
    tmp_path: Path, env: dict[str, str], *args: str
) -> subprocess.CompletedProcess[str]:
    # The wrapper with its launcher swapped for one that prints the arguments Chromium would get.
    launcher = tmp_path / "chromium"
    launcher.write_text('#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done\n')
    wrapper = tmp_path / "recon-chromium"
    wrapper.write_bytes(WRAPPER.replace(b"/usr/bin/chromium", str(launcher).encode()))
    launcher.chmod(0o755)
    wrapper.chmod(0o755)
    return subprocess.run(
        [str(wrapper), *args],
        env={"PATH": "/usr/bin:/bin", **env},
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_required_sandbox_refuses_chromium_flags_and_the_debug_mode(tmp_path: Path) -> None:
    # The launcher resets CHROMIUM_FLAGS and adds --single-process in debug mode (-g, --debug).
    required = {"RECON_CHROMIUM_SANDBOX": "required"}
    flags = "--proxy-server=http://proxy.example/?sig=abc123SECRET"
    run = _run_wrapper(tmp_path, {**required, "CHROMIUM_FLAGS": flags}, "about:blank")
    assert run.returncode == 2
    assert run.stdout == ""
    assert "abc123SECRET" not in run.stderr
    assert "proxy" not in run.stderr
    for args in (("-g",), ("--debug",), ("--headless=new", "-g", "about:blank")):
        run = _run_wrapper(tmp_path, required, *args)
        assert run.returncode == 2, args
        assert run.stdout == ""
    assert _run_wrapper(tmp_path, required, "about:blank").stdout == "about:blank\n"
    assert _run_wrapper(tmp_path, {}, "-g").stdout == "-g\n"
