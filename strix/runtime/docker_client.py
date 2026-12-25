# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""StrixDockerSandboxClient — preserves the image's ENTRYPOINT, drops every
capability and adds host-gateway.

The SDK's ``DockerSandboxClient._create_container`` does not expose a hook for
extending ``create_kwargs`` before ``containers.create`` is called. We subclass
and reimplement the method body verbatim from the SDK source, with three
deltas:

1. Drop the SDK's ``entrypoint=["tail"]`` override; supply ``["tail", "-f",
   "/dev/null"]`` as ``command`` instead. This lets our image's
   ``docker-entrypoint.sh`` actually run — without it, ``caido-cli`` never
   starts inside the container and ``bootstrap_caido`` retries against a
   dead port.
2. Drop every capability, add none back, and set no-new-privileges. A
   manifest that needs an in-container FUSE or SYS_ADMIN mount is refused.
3. Add ``host.docker.internal`` → host-gateway to ``extra_hosts`` so the
   agent can reach host-served apps.

Recon's contained-egress mode replaces delta 3: the agent joins an
internal-only network and gets no host route.

Pinned to ``openai-agents==0.14.6``. Bumping the SDK requires
re-merging the parent body. Track upstream for an injection hook.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import logging
import os
import posixpath
import shlex
import tarfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from agents.sandbox.errors import ExposedPortUnavailableError
from agents.sandbox.manifest import Manifest
from agents.sandbox.sandboxes.docker import (
    DockerSandboxClient,
    DockerSandboxSession,
    _build_docker_volume_mounts,
    _docker_port_key,
    _manifest_requires_fuse,
    _manifest_requires_sys_admin,
)
from agents.sandbox.session.sandbox_session import SandboxSession
from agents.sandbox.types import ExecResult, ExposedPortEndpoint
from docker import errors as docker_errors  # type: ignore[import-untyped, unused-ignore]
from docker.models.containers import Container  # type: ignore[import-untyped, unused-ignore]
from docker.types import LogConfig  # type: ignore[import-untyped, unused-ignore]
from docker.types import Mount as DockerSDKMount  # type: ignore[import-untyped, unused-ignore]
from docker.utils import parse_repository_tag  # type: ignore[import-untyped, unused-ignore]
from requests.exceptions import RequestException

from strix.runtime import browser_scope


logger = logging.getLogger(__name__)


# A hard ceiling on any sandbox container's life (seconds), enforced by the independent
# reaper via the recon.ttl_deadline label — a container orphaned by a crashed engine or a
# wedged workflow is torn down at this deadline no matter what. Default 4h.
_DEFAULT_SANDBOX_TTL_SEC = 14400


def _sandbox_ttl_sec() -> int:
    raw = (os.environ.get("RECON_SANDBOX_MAX_TTL_SEC") or "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return _DEFAULT_SANDBOX_TTL_SEC


# Public alias for downstream (wrapper) consumers.
sandbox_ttl_sec = _sandbox_ttl_sec


_SANDBOX_NETWORK_ENV = "STRIX_DOCKER_SANDBOX_NETWORK"


def _sandbox_network() -> str | None:
    value = os.environ.get(_SANDBOX_NETWORK_ENV, "").strip()
    return value or None


def _apply_sandbox_network(create_kwargs: dict[str, Any]) -> None:
    network = _sandbox_network()
    if network:
        create_kwargs["network"] = network
        create_kwargs.pop("ports", None)


_SANDBOX_DEVICES_ENV = "STRIX_DOCKER_SANDBOX_DEVICES"


def _sandbox_devices() -> list[str]:
    raw = os.environ.get(_SANDBOX_DEVICES_ENV, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _apply_sandbox_devices(create_kwargs: dict[str, Any]) -> None:
    """Pass the host devices listed in ``STRIX_DOCKER_SANDBOX_DEVICES`` through.

    Comma-separated device paths, each mapped to the same path in the container
    with ``rwm`` access. The sandbox has no capabilities, so a device that needs
    one (``/dev/net/tun`` for a tunnel needs ``NET_ADMIN``) is reachable but
    unusable. Unset means no extra devices.
    """
    devices = _sandbox_devices()
    if not devices:
        return
    existing = [str(item) for item in (create_kwargs.get("devices") or [])]
    for path in devices:
        spec = f"{path}:{path}:rwm"
        if spec not in existing and path not in existing:
            existing.append(spec)
    create_kwargs["devices"] = existing


_UNPRIVILEGED_IMAGE_LABEL = "recon.sandbox.unprivileged"
# Set by Recon's hardening layer, which installs the Chromium wrapper. The stock image carries the
# label above but not the wrapper.
_BROWSER_WRAPPER_IMAGE_LABEL = "recon.sandbox.chromium-wrapper"
# Numeric, so an image cannot map the name to root. The image creates pentester as 1000:1000.
_SANDBOX_USER = "1000:1000"


def is_local_only_image(image: str) -> bool:
    """True when ``image`` names no explicit registry host, the way Docker reads a reference.

    Docker would pull such a name from Docker Hub, which is not where Recon images come from.
    """
    name = image.split("@", 1)[0]
    first, _, rest = name.partition("/")
    return not rest or not ("." in first or ":" in first or first == "localhost")


def _require_unprivileged_image(client: Any, image: str) -> str:
    """Return the ID of ``image`` once it carries the unprivileged label, so the container starts
    from the image that was checked even if the tag moves."""
    found = client.images.get(image)
    labels = found.labels or {}
    if labels.get(_UNPRIVILEGED_IMAGE_LABEL) != "1":
        raise RuntimeError(
            f"sandbox image {image!r} predates the unprivileged sandbox (no "
            f"{_UNPRIVILEGED_IMAGE_LABEL} label); its entrypoint needs sudo, which the sandbox "
            "blocks. Rebuild it with Recon's engine/build-sandbox-image.sh, which adds the "
            "browser hardening layer over containers/Dockerfile."
        )
    if labels.get(_BROWSER_WRAPPER_IMAGE_LABEL) != "1":
        raise RuntimeError(
            f"sandbox image {image!r} has no {_BROWSER_WRAPPER_IMAGE_LABEL} label, so it does not "
            "carry the Chromium sandbox wrapper. Rebuild it with Recon's "
            "engine/build-sandbox-image.sh."
        )
    return str(found.id)


_WRAPPER_MAX_BYTES = 8192
# sha256 of Recon's engine/sandbox-chromium. Recon's tests compare the two, so a change to the
# wrapper is reviewed and re-pinned here with it.
_BROWSER_WRAPPER_SHA256 = "516938904a689fe5865b42460ab77b968083116353acd7e216367839f9ec6b97"
_S_IFMT_BITS = (1 << 31) | (1 << 27) | (1 << 26) | (1 << 25) | (1 << 24) | (1 << 23) | (1 << 21)


_TAR_BLOCK = 512
_TAR_ENTRY_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)


def _first_entry_identity(stream: Any) -> tuple[int, int] | None:
    """Return the UID and GID in the first tar header of a ``get_archive`` stream, or None.

    Docker's path stat carries no owner, but the archive it streams does. Only the first block is
    read, so an archive of a whole directory is never pulled. Anything but a plain file or directory
    entry (a long-name or extended header, a link) returns None, so the caller refuses it.
    """
    head = b""
    for chunk in stream:
        head += chunk
        if len(head) >= _TAR_BLOCK:
            break
    if len(head) < _TAR_BLOCK:
        return None
    try:
        info = tarfile.TarInfo.frombuf(head[:_TAR_BLOCK], tarfile.ENCODING, "surrogateescape")
    except tarfile.TarError:
        return None
    return (info.uid, info.gid) if info.type in _TAR_ENTRY_TYPES else None


def _first_entry_owner(stream: Any) -> int | None:
    """Return the owner UID in the first tar header of a ``get_archive`` stream, or None."""
    identity = _first_entry_identity(stream)
    return identity[0] if identity is not None else None


def _image_file(container: Any, path: str, limit: int) -> tuple[int, int, bytes] | None:
    """Return the mode, owner UID and content of a regular file in a created container, or None.

    The size comes from the archive's stat before any byte is read, and the read stops at
    ``limit``, so an oversized file cannot fill the host's memory. A ``limit`` of 0 reads only the
    archive's first header, for the owner.
    """
    try:
        stream, stat = container.get_archive(path, chunk_size=_TAR_BLOCK if limit == 0 else None)
        try:
            mode, size = int(stat["mode"]), int(stat["size"])
            if mode & _S_IFMT_BITS or (limit and size > limit):
                return None
            if limit == 0:
                uid = _first_entry_owner(stream)
                return (mode, uid, b"") if uid is not None else None
            data = b""
            for chunk in stream:
                data += chunk
                if len(data) > limit + 4096:
                    return None
        finally:
            close = getattr(stream, "close", None)
            if close:
                close()
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            member = tar.next()
            if member is None or not member.isfile():
                return None
            handle = tar.extractfile(member)
            return (mode, member.uid, handle.read(limit + 1)) if handle else None
    except Exception:  # noqa: BLE001 - a path that cannot be read counts as absent
        return None


_WRAPPER_DIRS = ("/usr/local/bin", "/usr/local", "/usr/bin", "/usr", "/")
_DIR_BIT = 1 << 31


def _image_dir_problem(container: Any, path: str) -> str | None:
    """Explain why ``path`` is unsafe for the browser launch, or return None.

    The mode comes from the stat and ownership from the archive's first header. The agent runs as
    1000:1000, so a directory it owns could be rewritten after this check and traversal must use
    the group-execute bit when the directory GID is 1000, or other-execute otherwise.
    """
    try:
        stream, stat = container.get_archive(path, chunk_size=_TAR_BLOCK)
        try:
            mode = int(stat["mode"])
            identity = _first_entry_identity(stream)
        finally:
            close = getattr(stream, "close", None)
            if close:
                close()
    except Exception:  # noqa: BLE001 - a directory that cannot be read counts as unsafe
        return "is not a root-owned directory only root writes (cannot be inspected)"
    if identity is None:
        return "is not a root-owned directory only root writes (cannot inspect owner)"
    uid, gid = identity
    if not mode & _DIR_BIT or mode & 0o022 or uid != 0:
        return "is not a root-owned directory only root writes"
    execute_bit = 0o010 if gid == 1000 else 0o001
    if not mode & execute_bit:
        return (
            "is not traversable by sandbox user 1000:1000 (missing applicable execute permission)"
        )
    return None


def _require_browser_wrapper(container: Any) -> None:
    """Refuse a container whose image does not hold the reviewed wrapper and a Chromium to run.

    A label says the image was built to carry it. This reads the files: the wrapper's content must
    be the reviewed one, which drops the sandbox-disabling switches under
    ``RECON_CHROMIUM_SANDBOX=required``, and both files must be executable by any user, owned by
    root and writable by no one else, since the agent runs as 1000:1000 and must not be able to
    rewrite them. The directories on their paths meet the same rule.
    """
    wrapper = _image_file(container, _BROWSER_WRAPPER, _WRAPPER_MAX_BYTES)
    if wrapper is None or not wrapper[0] & 0o001 or wrapper[0] & 0o022 or wrapper[1] != 0:
        raise RuntimeError(
            f"sandbox image has no {_BROWSER_WRAPPER} the agent can execute and not rewrite"
        )
    if hashlib.sha256(wrapper[2]).hexdigest() != _BROWSER_WRAPPER_SHA256:
        raise RuntimeError(f"{_BROWSER_WRAPPER} in the sandbox image is not the reviewed wrapper")
    for directory in _WRAPPER_DIRS:
        if problem := _image_dir_problem(container, directory):
            raise RuntimeError(f"{directory} in the sandbox image {problem}")
    chromium = _image_file(container, "/usr/bin/chromium", 0)
    if chromium is None or not chromium[0] & 0o001 or chromium[0] & 0o022 or chromium[1] != 0:
        raise RuntimeError(
            "sandbox image has no /usr/bin/chromium the agent can execute and not rewrite"
        )


_SYSTEM_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"


def _ca_mount(volume: str) -> Any:
    return DockerSDKMount(target="/recon-ca", source=volume, type="volume", read_only=True)


def _install_gateway_trust(container: Any, gateway: Any) -> None:
    """Add the gateway CA to the created, not yet started, agent's system CA bundle.

    The agent cannot write the system bundle, so every process trusts the gateway whether or not it
    runs from a login shell, and nothing the agent writes can add a CA that root then trusts. The
    archive is written as root before the container starts, as Kubernetes mounts its bundle.
    """
    result = gateway.exec_run(["cat", "/ca/recon-egress-ca.pem"])
    code, gateway_ca = result[0], result[1]
    if code != 0 or b"-----BEGIN CERTIFICATE-----" not in (gateway_ca or b""):
        raise RuntimeError("egress gateway did not publish its CA")
    chunks, _ = container.get_archive(_SYSTEM_CA_BUNDLE)
    with tarfile.open(fileobj=io.BytesIO(b"".join(chunks))) as tar:
        member = tar.next()
        source = tar.extractfile(member) if member is not None else None
        if source is None:
            raise RuntimeError(f"sandbox image has no {_SYSTEM_CA_BUNDLE}")
        system = source.read()
    bundle = system.rstrip(b"\n") + b"\n" + gateway_ca.rstrip(b"\n") + b"\n"
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo(posixpath.basename(_SYSTEM_CA_BUNDLE))
        info.size = len(bundle)
        info.mode = 0o644
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(bundle))
    if not container.put_archive(posixpath.dirname(_SYSTEM_CA_BUNDLE), out.getvalue()):
        raise RuntimeError("could not install the gateway CA in the sandbox")


def _install_browser_policy(container: Any, policy: str) -> None:
    """Write the engagement's managed browser policy into the created, not yet started, agent.

    Root owns the file and its directory, so the agent cannot change or add to the policy.
    """
    if not policy:
        raise RuntimeError("contained sandbox requires the engagement's browser scope policy")
    data = policy.encode("ascii")
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo(posixpath.basename(browser_scope.POLICY_PATH))
        info.size = len(data)
        info.mode = 0o644
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(data))
    if not container.put_archive(posixpath.dirname(browser_scope.POLICY_PATH), out.getvalue()):
        raise RuntimeError("could not install the browser scope policy in the sandbox")


def wait_container_ready(container: Any, timeout_s: int = 120) -> bool:
    """Whether the image's entrypoint published its readiness marker in time."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            container.reload()
            if container.status != "running":
                return False
            code, _ = container.exec_run("test -f /tmp/recon-agent-ready")
            if code == 0:
                return True
        except Exception:  # noqa: BLE001 - a container that cannot be asked is not ready
            return False
        time.sleep(1)
    return False


def _end_all(container: Any) -> bool:
    """End everything in this container but PID 1. No fork slips past the kill, and exit 0 says it
    was sent, not that there was anything left to end."""
    code, _ = container.exec_run(["/bin/sh", "-c", "kill -9 -1; exit 0"], stdin=False)
    return bool(code == 0)


def _refusal_record(container: Any) -> bytes:
    """What the browser's refusal listener in this container recorded, b"" for none.

    It ends in one newline, so that a record cut short, or one the agent wrote, cannot run into the
    record or the "incomplete" mark that follows it.
    """
    command = browser_scope.read_record_command(browser_scope.DOCKER_REFUSALS)
    code, output = container.exec_run(command, demux=True, stdin=False)
    out = output[0] if isinstance(output, tuple) else output
    if code == 0:
        return bytes(out).rstrip(b"\n") + b"\n" if out else b""
    if code == browser_scope.RECORD_ABSENT:
        return b""
    raise RuntimeError(f"browser refusal record not read (exit {code})")


def _apply_privilege_limits(create_kwargs: dict[str, Any]) -> None:
    """Run the agent with no capabilities and no way to gain any.

    The agent user has no sudo and no file capabilities in the image, and
    no-new-privileges stops any setuid binary or file capability from raising
    it at exec, so a process in the sandbox stays an unprivileged user. Nothing
    is added back: SYN scans fall back to connect scans.
    """
    create_kwargs.pop("cap_add", None)
    # Not the image's USER: an image that inherits the label could still switch back to root.
    create_kwargs["user"] = _SANDBOX_USER
    create_kwargs["cap_drop"] = ["ALL"]
    create_kwargs["security_opt"] = ["no-new-privileges"]


_BROWSER_WRAPPER = "/usr/local/bin/recon-chromium"
_SECCOMP_PROFILE = Path(__file__).with_name("seccomp") / "recon-chromium.json"
# clone is allowed unless it asks for CLONE_NEWNS, CLONE_NEWCGROUP or CLONE_NEWTIME. unshare is
# allowed only for CLONE_NEWUSER, NEWPID, NEWNET, NEWIPC and NEWUTS: its mask is every other bit.
_CLONE_REFUSED_FLAGS = 0x02020080
_UNSHARE_OTHER_FLAGS = 0xFFFFFFFF & ~0x7C000000
# Re-pin after a reviewed change to seccomp/recon-chromium.json: sha256 of its canonical JSON.
_SECCOMP_PROFILE_SHA256 = "fb2d5a821d43cc4cbbde5c7862c04c76a8984220d8d7ce4d4a6dc8a608b4816b"
_SECCOMP_ARCHES = ("amd64", "arm64")
_DAEMON_ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
# Calls that must never be allowed outright. Docker's own profile allows them only with a capability
# the container does not hold.
_NEVER_UNCONDITIONAL = frozenset(
    {
        "clone3",
        "mount",
        "umount",
        "umount2",
        "setns",
        "pivot_root",
        "open_by_handle_at",
        "keyctl",
        "add_key",
        "request_key",
        "bpf",
        "kexec_load",
        "init_module",
        "finit_module",
        "reboot",
    }
)


def _rules(profile: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [r for r in profile["syscalls"] if name in r.get("names", ())]


def load_browser_seccomp_profile(path: Path | None = None) -> str:
    """Return the browser seccomp profile as compact JSON, or raise.

    Docker's default profile refuses the namespace calls Chromium's sandbox needs, and an
    unconfined container would hand them over along with everything else. The profile is read from
    the package, never from the environment, and any deviation from the expected shape refuses the
    launch: there is no fallback to the default or to ``unconfined``.
    """
    source = path or _SECCOMP_PROFILE
    try:
        raw = source.read_text(encoding="utf-8")
        profile = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"browser seccomp profile unreadable ({source.name}): {exc}") from exc
    if not isinstance(profile, dict) or not isinstance(profile.get("syscalls"), list):
        raise RuntimeError("browser seccomp profile has no syscall rules")  # noqa: TRY004
    if profile.get("defaultAction") != "SCMP_ACT_ERRNO":
        raise RuntimeError("browser seccomp profile must deny by default")
    for name in ("clone", "unshare"):
        added = [
            r
            for r in _rules(profile, name)
            if r.get("action") == "SCMP_ACT_ALLOW"
            and "caps" not in r.get("includes", {})
            and r.get("includes", {}).get("arches") == list(_SECCOMP_ARCHES)
        ]
        masks = [r.get("args") for r in added]
        value = _CLONE_REFUSED_FLAGS if name == "clone" else _UNSHARE_OTHER_FLAGS
        want = [{"index": 0, "value": value, "op": "SCMP_CMP_MASKED_EQ"}]
        if want not in masks:
            raise RuntimeError(f"browser seccomp profile lacks the masked {name} rule")
    if not any(
        r.get("action") == "SCMP_ACT_ALLOW"
        and not r.get("args")
        and "caps" not in r.get("includes", {})
        and r.get("includes", {}).get("arches") == list(_SECCOMP_ARCHES)
        for r in _rules(profile, "chroot")
    ):
        raise RuntimeError("browser seccomp profile lacks the chroot rule")
    for rule in profile["syscalls"]:
        banned = _NEVER_UNCONDITIONAL & set(rule.get("names", ()))
        if (
            banned
            and rule.get("action") == "SCMP_ACT_ALLOW"
            and "caps" not in rule.get("includes", {})
        ):
            raise RuntimeError(
                f"browser seccomp profile allows {sorted(banned)} without a capability"
            )
    if not any(
        r.get("action") == "SCMP_ACT_ERRNO" and r.get("errnoRet") == 38
        for r in _rules(profile, "clone3")
    ):
        raise RuntimeError("browser seccomp profile must answer clone3 with ENOSYS")
    # The checks above name what must be present. This one rejects anything added beside it: a
    # second, broader rule for the same call would defeat the mask, since Docker applies both.
    if _canonical_digest(profile) != _SECCOMP_PROFILE_SHA256:
        raise RuntimeError("browser seccomp profile differs from the reviewed one")
    return json.dumps(profile, separators=(",", ":"))


def _canonical_digest(profile: dict[str, Any]) -> str:
    text = json.dumps(profile, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _require_supported_architecture(docker_client: Any) -> None:
    """The profile's argument masks are written for amd64 and arm64; refuse any other daemon.

    A container that names its own seccomp profile replaces the daemon's default. A host that set a
    stricter default would lose it silently, so a daemon whose default is not Docker's built-in
    one is refused as well.
    """
    try:
        info = docker_client.info()
        arch = str(info.get("Architecture", ""))
        options = [str(o) for o in info.get("SecurityOptions") or ()]
    except Exception as exc:  # any failure to learn it refuses the launch
        raise RuntimeError(f"cannot read the Docker daemon's architecture: {exc}") from exc
    if arch not in _DAEMON_ARCHES:
        found = arch or "an unknown architecture"
        raise RuntimeError(f"the browser sandbox profile covers amd64 and arm64, not {found!r}")
    # Engines before 23 report the built-in profile as "default".
    if not {"name=seccomp,profile=builtin", "name=seccomp,profile=default"} & set(options):
        raise RuntimeError(
            "the Docker daemon's default seccomp profile is not the built-in one, and the browser "
            "profile would replace it"
        )


def _apply_browser_sandbox(create_kwargs: dict[str, Any], docker_client: Any) -> None:
    """Make Chromium run with its own sandbox in the agent container.

    agent-browser adds ``--no-sandbox`` whenever it sees ``/.dockerenv``. The required wrapper
    drops every switch that turns a part of the sandbox off, so Chromium sandboxes its renderers
    or refuses to start. The profile lets it create the namespaces it needs and nothing broader.
    The two variables are set here whatever a manifest or caller supplied.
    """
    _require_supported_architecture(docker_client)
    profile = load_browser_seccomp_profile()
    environment = dict(create_kwargs.get("environment") or {})
    # The Chromium launcher reads this and the wrapper only filters its command line, so a switch
    # that disables the sandbox could arrive here. The image's own drop-ins add the flags it needs.
    for name in [n for n in environment if n.upper() == "CHROMIUM_FLAGS"]:
        logger.warning("%s is ignored: the browser sandbox is required", name)
        del environment[name]
    for name, value in (
        ("RECON_CHROMIUM_SANDBOX", "required"),
        ("AGENT_BROWSER_EXECUTABLE_PATH", _BROWSER_WRAPPER),
    ):
        if environment.get(name, value) != value:
            logger.warning("%s is ignored: the browser sandbox is required", name)
        environment[name] = value
    create_kwargs["environment"] = environment
    create_kwargs["security_opt"] = ["no-new-privileges", f"seccomp={profile}"]


def _apply_resource_limits(create_kwargs: dict[str, Any]) -> None:
    """Apply optional cgroup resource caps from the environment. Unset/blank
    values leave docker's default (unbounded), so this is opt-in per host."""
    mem_limit = os.environ.get("STRIX_SANDBOX_MEM_LIMIT", "").strip()
    if mem_limit:
        create_kwargs["mem_limit"] = mem_limit

    shm_size = os.environ.get("STRIX_SANDBOX_SHM_SIZE", "").strip()
    if shm_size:
        create_kwargs["shm_size"] = shm_size

    cpus = os.environ.get("STRIX_SANDBOX_CPUS", "").strip()
    if cpus:
        with contextlib.suppress(ValueError, OverflowError):
            nano_cpus = int(float(cpus) * 1_000_000_000)
            if 0 < nano_cpus <= 2**63 - 1:
                create_kwargs["nano_cpus"] = nano_cpus

    pids_limit = os.environ.get("STRIX_SANDBOX_PIDS_LIMIT", "").strip()
    if pids_limit:
        with contextlib.suppress(ValueError):
            create_kwargs["pids_limit"] = int(pids_limit)


def _apply_log_limits(create_kwargs: dict[str, Any]) -> None:
    """Bound the container's json-file log so a runaway process in the sandbox
    (e.g. a tool that busy-loops writing to stdout) cannot fill the host disk
    and take the Docker daemon down with it.

    Unlike the cgroup caps above, this defaults **on** — docker's own default
    is an unbounded json-file, which is unsafe for an autonomous agent that
    executes arbitrary commands. ``max-file`` rotation means the on-disk cap is
    ``max-size * max-file``. Set ``STRIX_SANDBOX_LOG_MAX_SIZE`` to ``0``/``off``
    to opt back out to docker's default."""
    max_size = os.environ.get("STRIX_SANDBOX_LOG_MAX_SIZE", "50m").strip()
    if max_size.lower() in ("0", "off", "none", "unlimited"):
        return
    max_file = os.environ.get("STRIX_SANDBOX_LOG_MAX_FILE", "3").strip() or "3"
    create_kwargs["log_config"] = LogConfig(
        type=LogConfig.types.JSON,
        config={"max-size": max_size, "max-file": max_file},
    )


def _apply_run_labels(create_kwargs: dict[str, Any]) -> None:
    run_id = os.getenv("STRIX_RUN_ID")
    if not run_id:
        return
    labels = create_kwargs.setdefault("labels", {})
    if not isinstance(labels, dict):
        return
    labels["strix-run-id"] = run_id
    run_type = os.getenv("STRIX_RUN_TYPE")
    if run_type:
        labels["strix-run-type"] = run_type


class StrixDockerSandboxSession(DockerSandboxSession):
    sandbox_network: str = ""

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        try:
            self._container.reload()
        except docker_errors.APIError as e:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_reload_failed",
                    "network": self.sandbox_network,
                },
                cause=e,
            ) from e

        attrs = getattr(self._container, "attrs", {}) or {}
        networks = attrs.get("NetworkSettings", {}).get("Networks", {})
        endpoint = networks.get(self.sandbox_network) or {}
        ip = endpoint.get("IPAddress") or endpoint.get("GlobalIPv6Address")
        if not isinstance(ip, str) or not ip:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={
                    "backend": "docker",
                    "detail": "container_not_on_network",
                    "network": self.sandbox_network,
                },
            )
        host = f"[{ip}]" if ":" in ip else ip
        return ExposedPortEndpoint(host=host, port=port, tls=False)


@dataclass
class ProofBrowser:
    """The browser that proofs render in, apart from the agent (Recon #4918).

    A proof counts only when nothing the agent can drive sent it. The container is alone with the
    gateway on ``network``. It renders what a target sends, and a target may break out of a browser,
    so ``environment`` is all it is given: no role credential, no source tree.
    """

    network: Any
    environment: dict[str, str]
    policy: str
    image: str
    container: Any | None = None
    # False from the moment a replacement is asked for until the new container is up. An old one
    # that could not be removed stays known for teardown and is never rendered in again.
    ready: bool = False
    # Whether container's refusal record is still only in there.
    unread: bool = False
    # What replaced containers' refusal listeners had recorded, marked short when one was not ended
    # before that read: what it is refused afterwards is in no record.
    replaced_refusals: bytes = b""


class StrixDockerSandboxClient(DockerSandboxClient):
    # Host directories to bind-mount into the container, set by the docker
    # backend before ``create()``. Each item is ``{source, target, read_only}``.
    strix_bind_mounts: list[dict[str, Any]] | None = None
    recon_scan_id: str
    recon_engagement_id: str
    recon_heartbeat_path: str
    # Contained-egress mode (P0-2): when True, the agent container joins recon_network (internal
    # only) and gets no host-gateway route. Set per-instance by the contained docker backend.
    # Both modes drop every capability.
    recon_contained: bool = False
    recon_network: str = ""
    recon_gateway_container: Any | None = None
    recon_internal_network: Any | None = None
    recon_gateway_ca_volume: Any | None = None
    recon_gateway_stage_volume: Any | None = None
    # The managed Chromium policy for the engagement's scope (browser_scope.policy_json).
    recon_browser_policy: str = ""
    recon_proof: ProofBrowser | None = None

    def _lifecycle_labels(self) -> dict[str, str]:
        """Labels that let an INDEPENDENT reaper find and tear down a container orphaned by an
        engine crash or a wedged workflow. recon.ttl_deadline is a HARD ceiling on the container's
        life, independent of any workflow; recon.scan_id lets a targeted reap / credential purge
        find the engagement."""
        now = int(time.time())
        engagement_id = getattr(self, "recon_engagement_id", "")
        return {
            "recon.sandbox": "true",
            "recon.scan_id": str(getattr(self, "recon_scan_id", "") or ""),
            **({"recon.engagement_id": str(engagement_id)} if engagement_id else {}),
            "recon.created_at": str(now),
            "recon.ttl_deadline": str(now + _sandbox_ttl_sec()),
            # Host path to the run's heartbeat file. The reaper keeps any container whose heartbeat
            # is fresh and reaps promptly once it goes stale. Empty => the reaper falls back to the
            # ttl_deadline hard ceiling.
            "recon.heartbeat_path": str(getattr(self, "recon_heartbeat_path", "") or ""),
        }

    async def _create_container(  # noqa: PLR0912, PLR0915
        self,
        image: str,
        *,
        manifest: Manifest | None = None,
        exposed_ports: tuple[int, ...] = (),
        session_id: uuid.UUID | None = None,
    ) -> Container:
        # ----- BEGIN VERBATIM COPY of DockerSandboxClient._create_container -----
        # SDK ref: src/agents/sandbox/sandboxes/docker.py:1434-1477 (v0.14.6).
        if not self.image_exists(image):
            # Delta from the SDK body: a name with no registry is a local build, so a pull would
            # only fetch an unrelated image that could carry the label without being Recon's.
            if is_local_only_image(image):
                raise RuntimeError(
                    f"sandbox image {image!r} is not built on this Docker host; build it with "
                    "Recon's engine/build-sandbox-image.sh"
                )
            repo, tag = parse_repository_tag(image)
            self.docker_client.images.pull(repo, tag=tag or None, all_tags=False)

        assert self.image_exists(image)
        image_id = _require_unprivileged_image(self.docker_client, image)
        environment: dict[str, str] | None = None
        if manifest:
            environment = await manifest.environment.resolve()
        # Delta from the SDK body: drop ``entrypoint`` override and
        # supply ``tail -f /dev/null`` as ``command`` so the image's
        # ENTRYPOINT (``docker-entrypoint.sh``) runs setup, then ``exec
        # "$@"`` becomes ``exec tail -f /dev/null`` for the keep-alive.
        # Without this, caido-cli + the in-container CA trust never get
        # initialized.
        create_kwargs: dict[str, Any] = {
            "image": image_id,
            "detach": True,
            "command": ["tail", "-f", "/dev/null"],
            "environment": environment,
        }
        if manifest is not None:
            docker_mounts = _build_docker_volume_mounts(
                manifest,
                session_id=session_id,
            )
            if docker_mounts:
                create_kwargs["mounts"] = docker_mounts
            # Delta from the SDK body: an in-container FUSE or NFS/S3 mount needs SYS_ADMIN and
            # an unconfined AppArmor profile, a container-escape primitive the hardened sandbox
            # never grants. Refuse the manifest instead of silently starting it without the mount.
            if _manifest_requires_fuse(manifest) or _manifest_requires_sys_admin(manifest):
                raise RuntimeError(
                    "sandbox manifest needs an in-container FUSE or SYS_ADMIN mount, "
                    "which the hardened sandbox does not grant"
                )
        if exposed_ports:
            create_kwargs["ports"] = {
                _docker_port_key(port): ("127.0.0.1", None) for port in exposed_ports
            }
        # ----- END VERBATIM COPY -----

        contained = bool(getattr(self, "recon_contained", False))
        if contained:
            # CONTAINED egress mode (P0-2, docs/SPEC-sandbox-containment.md). The agent joins an
            # INTERNAL-only Docker network whose only reachable peer is the egress-gateway
            # container; it has no egress NIC of its own. Drop the network and escape capability
            # vectors (NET_ADMIN reconfigures routes, NET_RAW crafts packets that ignore the
            # proxy, SYS_ADMIN is an escape primitive) along with every other capability below.
            if getattr(self, "recon_network", ""):
                create_kwargs["network"] = self.recon_network
            # No host.docker.internal: the agent gets no route to the host.
            # The operator network and device overrides would both widen the
            # boundary, so the contained path never honours them.
            for env_name in (_SANDBOX_NETWORK_ENV, _SANDBOX_DEVICES_ENV):
                if os.environ.get(env_name, "").strip():
                    logger.warning("%s is ignored for a contained sandbox", env_name)
        else:
            extra_hosts = create_kwargs.setdefault("extra_hosts", {})
            extra_hosts["host.docker.internal"] = "host-gateway"

            _apply_sandbox_network(create_kwargs)
            _apply_sandbox_devices(create_kwargs)

        _apply_privilege_limits(create_kwargs)
        _apply_browser_sandbox(create_kwargs, self.docker_client)
        _apply_resource_limits(create_kwargs)
        _apply_log_limits(create_kwargs)
        _apply_run_labels(create_kwargs)

        # Local source trees, sorted shallowest-first so a nested spec lands on
        # top of the tree it covers. Read-only unless the spec says otherwise.
        bind_mounts = self.strix_bind_mounts or ()
        if bind_mounts:
            mounts = create_kwargs.setdefault("mounts", [])
            for spec in sorted(bind_mounts, key=lambda s: str(s["target"]).count("/")):
                mounts.append(
                    DockerSDKMount(
                        target=spec["target"],
                        source=spec["source"],
                        type="bind",
                        read_only=spec.get("read_only", True),
                    )
                )

        if contained:
            ca_volume = getattr(self, "recon_gateway_ca_volume", None)
            ca_name = getattr(ca_volume, "name", "") if ca_volume is not None else ""
            if not ca_name:
                raise RuntimeError("contained sandbox requires the per-run gateway CA volume")
            create_kwargs.setdefault("mounts", []).append(_ca_mount(ca_name))

        labels = create_kwargs.setdefault("labels", {})
        if isinstance(labels, dict):
            labels.update(self._lifecycle_labels())
            if contained:
                labels.update({"recon.owner": "contained-egress", "recon.role": "agent"})

        logger.debug(
            "Creating sandbox container: image=%s cap_add=%s cap_drop=%s network=%s "
            "exposed_ports=%s",
            image,
            create_kwargs.get("cap_add"),
            create_kwargs.get("cap_drop"),
            create_kwargs.get("network"),
            list(exposed_ports),
        )
        container = self.docker_client.containers.create(**create_kwargs)
        try:
            _require_browser_wrapper(container)
        except Exception:
            with contextlib.suppress(Exception):
                container.remove(force=True)
            raise
        if contained:
            try:
                _install_gateway_trust(container, self.recon_gateway_container)
                _install_browser_policy(container, self.recon_browser_policy)
            except Exception:
                with contextlib.suppress(Exception):
                    container.remove(force=True)
                raise
        logger.info(
            "Sandbox container created: id=%s image=%s",
            container.short_id if hasattr(container, "short_id") else "?",
            image,
        )
        return container

    def start_proof_browser(self) -> None:
        """Start the proof browser's container and wait until it is ready, or remove it again."""
        proof = self.recon_proof
        ca_volume = self.recon_gateway_ca_volume
        if proof is None or ca_volume is None:
            raise RuntimeError("this session has no proof browser")
        create_kwargs: dict[str, Any] = {
            "image": _require_unprivileged_image(self.docker_client, proof.image),
            "detach": True,
            "command": ["tail", "-f", "/dev/null"],
            "environment": dict(proof.environment),
            "network": proof.network.name,
            "mounts": [_ca_mount(ca_volume.name)],
            "labels": {
                **self._lifecycle_labels(),
                "recon.owner": "contained-egress",
                "recon.role": "proof",
            },
        }
        _apply_privilege_limits(create_kwargs)
        _apply_browser_sandbox(create_kwargs, self.docker_client)
        _apply_resource_limits(create_kwargs)
        _apply_log_limits(create_kwargs)
        _apply_run_labels(create_kwargs)
        container = self.docker_client.containers.create(**create_kwargs)
        # Known from here on: a run cancelled while this waits still removes it at teardown.
        proof.container = container
        try:
            _require_browser_wrapper(container)
            _install_gateway_trust(container, self.recon_gateway_container)
            _install_browser_policy(container, proof.policy)
            container.start()
            if not wait_container_ready(container):
                raise RuntimeError(  # noqa: TRY301  # The enclosing guard removes the container.
                    "the proof browser did not publish its readiness marker"
                )
            proof.ready = proof.unread = True
        except BaseException:
            with contextlib.suppress(Exception):
                container.remove(force=True)
                proof.container = None
            raise

    async def exec_proof_browser(
        self, session: SandboxSession, *command: str, timeout: float
    ) -> ExecResult:
        """Run a host-built command in the proof browser's container, in a login shell as the
        agent's commands run. A command that runs out of time goes on in there, so its caller
        replaces the container."""
        del session  # one client holds one session; the Kubernetes client is asked the same way
        proof = self.recon_proof
        if proof is None or proof.container is None or not proof.ready:
            raise RuntimeError("this session has no proof browser")
        code, output = None, None
        # A container removed under a running command ends it with no exit code, or as not found.
        with contextlib.suppress(docker_errors.NotFound):
            code, output = await asyncio.wait_for(
                asyncio.to_thread(
                    proof.container.exec_run,
                    ["sh", "-lc", shlex.join(command)],
                    demux=True,
                    stdin=False,
                ),
                timeout,
            )
        stdout, stderr = output if isinstance(output, tuple) else (output, b"")
        return ExecResult(
            stdout=stdout or b"", stderr=stderr or b"", exit_code=137 if code is None else code
        )

    async def _end_proof_browser(self, container: Any) -> bool:
        """End the browser and all it left running, its refusal listener too: that one writes each
        refusal down before it answers it."""
        ended = False
        try:
            ended = await asyncio.wait_for(asyncio.to_thread(_end_all, container), timeout=5)
        except Exception as exc:  # noqa: BLE001 - its record is still worth reading
            logger.warning("ending the replaced proof browser failed: %s", type(exc).__name__)
        if not ended:
            logger.warning("the replaced proof browser's last refusals may be missing")
        return ended

    async def replace_proof_browser(self, session: SandboxSession) -> None:
        """A new proof browser in place of one whose render crashed or ran out of time.

        A target that broke out could otherwise wait there for the next render. The old container is
        gone before the new one starts, and a failure raises, so the caller renders in neither. The
        caller waits for one to end before it asks for another or for the teardown, also when it is
        cancelled itself: two at once would leave a container that nobody knows of.
        """
        del session  # one client holds one session; the Kubernetes client is asked the same way
        proof = self.recon_proof
        if proof is None:
            raise RuntimeError("this session has no proof browser to replace")
        proof.ready = False
        old, earlier = proof.container, proof.replaced_refusals
        # Read once: a replacement asked for again after a failed one has this record already.
        if proof.unread:
            proof.unread = False
            # A count taken meanwhile lacks this record, so the mark goes last.
            proof.replaced_refusals += b'{"incomplete": true}\n'
            try:
                ended = await self._end_proof_browser(old)
                record = await asyncio.wait_for(asyncio.to_thread(_refusal_record, old), timeout=5)
                proof.replaced_refusals = (earlier if ended else proof.replaced_refusals) + record
            except asyncio.CancelledError:
                proof.unread, proof.replaced_refusals = True, earlier
                raise
            except Exception as exc:  # noqa: BLE001 - the old browser still has to go
                logger.warning(
                    "the replaced proof browser's refusals are lost: %s", type(exc).__name__
                )
        if old is not None:
            with contextlib.suppress(docker_errors.NotFound):
                await asyncio.to_thread(old.remove, force=True)
        await asyncio.to_thread(self.start_proof_browser)

    async def create(self, **kwargs: Any) -> SandboxSession:
        session = await super().create(**kwargs)
        network = None if getattr(self, "recon_contained", False) else _sandbox_network()
        inner = session._inner
        if network and isinstance(inner, DockerSandboxSession):
            inner.__class__ = StrixDockerSandboxSession
            cast("StrixDockerSandboxSession", inner).sandbox_network = network
        return session

    async def browser_refusals(self, session: SandboxSession) -> bytes:
        """What the refusal listeners of the agent's and the proof browser recorded, b"" for none.

        The agent can write its own file too, so a record shows at most an attempt, never a reach,
        and the read is bounded in size and time. Only a record file that is not there reads as
        none: a read that failed or timed out, or a path that is not a regular file, raises, so the
        teardown tries again and the run says its count may be short.
        """
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
        if not container_id:
            return b""
        proof, failed = self.recon_proof, None
        try:
            container = await asyncio.to_thread(self.docker_client.containers.get, container_id)
            records = await asyncio.to_thread(_refusal_record, container)
        except Exception as exc:
            if proof is None:
                raise
            # What the proof browsers recorded is not lost with this read.
            logger.warning("agent browser refusals not read: %s", type(exc).__name__)
            records, failed = b'{"pod_read_incomplete": true}\n', exc
        if proof is None:
            return records
        records = proof.replaced_refusals + records
        if proof.container is not None and proof.unread:
            try:
                return records + await asyncio.to_thread(_refusal_record, proof.container)
            except Exception as exc:  # noqa: BLE001 - what was read is kept, and marked short
                logger.warning("proof browser refusals not read: %s", type(exc).__name__)
                records += b'{"pod_read_incomplete": true}\n'
        if failed is not None and not proof.replaced_refusals:
            raise failed
        return records

    def gateway_capture_client(self) -> Any:
        """Reuse the shared :class:`GatewayCaptureClient` for the contained docker gateway.

        The Docker path reuses the capture-reading client the Kubernetes path uses; only the
        transport differs: a ``docker exec`` into this session's gateway container instead of a
        Kubernetes API-server exec into the gateway pod. The exec'd retrieval script reads the
        capability token from the gateway container's own env, so no secret crosses an argv.
        Returns None when no gateway container is paired with this client.
        """
        gateway = getattr(self, "recon_gateway_container", None)
        if gateway is None:
            return None
        # The client lives with the Recon wrapper's Kubernetes backend, which
        # shares it; this path only runs inside the Recon engine.
        from recon_engine.backends.gateway_capture_client import (  # noqa: PLC0415
            GatewayCaptureClient,
        )

        async def _exec(
            *,
            pod_name: str,
            container_name: str,
            command: Any,
            timeout: float | None = None,
            stdin_data: bytes | None = None,
        ) -> ExecResult:
            # pod_name / container_name are ignored: we hold the gateway Container handle.
            del pod_name, container_name
            # The retrieval script is argv+env only. docker-py's non-stream exec_run cannot take
            # stdin, so fail loudly rather than silently drop it.
            if stdin_data is not None:
                raise NotImplementedError(
                    "docker gateway_capture_client._exec does not support stdin_data; the capture "
                    "retrieval script is argv+env only"
                )
            try:
                # demux keeps stderr out of the JSON body. exec_run blocks and has no native
                # timeout, so honour the caller's timeout around a worker thread.
                coro = asyncio.to_thread(gateway.exec_run, command, demux=True, stdin=False)
                exit_code, output = await asyncio.wait_for(coro, timeout=timeout)
            except TimeoutError as exc:
                raise TimeoutError(f"docker exec timed out after {timeout}s") from exc
            except Exception as exc:  # noqa: BLE001 - degrade (no evidence), never crash a finding
                return ExecResult(
                    stdout=b"", stderr=str(exc).encode("utf-8", "replace"), exit_code=1
                )
            if isinstance(output, tuple):
                out_bytes, err_bytes = output
            else:
                out_bytes, err_bytes = output, b""
            out_bytes = out_bytes or b""
            err_bytes = err_bytes or b""
            if isinstance(out_bytes, str):
                out_bytes = out_bytes.encode("utf-8", "replace")
            if isinstance(err_bytes, str):
                err_bytes = err_bytes.encode("utf-8", "replace")
            # Same shape as the Kubernetes exec, so GatewayCaptureClient is transport-agnostic.
            return ExecResult(stdout=bytes(out_bytes), stderr=bytes(err_bytes), exit_code=exit_code)

        gateway_pod = getattr(gateway, "name", "") or "recon-egress"
        capture = GatewayCaptureClient(_exec, gateway_pod=gateway_pod)
        # Only the host holds this client, so what drives the proof browser goes with it.
        capture.proof_browser = self if self.recon_proof is not None else None
        return capture

    async def delete(self, session: SandboxSession) -> SandboxSession:
        container_id = getattr(getattr(session._inner, "state", None), "container_id", None)
        if container_id:
            # Best-effort kill: NotFound/APIError cover a gone or unhappy
            # container. RequestException covers a torn-down daemon socket —
            # containers.get() -> inspect_container raises requests'
            # ConnectionError, which is a sibling of docker.errors.APIError
            # under requests.RequestException (not a subclass), so it escapes
            # an APIError-only suppress and surfaces a full traceback even
            # though this teardown is meant to be best-effort.
            with contextlib.suppress(
                docker_errors.NotFound, docker_errors.APIError, RequestException
            ):
                self.docker_client.containers.get(container_id).kill()
        proof = self.recon_proof
        if proof is not None and proof.container is not None:
            with contextlib.suppress(Exception):
                proof.container.remove(force=True)
        try:
            return await super().delete(session)
        finally:
            gateway = getattr(self, "recon_gateway_container", None)
            if gateway is not None:
                with contextlib.suppress(Exception):
                    gateway.remove(force=True)
            ca_volume = getattr(self, "recon_gateway_ca_volume", None)
            if ca_volume is not None:
                with contextlib.suppress(Exception):
                    ca_volume.remove(force=True)
            stage_volume = getattr(self, "recon_gateway_stage_volume", None)
            if stage_volume is not None:
                with contextlib.suppress(Exception):
                    stage_volume.remove(force=True)
            for network in (
                getattr(self, "recon_internal_network", None),
                proof.network if proof is not None else None,
            ):
                if network is not None:
                    with contextlib.suppress(Exception):
                        network.remove()


# The Recon wrapper and its tests use this name.
ReconDockerSandboxClient = StrixDockerSandboxClient
