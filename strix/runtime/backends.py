# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Sandbox backend registry — selected via RECON_RUNTIME_BACKEND (default: docker)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import ssl
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from pathlib import Path
from stat import S_IMODE, S_ISREG
from typing import TYPE_CHECKING, Any, NoReturn, Self
from urllib.parse import urlsplit

from strix.runtime import (
    browser_scope,
    gateway_hosts,
    gateway_staging,
    host_isolation,
    report_network,
)


if TYPE_CHECKING:
    from agents.sandbox.manifest import Manifest


logger = logging.getLogger(__name__)


SandboxBackend = Callable[..., Awaitable[tuple[Any, Any]]]


async def _docker_backend(
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
    scan_id: str = "",
    heartbeat_path: str = "",
    gateway_spec_path: str = "",  # noqa: ARG001  # Backends share this keyword.
    gateway_spec_json: str = "",  # noqa: ARG001  # Backends share this keyword.
    gateway_target_ports: tuple[int, ...] = (),  # noqa: ARG001  # Backends share this keyword.
    engagement_id: str = "",
) -> tuple[Any, Any]:
    """Bring up a session backed by the local Docker daemon.

    Uses :class:`StrixDockerSandboxClient` to drop every capability, set
    no-new-privileges and add ``host.docker.internal`` host-gateway, on the same
    endpoint the startup check resolved (``DOCKER_HOST``, docker context,
    default socket). Imports ``docker`` lazily so deployments that target
    a non-Docker backend don't need the docker-py library installed.

    ``session.start()`` is what materializes the manifest entries
    (LocalDir copies and manifest-declared volume/FUSE mounts) into the
    running container — the SDK's ``client.create()`` only builds the inner
    session object without applying the manifest. ``async with session:``
    would call it too, but Recon manages session lifetime explicitly via
    ``client.delete()`` so we trigger ``start()`` ourselves.

    ``bind_mounts`` are host directories (e.g. large repos passed via
    ``--mount``) bind-mounted read-only; unlike manifest entries they are
    applied by Docker at container-create time, not by ``start()``.
    """
    from agents.sandbox.sandboxes.docker import DockerSandboxClientOptions

    from strix.runtime.docker_client import StrixDockerSandboxClient
    from strix.runtime.docker_connection import connect_docker

    client = StrixDockerSandboxClient(connect_docker())
    client.strix_bind_mounts = bind_mounts or []
    client.recon_engagement_id = engagement_id
    client.recon_scan_id = (
        scan_id  # stamped onto the container's recon.scan_id label for the reaper
    )
    client.recon_heartbeat_path = heartbeat_path  # recon.heartbeat_path label (liveness signal)
    options = DockerSandboxClientOptions(image=image, exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    await session.start()
    return client, session


_REPORTER_TOKEN_MOUNT = "/etc/recon/target-health-token"  # noqa: S105  (a path, not a secret)
_REPORTER_TOKEN_MIN_BYTES = 32


_GATEWAY_PROXY_PORT = 8888
# The gateway's listener that alone takes a proof browser's signed actions (Recon's
# capture_receipt.PROOF_PORT), and the gateway's name on the network it shares with that browser.
_PROOF_PORT = 8911
_PROOF_GATEWAY = "recon-proof-gateway"
_PROOF_LISTENER_REPORT = "/ca/recon-proof-listener"
# How long a cancelled start is waited for: longer than a container gets to turn ready.
_CANCELLED_WAIT_S = 150.0


def _spec_changed() -> NoReturn:
    raise RuntimeError("the engagement spec changed while the sandbox was starting")


def _gateway_name(scan_id: str) -> str:
    """Deterministic gateway container name so the agent's proxy env can point at it by name on the
    internal network BEFORE it is up (docker resolves the name once both join the network)."""
    return "recon-egress-" + (scan_id or "default")


# One DNS label is 1-63 letters, digits or inner hyphens; labels are joined by single dots.
_REPORTER_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_REPORTER_HOST_RE = re.compile(rf"{_REPORTER_LABEL}(?:\.{_REPORTER_LABEL})*")
_REPORTER_IPV6_RE = re.compile(r"[0-9A-Fa-f:.]+")
_REPORTER_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~-]+)*/?")


_AUTHORITY_TOKEN_RE = re.compile(rb"[A-Za-z0-9._~+/=-]{1,4096}")
_CERTIFICATE_BYTES = 65536


def _read_authority_token(path: str) -> bytes:
    """Read the control-plane authority token once and return its validated bytes.

    The file is opened without following a link and judged through its descriptor (a regular file
    the worker owns, closed to group and other), so what is checked is what is read. The token must
    be one bearer value of printable ASCII: it goes into an Authorization header. The bytes, not the
    path, are what gets staged.
    """
    # O_NONBLOCK so a named pipe with no writer is refused by the type check, not waited on.
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"authority_token_path is not accessible: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not S_ISREG(info.st_mode):
            raise ValueError("authority_token_path is not a regular file")
        if info.st_uid != os.geteuid():
            raise ValueError("authority_token_path is not owned by the worker user")
        if S_IMODE(info.st_mode) & 0o077:
            raise ValueError("authority_token_path must not be accessible by group or other")
        raw = os.read(fd, 4098)
        # Anything past the first read is more than a token, however much of it is whitespace.
        if len(raw) > 4097 or os.read(fd, 1):
            raise ValueError(
                "authority_token_path must hold one token of at most 4096 ASCII token characters"
            )
    finally:
        os.close(fd)
    token = raw.strip()
    if not token:
        raise ValueError("authority_token_path is empty")
    if not _AUTHORITY_TOKEN_RE.fullmatch(token):
        raise ValueError(
            "authority_token_path must hold one token of at most 4096 ASCII token characters"
        )
    return token


def _read_authority_certificate(path: str) -> bytes:
    """Read the certificate the gateway checks the control plane against, and return its bytes.

    It is public, so others may read it. Whoever can write it decides whom the gateway trusts, so
    only the worker may. A file that holds a private key as well is refused: it would be staged too.
    """
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"authority_ca_path is not accessible: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError("authority_ca_path must be a regular file the worker user owns")
        if S_IMODE(info.st_mode) & 0o022:
            raise ValueError("authority_ca_path must not be writable by group or other")
        raw = os.read(fd, _CERTIFICATE_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > _CERTIFICATE_BYTES or b"PRIVATE KEY" in raw:
        raise ValueError("authority_ca_path must hold certificates only, at most 64 KiB")
    try:
        roots = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        roots.load_verify_locations(cadata=raw.decode("ascii"))
        usable = bool(roots.get_ca_certs())
    except (ssl.SSLError, UnicodeDecodeError, ValueError):
        usable = False
    if not usable:
        raise ValueError("authority_ca_path holds no certificate that can vouch for a server")
    return raw


def _canonical_reporter_url(raw: str) -> str:
    """Return the reporter base URL rebuilt from scheme, host, port and path only.

    A strict allowlist, not a denylist: the URL is parsed, rebuilt from those four parts, and
    refused unless the raw string equals the rebuilt one. Anything the parser tolerates but the
    rebuild drops (query, fragment, credentials, whitespace, odd ports, mixed case) fails the
    comparison, so the gateway receives exactly the string that was validated.
    """
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        port = parts.port
    except ValueError as exc:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_URL {raw!r} is not a valid URL: {exc}"
        ) from exc
    bad = (
        parts.scheme not in ("http", "https")
        or not host
        or (port is not None and not 1 <= port <= 65535)
        or not _REPORTER_PATH_RE.fullmatch(parts.path)
    )
    if not bad:
        ipv6 = ":" in host
        host_ok = _REPORTER_IPV6_RE if ipv6 else _REPORTER_HOST_RE
        bad = len(host) > 253 or not host_ok.fullmatch(host)
    if bad:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_URL {raw!r} must be http(s)://host[:port][/path] "
            "using letters, digits, '.', '-' and '/'"
        )
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    rebuilt = f"{parts.scheme}://{netloc}{parts.path}"
    if raw != rebuilt:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_URL {raw!r} is not in canonical form; write it as "
            f"{rebuilt!r}"
        )
    return rebuilt


def _reporter_settings() -> tuple[str, Path]:
    """Validate the control-plane escalation reporter the contained gateway must carry.

    Without both settings an RoE trip would block the target but never stop the engagement, so
    the engagement refuses to start. There is no opt-out.
    """
    url = os.environ.get("RECON_TARGET_HEALTH_REPORTER_URL", "")
    token_path = os.environ.get("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", "").strip()
    missing = [
        name
        for name, value in (
            ("RECON_TARGET_HEALTH_REPORTER_URL", url),
            ("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", token_path),
        )
        if not value.strip()
    ]
    if missing:
        raise ValueError(
            "contained docker backend requires the control-plane escalation reporter; "
            f"missing {', '.join(missing)}"
        )
    url = _canonical_reporter_url(url)
    token_file = Path(token_path)
    try:
        token_stat = token_file.stat()
    except OSError as exc:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE {token_path!r} is not a readable file: {exc}"
        ) from exc
    if not S_ISREG(token_stat.st_mode):
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE {token_path!r} is not a regular file"
        )
    # Same rule as the signed spec: this is a bearer credential that can stop engagements.
    if token_stat.st_uid != os.geteuid() or S_IMODE(token_stat.st_mode) & 0o077:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE {token_path!r} must be owned by the worker "
            "user and not accessible by group or other"
        )
    try:
        # Raw bytes, so CRLF is not translated. Exactly one trailing LF is dropped, as `$(cat file)`
        # does for the control plane's copy; a CR or any other whitespace is rejected below.
        token = token_file.read_bytes().decode("utf-8").removesuffix("\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE {token_path!r} is not a readable file: {exc}"
        ) from exc
    # The control plane rejects gateway credentials under 32 bytes, so a shorter token would
    # only fail after a trip, when the emergency stop can no longer be delivered.
    if not (token.isascii() and token.isprintable() and " " not in token):
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE {token_path!r} must hold one line of "
            "printable ASCII with no spaces (it is sent as an Authorization header)"
        )
    if len(token.encode()) < _REPORTER_TOKEN_MIN_BYTES:
        raise ValueError(
            f"RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE {token_path!r} holds fewer than "
            f"{_REPORTER_TOKEN_MIN_BYTES} bytes"
        )
    return url, token_file.resolve()


def _owned_by(labels: dict[str, str] | None, expected: dict[str, str]) -> bool:
    """True only when every expected label is present with exactly the expected value."""
    labels = labels or {}
    return all(k in labels and labels[k] == v for k, v in expected.items())


_HEARTBEAT_STALE_DEFAULT_SEC = 900
# 4x the engine's 30s write interval, as in the control-plane reaper.
_HEARTBEAT_STALE_FLOOR_SEC = 120


def _heartbeat_stale_sec() -> int:
    raw = (os.environ.get("RECON_HEARTBEAT_STALE_SEC") or "").strip()
    value = int(raw) if raw.isdigit() else _HEARTBEAT_STALE_DEFAULT_SEC
    return max(value, _HEARTBEAT_STALE_FLOOR_SEC)


def _owner_is_dead(container: Any, now: float) -> bool:
    """True only on positive evidence the engine behind this container is gone.

    A passed ``recon.ttl_deadline`` is the hard ceiling and wins over any heartbeat: a run that
    keeps beating past it is not a healthy engagement. Before it, a readable stale heartbeat
    proves the owner is gone and a fresh one proves it is live. Everything else (no deadline, no
    readable heartbeat, bad value) is uncertain and counts as alive.
    """
    labels = container.labels or {}
    try:
        if now > int(labels.get("recon.ttl_deadline", "")):
            return True
    except ValueError:
        pass
    return _heartbeat_is_stale(labels, now) is True


def _heartbeat_is_stale(labels: dict[str, str], now: float) -> bool | None:
    """Whether the heartbeat file ``labels`` name is stale, or None when there is none to read."""
    path = labels.get("recon.heartbeat_path") or ""
    if not path:
        return None
    try:
        return now - Path(path).stat().st_mtime > _heartbeat_stale_sec()
    except OSError:
        return None


def _created_before(attrs: dict[str, Any], key: str, now: float, window: int) -> bool:
    """True when Docker's creation time in ``attrs[key]`` is older than ``window`` seconds.

    A missing or unparseable time is not old: the resource may belong to a setup still in progress.
    """
    raw = str(attrs.get(key) or "")
    # Docker prints nanoseconds; datetime takes at most microseconds.
    raw = re.sub(r"(\.\d{6})\d+", r"\1", raw)
    try:
        created = datetime.fromisoformat(raw)
    except ValueError:
        return False
    if created.tzinfo is None:
        return False
    return now - created.timestamp() > window


def _owners_gone(containers: list[Any], nets: list[Any], volumes: list[Any]) -> bool:
    now = time.time()
    # A staging helper that names no engine heartbeat says nothing beside an owner that does. Alone
    # it may be a bring-up still running (one started before helpers carried the path), so it then
    # counts as an owner until its TTL deadline.
    containers = [
        c
        for c in containers
        if (c.labels or {}).get("recon.role") != gateway_staging.HELPER_ROLE
        or (c.labels or {}).get("recon.heartbeat_path")
    ] or containers
    if containers:
        return all(_owner_is_dead(c, now) for c in containers)
    # No owner container yet: a retry overlapping the first worker between creating the network and
    # starting the gateway would look orphaned. Only a boundary older than the staleness window, by
    # Docker's own creation time, is. A bring-up blocked for longer than that window is still
    # alive while the heartbeat its network names stays fresh.
    if any(_heartbeat_is_stale(net.attrs.get("Labels") or {}, now) is False for net in nets):
        return False
    window = _heartbeat_stale_sec()
    return all(
        _created_before(res.attrs, key, now, window)
        for res, key in [*((n, "Created") for n in nets), *((v, "CreatedAt") for v in volumes)]
    )


def _reap_orphaned_boundary(
    dc: Any,
    *,
    scan_id: str,
    engagement_id: str,
    net_name: str,
    gw_name: str,
    proof_net_name: str = "",
) -> None:
    """Remove the sandbox boundary a crashed worker left behind for THIS engagement.

    A leftover is never reused: labels cannot prove the gateway's image, mounts, capabilities or
    peers, so it is removed and the caller builds a fresh one. Ownership is the exact
    ``recon.scan_id`` AND ``recon.engagement_id`` pair (never a name prefix). A resource of
    another engagement, or one missing or mismatching either label, is left alone and the
    retry fails with a clear error. Without both ids nothing can be proven, so nothing is
    removed and a name collision fails the same way.
    """
    import docker

    owner = {
        "recon.sandbox": "true",
        "recon.scan_id": scan_id,
        "recon.engagement_id": engagement_id,
        "recon.owner": "contained-egress",
    }
    can_reap = bool(scan_id and engagement_id)

    # Docker's name filter is a substring match, so resolve exact names client-side.
    nets = []
    for name in filter(None, (net_name, proof_net_name)):
        networks = [n for n in dc.networks.list(names=[name]) if n.name == name]
        if len(networks) > 1:
            # Docker allows duplicate names. Which one belongs to a live attempt cannot be told from
            # here, and removing the first would leave the retry failing on the rest: touch nothing.
            logger.warning(
                "Not reaping scan %s: %d networks are named %r", scan_id, len(networks), name
            )
            raise RuntimeError(
                f"{len(networks)} networks are named {name!r}; refusing to touch any of them. "
                "Remove the extras by hand"
            )
        nets += networks
    # CA volumes are named per attempt, so they are found by this engagement's exact labels.
    volumes = []
    if can_reap:
        volumes = [
            v
            for v in dc.volumes.list(filters={"label": [f"{k}={val}" for k, val in owner.items()]})
            if _owned_by(v.attrs.get("Labels"), {**owner, "recon.role": "gateway-ca-volume"})
        ]

    foreign = [
        f"network {net.name!r}"
        for net in nets
        if not (can_reap and _owned_by(net.attrs.get("Labels"), owner))
    ]
    containers = []
    if can_reap:
        containers = [
            c
            for c in dc.containers.list(
                all=True, filters={"label": [f"{k}={v}" for k, v in owner.items()]}
            )
            if _owned_by(c.labels, owner)
        ]
    owned_ids = {c.id for c in containers}
    if any(
        c.name == gw_name and c.id not in owned_ids
        for c in dc.containers.list(all=True, filters={"name": [gw_name]})
    ):
        foreign.append(f"container {gw_name!r}")
    if foreign:
        raise RuntimeError(
            f"{', '.join(foreign)} already exist without this engagement's exact "
            f"recon.scan_id={scan_id!r} / recon.engagement_id={engagement_id!r} labels; "
            "refusing to touch them. Remove them by hand or retry under a new scan id"
        )

    owners_gone = _owners_gone(containers, nets, volumes)
    if not owners_gone:
        logger.warning(
            "Not reaping scan %s: an owning container has a fresh heartbeat or its liveness "
            "cannot be verified",
            scan_id,
        )
        raise RuntimeError(
            f"the sandbox boundary for scan {scan_id!r} still has a live or unverifiable owner "
            "(fresh heartbeat, or no readable heartbeat before its TTL deadline); not reaping. "
            "Retry once the heartbeat has been stale for "
            f"{_heartbeat_stale_sec()}s"
        )
    # The old worker's own teardown may have removed any of these since the lookup: that is the
    # outcome wanted, not a failure.
    for c in containers:
        logger.warning("Reaping orphaned sandbox container %s for scan %s", c.name, scan_id)
        with contextlib.suppress(docker.errors.NotFound):
            c.remove(force=True)
    for v in volumes:
        logger.warning("Reaping orphaned CA volume %s for scan %s", v.name, scan_id)
        with contextlib.suppress(docker.errors.NotFound):
            v.remove(force=True)
    for net in nets:
        logger.warning("Reaping orphaned sandbox network %s for scan %s", net.name, scan_id)
        try:
            net.remove()
        except docker.errors.NotFound:
            pass
        except docker.errors.APIError as exc:
            raise RuntimeError(
                f"orphaned network {net.name!r} could not be removed (a container without this "
                f"engagement's labels may still be attached): {exc}"
            ) from exc


# An isolated benchmark target's host is 32 hex digits, so its name says nothing about the target.
# The second form is the one Recon's released control plane still gives; it goes once that changes.
_BENCHMARK_TARGET_HOST = re.compile(
    r"[0-9a-f]{32}\.target\.test|xben-[0-9]{3}-24-[a-z0-9]{8,32}\.xbow\.test"
)


# A Docker network name, as the daemon accepts it.
_NETWORK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _benchmark_targets_network(spec_path: str, engagement_id: str) -> str:
    """The network this run's target is on, or "" when the spec names none. The host that made the
    network gives its name in the spec; without one, it is the name every host used before."""
    with Path(spec_path).open(encoding="utf-8") as spec_file:
        spec = json.load(spec_file)
    target = spec.get("benchmark_target_host")
    scope = spec.get("scope") or {}
    if "targets_network" in spec:
        name = spec["targets_network"]
        if (
            not isinstance(name, str)
            or not _NETWORK_NAME.fullmatch(name)
            or not isinstance(target, str)
            or target not in (scope.get("allow_hosts") or [])
            or not engagement_id
            or spec.get("engagement_id") != engagement_id
        ):
            raise ValueError("invalid targets network, target or engagement identity")
        return name
    if target is None:
        return ""
    if (
        not isinstance(target, str)
        or not engagement_id
        or spec.get("engagement_id") != engagement_id
        or target not in (scope.get("allow_hosts") or [])
        or not _BENCHMARK_TARGET_HOST.fullmatch(target)
    ):
        raise ValueError("invalid benchmark target or engagement identity")
    return "recon-bench-" + hashlib.sha256(engagement_id.encode()).hexdigest()[:32]


def _require_own_targets_network(attrs: dict[str, Any], name: str, engagement_id: str) -> None:
    """Fail unless this is the network the host named, made for this engagement's targets.

    The daemon also answers to the start of a network's id, and another run's networks are just as
    isolated. The sandbox's own networks carry a scan id; a targets network does not.
    """
    labels = attrs.get("Labels") or {}
    if (
        attrs.get("Name") != name
        or not engagement_id
        or labels.get("recon.engagement_id") != engagement_id
        or labels.get("recon.scan_id")
    ):
        raise RuntimeError(
            f"targets network {name!r} is not labelled as this engagement's; refusing to join it"
        )


def _create_internal_network(
    dc: Any, name: str, labels: dict[str, str], heartbeat_path: str | None
) -> Any:
    """An empty network of this run's own with no route to the host or out, or a refusal."""
    import docker

    try:
        net = dc.networks.create(
            name,
            driver="bridge",
            internal=True,
            options=host_isolation.isolated_options(),
            check_duplicate=True,
            labels={**labels, "recon.heartbeat_path": heartbeat_path or ""},
        )
    except docker.errors.APIError as exc:
        raise RuntimeError(f"contained network {name!r} could not be created: {exc}") from exc
    try:
        net.reload()
        host_isolation.require_isolated_network(net.attrs, name)
        if (
            net.attrs.get("Name") != name
            or net.attrs.get("Driver") != "bridge"
            or net.attrs.get("Internal") is not True
            or any((net.attrs.get("Labels") or {}).get(k) != v for k, v in labels.items())
            or bool(net.attrs.get("Containers"))
        ):
            raise RuntimeError(  # noqa: TRY301  # The enclosing guard removes the network.
                f"contained network {name!r} failed ownership/driver/isolation/attachment checks; "
                "refusing to start gateway or agent"
            )
    except BaseException:
        with _Suppress():
            net.remove()
        raise
    return net


def _require_proof_listener(gw: Any, internal_net: Any, proof_net: Any) -> None:
    """Refuse a gateway that does not report its proof listener on the proof browser's network and
    all others on the agent's. An older image may open that listener where the agent reaches it, or
    the agent's proxy where only the proof browser does, and still turn ready."""
    gw.reload()
    joined = gw.attrs["NetworkSettings"]["Networks"]
    expected = [
        f"{(joined.get(net.name) or {}).get('IPAddress')}:{port}"
        for net, port in ((internal_net, _GATEWAY_PROXY_PORT), (proof_net, _PROOF_PORT))
    ]
    code, report = gw.exec_run(["cat", _PROOF_LISTENER_REPORT])
    if code != 0 or (report or b"").decode("ascii", "replace").split() != expected:
        raise RuntimeError(
            "the egress gateway does not report that the proof browser's listener is apart from "
            "the agent's; refusing to start either (fail-closed). RECON_PROOF_BROWSER=1 needs a "
            "gateway image built from the same release: rebuild it (make gateway-image)"
        )


async def _contained_docker_backend(  # noqa: PLR0912, PLR0915  # Boundary checks precede allocation.
    *,
    image: str,
    manifest: Manifest,
    exposed_ports: tuple[int, ...],
    bind_mounts: list[dict[str, Any]] | None = None,
    scan_id: str = "",
    heartbeat_path: str = "",
    gateway_spec_path: str = "",
    gateway_spec_json: str = "",  # noqa: ARG001  # Backends share this keyword.
    gateway_target_ports: tuple[int, ...] = (),  # noqa: ARG001  # Backends share this keyword.
    engagement_id: str = "",
    authority_token_path: str = "",
    authority_url: str = "",
    authority_ca_path: str = "",
    gateway_purpose: str = "",
) -> tuple[Any, Any]:
    """Own-netns contained backend (P0-2, opt-in via RECON_CONTAINED_EGRESS).

    Ordering (fail-closed): create an INTERNAL-only network -> start the egress-gateway container on
    it (same recon.* labels so the reaper owns it) -> WAIT for readiness -> only then create the
    agent joined to that network with caps dropped and no host route
    (docker_client.recon_contained).
    The agent's proxy env is the gateway's deterministic name (set in session_manager). If the
    gateway never becomes ready this raises before the agent is created - the agent is never brought
    up with a broken/absent boundary.

    gateway_purpose, when set, is stamped onto the gateway container as its own recon.purpose
    label - distinct from the identity labels (recon.scan_id, recon.engagement_id), which a
    short-lived caller such as a reachability preflight shares with the engagement's own lasting
    gateway. A caller that never keeps its gateway past one check should pass this so anything
    outside strix that discovers gateways by label can tell the two apart.
    """
    import stat as _stat

    import docker
    from agents.sandbox.sandboxes.docker import DockerSandboxClientOptions

    from strix.runtime.docker_client import (
        ProofBrowser,
        ReconDockerSandboxClient,
        _sandbox_ttl_sec,
    )

    # Validate gateway_spec_path before creating any Docker resources (fail-closed).
    _gsp = (gateway_spec_path or "").strip()
    if not _gsp:
        raise ValueError("contained docker backend requires gateway_spec_path")
    try:
        _stat_result = os.stat(_gsp)  # noqa: PTH116  # trailing-slash semantics: pathlib strips it, changing non-directory rejection
    except OSError as exc:
        raise ValueError(f"gateway_spec_path {_gsp!r} is not accessible: {exc}") from exc
    if not _stat.S_ISREG(_stat_result.st_mode):
        raise ValueError(f"gateway_spec_path {_gsp!r} is not a regular file")
    if _stat_result.st_uid != os.geteuid():
        raise ValueError(f"gateway_spec_path {_gsp!r} is not owned by the worker user")
    if _stat.S_IMODE(_stat_result.st_mode) & 0o077:
        raise ValueError(f"gateway_spec_path {_gsp!r} must not be accessible by group or other")

    # The control-plane authority token the gateway publishes capture receipts under. It must be a
    # private file the worker owns, and it is always staged: a bind mount would hand the worker's
    # copy to a second container. It goes over TLS alone, so an https URL and the certificate that
    # vouches for it come with it.
    _atp = (authority_token_path or "").strip()
    _aurl = (authority_url or "").strip()
    _acp = (authority_ca_path or "").strip()
    if len({bool(_atp), bool(_aurl), bool(_acp)}) != 1:
        raise ValueError(
            "authority_token_path, authority_url and authority_ca_path must be given together"
        )
    _auth_bytes = _ca_bytes = b""
    if _atp:
        try:
            _authority = urlsplit(_canonical_reporter_url(_aurl))
            if _authority.path or _authority.scheme != "https":
                raise ValueError("a path was given, or no https")
        except ValueError:
            # No chained cause: the rejected URL may carry credentials, and a traceback would print it.
            raise ValueError(
                "authority_url must be a canonical https://host[:port] base URL with no path"
            ) from None
        _auth_bytes = _read_authority_token(_atp)
        _ca_bytes = _read_authority_certificate(_acp)

    # The bytes the browser's scope policy is built from, read before the gateway reads the file.
    _spec_bytes = Path(_gsp).read_bytes()

    # Select before allocating resources so an invalid spec leaves nothing to reclaim.
    targets_net_name = _benchmark_targets_network(_gsp, engagement_id)
    host_named_targets = bool(targets_net_name) and "targets_network" in json.loads(_spec_bytes)
    if not targets_net_name:
        targets_net_name = os.environ.get("RECON_TARGETS_NETWORK", "").strip()

    # Checked before any Docker resource exists (fail-closed).
    reporter_url, reporter_token_host = _reporter_settings()
    if _atp and not reporter_url.startswith("https://"):
        # With a certificate to check, the gateway talks to the control plane over TLS alone. It
        # would refuse this address, and the report of a rule violation would never arrive.
        raise ValueError(
            "RECON_TARGET_HEALTH_REPORTER_URL must be https when the gateway has an authority"
        )
    # Lab host names the gateway resolves. None may shadow a host the gateway already talks to.
    gw_extra_hosts = gateway_hosts.load_from_env(
        [
            reporter_url,
            _aurl,
            *os.environ.get("RECON_MODEL_HOSTS", "").replace(",", " ").split(),
            *os.environ.get("RECON_PENTEST_SUPPORT_HOSTS", "").replace(",", " ").split(),
        ]
    )
    capture_enabled = os.environ.get("RECON_GATEWAY_CAPTURE", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    capture_token = ""
    proof_env: dict[str, str] | None = None
    if capture_enabled:
        # The token helper lives with the Recon wrapper's Kubernetes backend,
        # which shares it; this path only runs inside the Recon engine.
        from recon_engine.backends.capture_token import CaptureSecretMissing, capture_token_for

        try:
            if not os.environ.get("RECON_CAPTURE_TOKEN_KEY", "").strip():
                raise CaptureSecretMissing("RECON_CAPTURE_TOKEN_KEY is unset or empty")
            capture_token = capture_token_for(scan_id or "")
        except CaptureSecretMissing as exc:
            raise RuntimeError(
                "RECON_GATEWAY_CAPTURE is enabled but the capture token key is missing; "
                f"refusing to start the capture-enabled gateway: {exc}"
            ) from exc
        # A browser proof counts only from a browser the agent cannot drive (Recon #4918), so that
        # browser gets a container and a network of its own.
        if os.environ.get("RECON_PROOF_BROWSER", "") == "1":
            from recon_engine.proof_browser import environment as proof_browser_environment

            proof_env = proof_browser_environment(f"http://{_PROOF_GATEWAY}:{_PROOF_PORT}")

    dc = docker.from_env()
    host_isolation.require_isolated_gateway_support(dc)
    # Resolved before any engagement resource exists, so a bad UID leaves nothing behind.
    gw_image = os.environ.get("RECON_EGRESS_GATEWAY_IMAGE", "recon/egress-gateway:latest")
    gateway_uid = gateway_staging.resolve_uid(dc, gw_image)
    stage_for_gateway = gateway_staging.needs_staging(gateway_uid) or bool(_atp)
    # The gateway reports trips to the control plane over its own network, so the host can allow
    # the API port from that subnet alone. Verified before any engagement resource exists.
    report_net_name, report_net_subnet = report_network.settings()
    report_net = report_network.ensure_network(dc, report_net_name, report_net_subnet)
    net_name = "recon-net-" + (scan_id or "default")
    proof_net_name = "recon-proof-net-" + (scan_id or "default")
    # Volumes have no ID and the daemon resolves them by name, so a name every attempt shares
    # would let a stale handle delete a retry's volume. One name per attempt is the identity.
    ca_name = f"recon-ca-{scan_id or 'default'}-{uuid.uuid4().hex[:8]}"
    gw_name = _gateway_name(scan_id)
    boundary_labels = {
        "recon.sandbox": "true",
        "recon.scan_id": scan_id or "",
        "recon.owner": "contained-egress",
    }
    if engagement_id:
        boundary_labels["recon.engagement_id"] = engagement_id

    # 0. A crashed worker leaves its network, gateway and CA volume behind. Reap this engagement's
    #    leftovers (exact label match) so the retry starts from a fresh boundary, never a reuse.
    _reap_orphaned_boundary(
        dc,
        scan_id=scan_id,
        engagement_id=engagement_id,
        net_name=net_name,
        proof_net_name=proof_net_name,
        gw_name=gw_name,
    )

    # 1. Internal-only network (no NAT/gateway to host or internet).
    internal_net = _create_internal_network(
        dc, net_name, {**boundary_labels, "recon.role": "agent-gateway-network"}, heartbeat_path
    )
    proof_net: Any | None = None
    if proof_env is not None:
        try:
            proof_net = _create_internal_network(
                dc,
                proof_net_name,
                {**boundary_labels, "recon.role": "proof-gateway-network"},
                heartbeat_path,
            )
        except BaseException:
            with _Suppress():
                internal_net.remove()
            raise

    def _remove_networks() -> None:
        for net in (internal_net, proof_net):
            if net is not None:
                with _Suppress():
                    net.remove()

    expected_ca_labels = {**boundary_labels, "recon.role": "gateway-ca-volume"}
    ca_created = False
    try:
        ca_volume = dc.volumes.create(name=ca_name, labels=expected_ca_labels)
        ca_created = True
    except docker.errors.APIError as exc:
        _remove_networks()
        raise RuntimeError(f"gateway CA volume {ca_name!r} could not be created: {exc}") from exc
    ca_volume.reload()
    if any(
        (ca_volume.attrs.get("Labels") or {}).get(k) != v for k, v in expected_ca_labels.items()
    ):
        if ca_created:
            with _Suppress():
                ca_volume.remove(force=True)
        _remove_networks()
        raise RuntimeError(
            f"gateway CA volume {ca_name!r} failed ownership checks; refusing to start gateway"
        )

    stage_volume: Any | None = None

    def _cleanup_boundary(gateway: Any | None = None) -> None:
        if gateway is not None:
            with _Suppress():
                gateway.remove(force=True)
        if stage_volume is not None:
            with _Suppress():
                stage_volume.remove(force=True)
        with _Suppress():
            ca_volume.remove(force=True)
        _remove_networks()

    # 2. Gateway container: same recon.* labels as the agent so the independent reaper tears both
    #    down together; the signed spec is mounted read-only.
    now = int(time.time())
    labels = {
        **boundary_labels,
        "recon.role": "egress-gateway",
        "recon.created_at": str(now),
        "recon.ttl_deadline": str(now + _sandbox_ttl_sec()),
        "recon.heartbeat_path": heartbeat_path or "",
        "recon.purpose": gateway_purpose or "",
    }
    volumes = {ca_name: {"bind": "/ca", "mode": "rw"}}
    token_mount = _REPORTER_TOKEN_MOUNT
    if not stage_for_gateway:
        volumes[_gsp] = {"bind": "/etc/recon/engagement.json", "mode": "ro"}
        volumes[str(reporter_token_host)] = {"bind": _REPORTER_TOKEN_MOUNT, "mode": "ro"}
    # Gateway capture (Plan Phase 4): when enabled, give the gateway a capture-key-derived
    # capability token + scan id so it runs the redacted capture store + retrieval API and
    # publishes the /ca/recon-capture-ready marker the agent-path readiness gate checks before
    # sending traffic.
    gateway_env = {
        "RECON_MODEL_HOSTS": os.environ.get("RECON_MODEL_HOSTS", ""),
        "RECON_PENTEST_SUPPORT_HOSTS": os.environ.get("RECON_PENTEST_SUPPORT_HOSTS", ""),
        # entrypoint resolves/binds the internal-net address before the
        # outbound NIC is attached, so egress-network peers cannot proxy.
        "RECON_PROXY_INTERNAL_ONLY": "1",
        "RECON_TARGET_HEALTH_REPORTER_URL": reporter_url,
        "RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE": token_mount,
    }
    if capture_enabled:
        gateway_env["RECON_GATEWAY_CAPTURE"] = "1"
        gateway_env["RECON_CAPTURE_TOKEN"] = capture_token
        gateway_env["RECON_SCAN_ID"] = scan_id or ""
        gateway_env["RECON_CAPTURE_CONTROL_HOST"] = "127.0.0.1"
    if proof_env is not None:
        gateway_env["RECON_PROOF_LISTENER"] = "1"
        gateway_env["RECON_PROOF_LISTEN_NAME"] = _PROOF_GATEWAY
    if stage_for_gateway:
        # The worker's files are closed to every other UID, so the gateway cannot read them in
        # place. Copy them into a per-launch volume owned by the gateway's UID (mode 0400). This
        # runs after every other check that can raise, so nothing staged outlives a failure.
        try:
            with _Suppress():
                gateway_staging.sweep_stale(dc, boundary_labels)
            stage_volume = gateway_staging.stage(
                dc,
                image=gw_image,
                boundary_labels=boundary_labels,
                spec_path=_gsp,
                token_path=reporter_token_host,
                uid=gateway_uid,
                heartbeat_path=heartbeat_path or "",
                # Exactly the bytes checked above, uploaded through the Docker API: no host file.
                authority_token=_auth_bytes or None,
                authority_ca=_ca_bytes or None,
            )
        except BaseException:
            _cleanup_boundary()
            raise
        volumes[stage_volume.name] = {"bind": gateway_staging.STAGE_MOUNT, "mode": "ro"}
        token_mount = f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.TOKEN_NAME}"
        gateway_env["RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE"] = token_mount
        gateway_env["RECON_ENGAGEMENT_SPEC"] = (
            f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.SPEC_NAME}"
        )
        if _atp:
            # A path inside the gateway's own staged volume, never the token itself: the gateway
            # reads it on every publish, and nothing else mounts the volume.
            gateway_env["RECON_BROWSER_AUTHORITY_URL"] = _aurl
            # The gateway reaches the control plane only after the report network is attached,
            # which is after its readiness check. Waiting for receipt keys before then would spend
            # most of the startup deadline on an unreachable API; the keys load once it is reachable.
            gateway_env["RECON_RECEIPT_KEYS_WAIT_SECONDS"] = "0"
            gateway_env["RECON_BROWSER_AUTHORITY_TOKEN_FILE"] = (
                f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.AUTHORITY_NAME}"
            )
            gateway_env["RECON_GATEWAY_CA_FILE"] = (
                f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.AUTHORITY_CA_NAME}"
            )
            gateway_env["RECON_GATEWAY_REQUIRE_TLS"] = "1"
    gateway_kwargs: dict[str, Any] = {
        "name": gw_name,
        "detach": True,
        "network": net_name,
        "labels": labels,
        "volumes": volumes,
        "environment": gateway_env,
        "extra_hosts": gw_extra_hosts or None,
    }
    gw = None
    try:
        if proof_net is None:
            gw = dc.containers.run(gw_image, **gateway_kwargs)
        else:
            # On both private networks before it starts: it binds each listener to one of them.
            gw = dc.containers.create(gw_image, **gateway_kwargs)
            proof_net.connect(gw, aliases=[_PROOF_GATEWAY])
            gw.start()
    except BaseException:
        _cleanup_boundary(gw)
        raise

    # 3. Readiness barrier happens before adding the outbound NIC. This makes
    # RECON_PROXY_INTERNAL_ONLY deterministically resolve/bind only the private
    # per-run address, never the shared egress-network address. When capture is
    # enabled the barrier ALSO requires the /ca/recon-capture-ready marker, so
    # the agent never starts against a gateway that cannot serve redacted evidence.
    if not _wait_gateway_ready(gw, require_capture_ready=capture_enabled):
        _cleanup_boundary(gw)
        raise RuntimeError(
            f"egress gateway {gw_name} not ready; refusing to start the agent (fail-closed)"
        )

    if proof_net is not None:
        try:
            _require_proof_listener(gw, internal_net, proof_net)
        except BaseException:
            _cleanup_boundary(gw)
            raise

    try:
        token_readable = _gateway_can_read_token(gw, token_mount)
    except BaseException:
        _cleanup_boundary(gw)
        raise
    if not token_readable:
        _cleanup_boundary(gw)
        raise RuntimeError(
            f"egress gateway {gw_name} cannot read the escalation token at "
            f"{token_mount}; refusing to start the agent (fail-closed). The token "
            "file must be readable by the gateway's user"
        )

    if _atp:
        authority_mount = f"{gateway_staging.STAGE_MOUNT}/{gateway_staging.AUTHORITY_NAME}"
        try:
            authority_readable = _gateway_can_read_token(gw, authority_mount)
        except BaseException:
            _cleanup_boundary(gw)
            raise
        if not authority_readable:
            _cleanup_boundary(gw)
            raise RuntimeError(
                f"egress gateway {gw_name} cannot read its authority token; refusing to start "
                "the agent (fail-closed)"
            )

    # The gateway is still on the internal network alone: prove it cannot reach the host before
    # the outbound NIC goes on and before the agent exists.
    try:
        for net in (internal_net, proof_net):
            if net is not None:
                net.reload()
                host_isolation.check_host_unreachable(gw, net.attrs)
    except BaseException:
        _cleanup_boundary(gw)
        raise

    # Practice targets live on their own isolated network that only the gateway joins. Verify it
    # and probe the host from it before the gateway reaches the targets.
    if targets_net_name:
        try:
            targets_net = dc.networks.get(targets_net_name)
            targets_net.reload()
            host_isolation.require_isolated_network(targets_net.attrs, targets_net_name)
            if host_named_targets:
                _require_own_targets_network(targets_net.attrs, targets_net_name, engagement_id)
            targets_net.connect(gw)
            targets_net.reload()
            host_isolation.check_host_unreachable(gw, targets_net.attrs)
        except BaseException as exc:
            _cleanup_boundary(gw)
            if not isinstance(exc, Exception) or isinstance(exc, RuntimeError):
                raise
            raise RuntimeError(
                f"targets network {targets_net_name!r} could not be verified and joined"
            ) from exc

    # Dual-home only after the private listener is ready. Attachment is mandatory:
    # without it the run is broken, so remove the gateway and fail before the agent.
    egress_net = os.environ.get("RECON_EGRESS_NETWORK", "bridge")
    try:
        dc.networks.get(egress_net).connect(gw)
    except Exception as exc:
        _cleanup_boundary(gw)
        raise RuntimeError(
            f"egress gateway {gw_name} could not attach outbound network {egress_net!r}"
        ) from exc
    try:
        report_net.connect(gw)
    except Exception as exc:
        _cleanup_boundary(gw)
        raise RuntimeError(
            f"egress gateway {gw_name} could not attach report network {report_net_name!r}"
        ) from exc

    # The browser's scope policy. Its in-scope route is the gateway's proxy listener, the agent's
    # only egress (session_manager names the same one); a scope it cannot hold exactly refuses the
    # run. The gateway has read the spec by now, so the browser and the gateway hold one scope only
    # if the file still has the bytes read before the gateway started.
    try:
        if Path(_gsp).read_bytes() != _spec_bytes:
            _spec_changed()
        _spec = json.loads(_spec_bytes)
        _scope = _spec.get("scope") if isinstance(_spec, dict) else None
        browser_policy = browser_scope.policy_json(
            _scope, f"PROXY {_gateway_name(scan_id)}:{_GATEWAY_PROXY_PORT}"
        )
        proof_policy = ""
        if proof_net is not None:
            proof_route = f"PROXY {_PROOF_GATEWAY}:{_PROOF_PORT}"
            proof_policy = browser_scope.policy_json(_scope, proof_route)
    except BaseException:
        _cleanup_boundary(gw)
        raise

    # 4. Agent, contained: joined to the internal network, caps dropped, no host route.
    client = ReconDockerSandboxClient(dc)
    client.strix_bind_mounts = bind_mounts or []
    client.recon_scan_id = scan_id
    client.recon_engagement_id = engagement_id
    client.recon_heartbeat_path = heartbeat_path
    client.recon_contained = True
    client.recon_network = net_name
    client.recon_gateway_container = gw
    client.recon_internal_network = internal_net
    client.recon_gateway_ca_volume = ca_volume
    client.recon_gateway_stage_volume = stage_volume
    client.recon_browser_policy = browser_policy
    if proof_net is not None and proof_env is not None:
        client.recon_proof = ProofBrowser(proof_net, proof_env, proof_policy, image)
    options = DockerSandboxClientOptions(image=image, exposed_ports=exposed_ports)
    session = None
    try:
        session = await client.create(options=options, manifest=manifest)
        await session.start()
        ready = await asyncio.to_thread(_wait_agent_ready, client, session)
        if not ready:
            raise RuntimeError(  # noqa: TRY301  # The enclosing guard cleans up the boundary.
                f"contained agent for {scan_id!r} did not publish its readiness marker"
            )
        if proof_net is not None:
            await _thread_to_its_end(client.start_proof_browser)
    except BaseException:
        if session is not None:
            try:
                await client.delete(session)
            except Exception:
                _cleanup_boundary(gw)
        else:
            _cleanup_boundary(gw)
        raise
    return client, session


async def _thread_to_its_end(work: Callable[[], None]) -> None:
    """Run ``work`` in a thread and, when cancelled, still wait for it: a teardown that began while
    it ran would miss the container it was about to create. The wait has an end, because Docker can
    accept a command and never answer it. The container is known by then, and the teardown that
    removes it ends that command too."""
    task = asyncio.ensure_future(asyncio.to_thread(work))
    try:
        await asyncio.wait({task})
    except asyncio.CancelledError:
        # The cancel is what the caller hears of, also when the work fails later.
        task.add_done_callback(lambda ended: ended.cancelled() or ended.exception())
        end = time.monotonic() + _CANCELLED_WAIT_S
        while not task.done() and (left := end - time.monotonic()) > 0:
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({task}, timeout=left)
        if not task.done():
            logger.warning("a cancelled container start did not end; tearing down beside it")
        raise
    task.result()


def _gateway_can_read_token(gateway: Any, token_mount: str = _REPORTER_TOKEN_MOUNT) -> bool:
    """The gateway runs as an unprivileged user, so a private host file can mount yet be unreadable.

    Readiness never opens the token, and the failure would surface only after a trip.
    """
    code: int | None
    code, _out = gateway.exec_run(["head", "-c", "1", token_mount])
    return code == 0


def _wait_gateway_ready(
    container: Any, timeout_s: int = 30, require_capture_ready: bool = False
) -> bool:
    """Poll until the gateway is running with both valid policy and CA published.

    When ``require_capture_ready`` is set (RECON_GATEWAY_CAPTURE enabled), ALSO require the
    /ca/recon-capture-ready marker, which the gateway publishes only after its redacted capture
    retrieval API is bound and token-gated. A gateway with capture enabled but no marker never
    becomes ready -> the agent is never started against it (fail-closed)."""
    deadline = time.monotonic() + timeout_s
    ready_cmd = "test -f /ca/recon-policy-loaded && test -f /ca/recon-egress-ca.pem"
    if require_capture_ready:
        ready_cmd += " && test -f /ca/recon-capture-ready"
    while time.monotonic() < deadline:
        with _Suppress():
            container.reload()
            if container.status == "running":
                code, _ = container.exec_run(f"sh -c '{ready_cmd}'")
                if code == 0:
                    return True
        time.sleep(1)
    return False


def _wait_agent_ready(client: Any, session: Any, timeout_s: int = 120) -> bool:
    """Wait for the real image entrypoint to install trust and publish readiness."""
    inner = getattr(session, "_inner", session)
    container_id = getattr(getattr(inner, "state", None), "container_id", None)
    if not container_id:
        return False
    try:
        container = client.docker_client.containers.get(container_id)
    except Exception:
        return False
    from strix.runtime.docker_client import wait_container_ready

    return wait_container_ready(container, timeout_s)


class _Suppress:
    """contextlib.suppress(Exception) without importing contextlib at module top."""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return True


_BACKENDS: dict[str, SandboxBackend] = {
    "docker": _docker_backend,
    "docker-contained": _contained_docker_backend,
}

_BIND_MOUNT_BACKENDS: set[str] = {"docker", "docker-contained"}


def effective_backend_name(name: str) -> str:
    """Resolve ``name`` applying the RECON_CONTAINED_EGRESS upgrade rule."""
    if name == "docker" and os.environ.get("RECON_CONTAINED_EGRESS", "").strip().lower() in (
        "1",
        "true",
        "yes",
    ):
        return "docker-contained"
    return name


def get_backend(name: str) -> SandboxBackend:
    """Return the backend factory for ``name`` or raise.

    Args:
        name: Backend identifier (e.g. ``"docker"``). Match is exact;
            no fallback. Unknown values raise so config typos surface
            immediately instead of silently picking a default.
    """
    name = effective_backend_name(name)
    backend = _BACKENDS.get(name)
    if backend is None:
        supported = ", ".join(sorted(_BACKENDS))
        raise ValueError(
            f"Unknown RECON_RUNTIME_BACKEND: {name!r} (supported: {supported})",
        )
    logger.debug("Selected sandbox backend: %s", name)
    return backend


def register_backend(
    name: str,
    backend: SandboxBackend,
    *,
    supports_bind_mounts: bool = False,
) -> None:
    """Register a custom backend under ``name``.

    Intended for downstream users who ship their own runtime — register
    before any ``session_manager.create_or_reuse`` call. Re-registering
    an existing name overwrites the prior entry. ``supports_bind_mounts``
    defaults to False: a remote runtime cannot see the caller's filesystem, so
    it is handed local sources as manifest entries to upload instead.
    """
    _BACKENDS[name] = backend
    if supports_bind_mounts:
        _BIND_MOUNT_BACKENDS.add(name)
    else:
        _BIND_MOUNT_BACKENDS.discard(name)
    logger.info("Registered sandbox backend: %s (bind mounts: %s)", name, supports_bind_mounts)


def backend_supports_bind_mounts(name: str) -> bool:
    return name in _BIND_MOUNT_BACKENDS


def supported_backends() -> list[str]:
    return sorted(_BACKENDS)
