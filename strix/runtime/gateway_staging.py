# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Stage the signed spec and reporter token for the egress gateway's own UID.

The stock gateway image runs as UID 10001 and the worker-side checks demand that both files are
owned by the worker and closed to group and other. A worker that is not UID 10001 therefore cannot
bind-mount them: the gateway could not read a 0600 file owned by someone else. The worker does not
loosen those checks. A short-lived helper, started as root with no network and only the capabilities
it needs, copies both files into a per-launch Docker volume as UID 10001 with mode 0400. Only the
gateway mounts that volume; the agent container never does.
"""

from __future__ import annotations

import contextlib
import io
import logging
import os
import tarfile
import time
import uuid
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


logger = logging.getLogger(__name__)

DEFAULT_GATEWAY_UID = 10001
STAGE_MOUNT = "/etc/recon-staged"
SPEC_NAME = "engagement.json"
TOKEN_NAME = "target-health-token"  # noqa: S105  (a file name, not a secret)
AUTHORITY_NAME = "authority-token"  # noqa: S105  (a file name, not a secret)
AUTHORITY_CA_NAME = "authority-ca.pem"
STAGE_ROLE = "gateway-staging-volume"
HELPER_ROLE = "gateway-staging-helper"

# Runs as root inside the helper. The umask makes every file 0400 from creation, so there is no
# window in which a copy is readable by anyone but its owner. The authority token, when there is
# one, is already in /stage: the worker uploads it through the Docker API before the helper starts,
# so it never exists as a host file.
def _stage_script() -> str:
    copies = f"cp /src/{SPEC_NAME} /stage/{SPEC_NAME}; cp /src/{TOKEN_NAME} /stage/{TOKEN_NAME}; "
    return (
        "set -eu; umask 0277; "
        + copies
        + 'chown "$1:$1" /stage /stage/*; chmod 0500 /stage; chmod 0400 /stage/*'
    )


_HELPER_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER")


class StagingError(RuntimeError):
    """The gateway's copies could not be created; the launch must stop."""


def gateway_uid() -> int:
    raw = os.environ.get("RECON_GATEWAY_UID", "").strip()
    if not raw:
        return DEFAULT_GATEWAY_UID
    try:
        uid = int(raw)
    except ValueError:
        uid = -1
    if uid <= 0:
        raise ValueError(f"RECON_GATEWAY_UID {raw!r} must be a positive integer")
    return uid


def resolve_uid(dc: Any, image: str) -> int:
    """The UID the gateway image runs as.

    An explicit ``RECON_GATEWAY_UID`` wins. With the stock image name (no override) the default
    applies. A custom image is inspected for a numeric ``USER``; anything else must be stated.
    """
    if (
        os.environ.get("RECON_GATEWAY_UID", "").strip()
        or not os.environ.get("RECON_EGRESS_GATEWAY_IMAGE", "").strip()
    ):
        return gateway_uid()
    user = ""
    with contextlib.suppress(Exception):
        try:
            found = dc.images.get(image)
        except Exception:  # noqa: BLE001  (not cached locally: pull as containers.run would)
            found = dc.images.pull(image)
        user = str(found.attrs.get("Config", {}).get("User") or "")
    first = user.split(":", 1)[0]
    if first.isdigit() and int(first) > 0:
        return int(first)
    raise ValueError(
        f"gateway image {image!r} has no numeric non-root USER (found {user!r}); set "
        "RECON_GATEWAY_UID to the UID it runs as so the staged files are readable"
    )


def needs_staging(uid: int | None = None) -> bool:
    """True when the worker's files cannot be read by the gateway's user in place."""
    return os.geteuid() != (uid if uid is not None else gateway_uid())


def _ttl_seconds() -> int:
    from strix.runtime.docker_client import _sandbox_ttl_sec  # noqa: PLC0415  (heavy SDK import)

    return int(_sandbox_ttl_sec())


def volume_labels(boundary_labels: dict[str, str], run_id: str) -> dict[str, str]:
    scan_id = boundary_labels.get("recon.scan_id", "")
    now = int(time.time())
    return {
        **boundary_labels,
        "recon.role": STAGE_ROLE,
        "recon.created_at": str(now),
        "recon.ttl_deadline": str(now + _ttl_seconds()),
        "recon.run_id": run_id,
        # The reaper finds a boundary's owners by this exact label, so the caller's ID wins.
        "recon.engagement_id": boundary_labels.get("recon.engagement_id")
        or os.environ.get("RECON_ENGAGEMENT_ID", "").strip()
        or scan_id,
    }


def _expired(labels: dict[str, str], now: float) -> bool:
    try:
        return float(labels.get("recon.ttl_deadline", "")) < now
    except ValueError:
        return True


def sweep_stale(dc: Any, boundary_labels: dict[str, str]) -> None:
    """Remove staging helpers and volumes a crashed worker left behind.

    This engagement's leftovers always go. Another engagement's go only once past their TTL, so a
    live launch is never touched. Helpers are removed first: a stopped helper still holds its
    volume. Matching is on exact labels, never a name prefix.
    """
    scan_id = boundary_labels.get("recon.scan_id", "")
    now = time.time()
    listings: tuple[tuple[str, Callable[[dict[str, list[str]]], list[Any]], str], ...] = (
        ("helper", lambda f: dc.containers.list(all=True, filters=f), HELPER_ROLE),
        ("volume", lambda f: dc.volumes.list(filters=f), STAGE_ROLE),
    )
    for kind, listing, role in listings:
        for item in listing({"label": [f"recon.role={role}"]}):
            labels = _labels(item)
            if not ((scan_id and labels.get("recon.scan_id") == scan_id) or _expired(labels, now)):
                continue
            logger.warning("Removing stale gateway staging %s %s", kind, getattr(item, "name", "?"))
            with contextlib.suppress(Exception):
                item.remove(force=True)


def _labels(item: Any) -> dict[str, str]:
    attrs = getattr(item, "attrs", None) or {}
    labels = attrs.get("Labels") or (attrs.get("Config") or {}).get("Labels") or {}
    return dict(labels)


_LOCAL_TRANSPORT = "http+docker://localhost"


def _require_private_transport(dc: Any) -> None:
    """Refuse to send the token over a connection that is not a local socket or verified TLS.

    docker-py reports a unix socket as http+docker://localhost. A Windows named pipe is refused
    because the same alias covers pipes on other hosts, and so is ssh: the token would cross a hop
    this worker does not check. A TLS endpoint counts only when the client verifies the daemon's
    certificate.
    """
    api = getattr(dc, "api", None)
    base = str(getattr(api, "base_url", "") or "")
    local = base == _LOCAL_TRANSPORT
    verified_tls = base.startswith("https://") and bool(getattr(api, "verify", False))
    if not (local or verified_tls):
        raise StagingError(
            "refusing to send the authority token: the Docker connection is not a local socket "
            "or verified TLS (fail-closed)"
        )


def _create_helper(dc: Any, image: str, **kwargs: Any) -> Any:
    """Create the staging helper, fetching the image first when this host lacks it.

    containers.run pulled a missing image; containers.create does not.
    """
    import docker  # noqa: PLC0415  (kept out of module scope so a Docker-free install still imports)

    try:
        return dc.containers.create(image, **kwargs)
    except docker.errors.ImageNotFound:
        dc.images.pull(image)
        return dc.containers.create(image, **kwargs)


def _upload_authority(dc: Any, helper: Any, token: bytes, certificate: bytes) -> None:
    """Put the token, and the certificate of the server it is for, into the helper's /stage volume,
    owned by root and closed to everyone else.

    This is put_archive with redirects off: the request is sent once, and any 3xx answer fails the
    launch instead of resending the token to wherever the answer points.
    """
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, content in ((AUTHORITY_NAME, token), (AUTHORITY_CA_NAME, certificate)):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o400
            info.uid = info.gid = 0
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(content))
    api = dc.api
    # _put adds the endpoint's configured headers and the request timeout, as put_archive does.
    response = api._put(  # noqa: SLF001
        api._url("/containers/{0}/archive", helper.id),  # noqa: SLF001
        params={"path": "/stage"},
        data=out.getvalue(),
        allow_redirects=False,
    )
    if response.status_code != 200:  # noqa: PLR2004
        raise RuntimeError(f"could not upload the authority token (status {response.status_code})")


def stage(
    dc: Any,
    *,
    image: str,
    boundary_labels: dict[str, str],
    spec_path: str | Path,
    token_path: str | Path,
    uid: int | None = None,
    heartbeat_path: str = "",
    authority_token: bytes | None = None,
    authority_ca: bytes | None = None,
) -> Any:
    """Create a fresh per-launch volume holding the files for the gateway's UID.

    The signed spec and the reporter token always go in. The control-plane authority token goes in
    when the launch has one, so the gateway can publish its capture receipts under it, together with
    the certificate the gateway checks the control plane against. Those bytes are written into the
    volume through the Docker API, mode 0400, so staging makes no host file of them.
    """
    if bool(authority_token) != bool(authority_ca):
        raise StagingError("the authority token and its server's certificate go in together")
    if authority_token:
        _require_private_transport(dc)
    uid = uid if uid is not None else gateway_uid()
    run_id = uuid.uuid4().hex[:12]
    name = f"recon-gwstage-{boundary_labels.get('recon.scan_id') or 'default'}-{run_id}"
    volume = None
    helper = None
    try:
        volume = dc.volumes.create(name=name, labels=volume_labels(boundary_labels, run_id))
        helper = _create_helper(
            dc,
            image,
            entrypoint=["/bin/sh", "-c"],
            command=[_stage_script(), "stage", str(uid)],
            user="0",
            network_mode="none",
            cap_drop=["ALL"],
            cap_add=list(_HELPER_CAPS),
            security_opt=["no-new-privileges"],
            read_only=True,
            labels={
                **volume_labels(boundary_labels, run_id),
                "recon.role": HELPER_ROLE,
                "recon.heartbeat_path": heartbeat_path,
            },
            volumes={
                str(spec_path): {"bind": f"/src/{SPEC_NAME}", "mode": "ro"},
                str(token_path): {"bind": f"/src/{TOKEN_NAME}", "mode": "ro"},
                name: {"bind": "/stage", "mode": "rw"},
            },
        )
        if authority_token and authority_ca:
            _upload_authority(dc, helper, authority_token, authority_ca)
        helper.start()
        status = helper.wait().get("StatusCode")
        if status != 0:
            raise RuntimeError(f"staging helper exited with status {status}")  # noqa: TRY301
    except BaseException as exc:
        if helper is not None:
            with contextlib.suppress(Exception):
                helper.remove(force=True)
        if volume is not None:
            with contextlib.suppress(Exception):
                volume.remove(force=True)
        if not isinstance(exc, Exception):
            raise
        # The helper's output can echo file names, never contents, but keep the cause terse.
        raise StagingError(
            f"could not stage the signed spec and tokens for gateway UID {uid}: "
            f"{type(exc).__name__}; refusing to start (fail-closed)"
        ) from exc
    with contextlib.suppress(Exception):
        helper.remove(force=True)
    return volume
