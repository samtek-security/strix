# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import io
import json
import logging
import os
import tarfile
import time
import urllib.request
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import Environment, Manifest

from strix.config import load_settings
from strix.runtime import browser_scope
from strix.runtime.auth_preflight import purge_auth_state
from strix.runtime.backends import (
    backend_supports_bind_mounts,
    effective_backend_name,
    get_backend,
)
from strix.runtime.caido_bootstrap import bootstrap_caido
from strix.runtime.caido_handle import CaidoBootstrapHandle
from strix.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable

    from agents.sandbox.session import BaseSandboxSession

    from strix.runtime.status import StatusSink


logger = logging.getLogger(__name__)


class SessionNotCurrentError(RuntimeError):
    """``create_or_reuse``'s own ``is_current`` guard refused, or itself raised, before this
    caller's session was created or handed back. Nothing was created, started or handed out:
    no sandbox, no heartbeat, no cache entry - there is nothing for the caller to clean up.
    """


# In-container Caido sidecar port (matches the image's caido-cli bind).
_CONTAINER_CAIDO_PORT = 48080


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# What each sandbox's browser refusal listener recorded, read as the sandbox is torn down, so the
# record outlives whichever path tore it down. The engine takes it with take_browser_refusals().
_BROWSER_REFUSALS: dict[str, bytes] = {}
_BROWSER_REFUSALS_KEPT = 64
_BROWSER_REFUSALS_READ_S = 3.0

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"

_PROTECTED_METADATA_NAMES = (".git", ".agents")

_K8S_BACKENDS = frozenset({"k8s", "k8s-contained"})
_CONTAINED_BACKENDS = frozenset({"docker-contained"}) | _K8S_BACKENDS

# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".strix-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644

_K8S_SOURCE_SKIP = frozenset({".git", "node_modules", "vendor", "__pycache__", ".venv", "dist"})


def _truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def _normalize_gateway_target_ports(ports: Any) -> tuple[int, ...]:
    """Return a deduplicated, order-preserving tuple of validated port integers."""
    if not isinstance(ports, tuple):
        raise TypeError(f"gateway_target_ports must be a tuple, got {type(ports).__name__}")
    seen: dict[int, None] = {}
    for p in ports:
        if isinstance(p, bool):
            raise TypeError("gateway_target_ports values must be int, got bool")
        if not isinstance(p, int):
            raise TypeError(f"gateway_target_ports values must be int, got {type(p).__name__}")
        if not (1 <= p <= 65535):
            raise ValueError(f"gateway_target_ports value out of range 1..65535: {p}")
        seen[p] = None
    return tuple(seen)


def _compute_gateway_policy_fingerprint(
    *,
    gateway_spec_path: str,
    gateway_spec_json: str,
    normalized_ports: tuple[int, ...],
    backend_name: str,
) -> str:
    """Return a hex SHA-256 fingerprint over the gateway policy inputs.

    Exactly one of gateway_spec_path or gateway_spec_json may be non-empty.
    If path is given, its bytes are read and a missing file is a hard error.
    """
    if gateway_spec_path and gateway_spec_json:
        raise ValueError("Provide gateway_spec_path or gateway_spec_json, not both")
    if gateway_spec_path:
        p = Path(gateway_spec_path)
        if not p.exists():
            raise FileNotFoundError(f"gateway_spec_path not found: {gateway_spec_path}")
        spec_bytes = p.read_bytes()
    elif gateway_spec_json:
        spec_bytes = gateway_spec_json.encode()
    else:
        spec_bytes = b""
    h = hashlib.sha256()
    h.update(spec_bytes)
    h.update(b"\x00ports\x00")
    h.update(json.dumps(list(normalized_ports), separators=(",", ":")).encode())
    h.update(b"\x00backend\x00")
    h.update(backend_name.encode())
    return h.hexdigest()


def _recon_set_gateway_upstream(caido_url: str) -> None:
    """Point a fronting egress gateway at this session's Caido as its upstream.

    No-op when ``RECON_EGRESS_CONTROL`` is unset.
    """
    control = os.environ.get("RECON_EGRESS_CONTROL")
    if not control:
        return
    body = json.dumps({"url": caido_url}).encode()
    req = urllib.request.Request(  # noqa: S310 - operator-set localhost control endpoint
        f"{control}/upstream",
        data=body,
        method="PUT",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=3):  # noqa: S310 - same endpoint
            logger.info("Recon: egress gateway upstream set to session Caido %s", caido_url)
    except OSError as exc:
        logger.warning("Recon: could not set egress gateway upstream via %s: %s", control, exc)


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bind_mounts: list[dict[str, Any]] = []
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        resolved = Path(host_path).expanduser().resolve()
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        read_only = bool(src.get("read_only"))
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": read_only})
        if src.get("protect_metadata") and not read_only:
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        entries[ws_subdir] = LocalDir(src=Path(host_path).expanduser().resolve())
    return entries


def build_session_entries(
    local_sources: list[dict[str, Any]],
    *,
    bind_mounts_supported: bool = True,
) -> tuple[dict[str | Path, BaseEntry], list[dict[str, Any]]]:
    """Split local sources into copied manifest entries and host bind mounts.

    Recon copies every source into the sandbox unless it is flagged ``mount``.
    The Docker daemon can live on another host, where a bind source resolves
    against that host's filesystem and silently mounts an empty directory; a
    copy travels over the Docker API and works either way. A source flagged
    ``mount`` on a backend that can bind-mount is mounted read-only, so the
    agent never writes back into the worker's tree.
    """
    mounted = [src for src in local_sources if src.get("mount")] if bind_mounts_supported else []
    copied = [src for src in local_sources if src not in mounted]
    bind_mounts = build_bind_mounts([{**src, "read_only": True} for src in mounted])
    return build_manifest_entries(copied), bind_mounts


def _extra_file_rel_path(workspace_path: str) -> str | None:
    """Validate an extra-file target path and return it relative to /workspace.

    Only absolute paths under the workspace root are accepted; anything else
    (including ``..`` traversal segments) is rejected so callers cannot place
    orchestrator-provided content outside the sandbox workspace.
    """
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    # Control characters would let a path break out of the single line it is
    # rendered on in the agent task, so the path is rejected rather than escaped.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    """Workspace-relative roots the local sources occupy (e.g. ``["repo"]``)."""
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    """True when an extra-file path would land on or inside a source tree.

    An exact match would replace the whole source tree with one file (a
    manifest ``entries`` key collision); a path nested under a source root
    would race the source upload; a path that is an ancestor of a source root
    would shadow the directory the source materializes into.
    """
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack extra files into one tar archive rooted at ``/workspace``.

    Each item is ``{"workspace_path": "/workspace/<rel>", "content": bytes|str}``
    and becomes a regular-file member at ``<rel>``. Extracting the archive as
    the sandbox user (see ``stage_extra_files``) leaves every file owned by
    that user, so the agent can edit it and create siblings. Invalid items,
    including paths that collide with a ``local_sources`` tree or with an
    earlier extra file, are skipped with a warning. Returns ``None`` when no
    valid file remains.
    """
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in _PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


def _source_mount_enabled() -> bool:
    return os.environ.get("RECON_MOUNT_SOURCE", "1") not in ("0", "false", "no")


def _source_member_filter(
    arcname: str, host_path: Path
) -> Callable[[tarfile.TarInfo], tarfile.TarInfo | None]:
    """Drop skipped directories and make links that stay inside the source relative.

    An absolute target, or one that leaves the tree and comes back by the host
    directory's name, means nothing once the tree sits at another path.
    """

    def _filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if set(info.name.split("/")) & _K8S_SOURCE_SKIP:
            return None
        if info.issym():
            link = host_path / info.name[len(arcname) + 1 :]
            target = link.resolve()
            if target == host_path or host_path in target.parents:
                info.linkname = os.path.relpath(target, link.parent.resolve())
        return info

    return _filter


async def _hydrate_k8s_sources(session: Any, local_sources: list[dict[str, Any]]) -> None:
    """Tar every local source into ``/workspace/<subdir>`` of a Kubernetes sandbox.

    The Docker backends copy manifest ``LocalDir`` entries at ``session.start()``;
    the Kubernetes backend has no source materialization, so a white-box run
    would otherwise reach the agent without its tree. All sources travel in one
    tar stream. Any failure raises: a run that expects source must not start
    without it. Gated on ``RECON_MOUNT_SOURCE`` (default on).
    """
    if not _source_mount_enabled():
        return

    subdirs: list[str] = []
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for src in local_sources:
            ws = str(src.get("workspace_subdir") or "").strip()
            host = str(src.get("source_path") or "").strip()
            if not ws or not host:
                continue
            host_path = Path(host).expanduser().resolve()
            if not host_path.exists():
                raise FileNotFoundError(
                    f"source materialization: host path missing for {ws}: {host}"
                )
            # A hard link into an earlier source would point outside this one's tree.
            tf.inodes.clear()  # type: ignore[attr-defined]
            tf.add(
                str(host_path), arcname=ws, filter=_source_member_filter(ws.strip("/"), host_path)
            )
            subdirs.append(ws)
    if not subdirs:
        return
    nbytes = buf.getbuffer().nbytes
    buf.seek(0)
    hydrate = getattr(session, "hydrate_sources", None) or getattr(
        getattr(session, "_inner", None), "hydrate_sources", None
    )
    if hydrate is not None:
        await hydrate(buf, subdirs)
    else:
        await session.hydrate_workspace(buf)
    logger.info("Materialized %d source tree(s) into k8s pod (%d bytes)", len(subdirs), nbytes)


def _gateway_capture_client(client: Any, session: Any, scan_id: str) -> Any:
    """Return the trusted gateway's redacted-capture client for a contained run, or None.

    In contained mode the in-container Caido is not the egress path: the agent
    proxies straight to the trusted gateway, which captures the traffic. With
    ``RECON_GATEWAY_CAPTURE`` on, proxy tools read real redacted wire evidence
    through this client instead of relying on agent transcription. The backend
    may return an instrumentation-wrapped session; the raw Kubernetes session
    (gateway pod name + exec) is at ``._inner``.
    """
    if not _truthy_env("RECON_GATEWAY_CAPTURE"):
        return None
    raw = getattr(session, "_inner", session)
    try:
        if hasattr(raw, "gateway_capture_client"):
            capture = raw.gateway_capture_client()
        elif hasattr(client, "gateway_capture_client"):
            capture = client.gateway_capture_client()
        else:
            capture = None
    except Exception:  # noqa: BLE001 - capture wiring must never break session setup
        logger.warning(
            "gateway capture client init failed for scan %s; transcription fallback",
            scan_id,
            exc_info=True,
        )
        return None
    if capture is None:
        logger.warning(
            "gateway capture enabled but no gateway_capture_client on session %r / client %r; "
            "transcription fallback",
            type(raw).__name__,
            type(client).__name__,
        )
        return None
    logger.info("Gateway capture client active for scan %s", scan_id)
    return capture


def _engagement_kwargs(backend: Any, engagement_id: str) -> dict[str, str]:
    """``engagement_id`` for a backend that takes it, nothing for one that does not.

    A backend registered with an older explicit signature (the k8s backend before it learned the
    argument) would raise ``TypeError`` if handed a keyword it never declared.
    """
    if not engagement_id:
        return {}
    try:
        params = inspect.signature(backend).parameters
    except (TypeError, ValueError):
        return {}
    takes_it = "engagement_id" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )
    return {"engagement_id": engagement_id} if takes_it else {}


# One lock per scan_id, held across the whole check-cache/bring-up/cache-write sequence below
# (recon#4803, round 3's own finding): two genuinely concurrent attempts can both miss the cache
# before the long `_bring_up()` await, then each write its own bundle, the second silently
# orphaning the first's container AND its heartbeat (nothing is left to ever stop it, since
# create_or_reuse's own cache no longer names it). A lock serializes them instead of comparing
# anything after the fact - the second attempt simply waits, then gets the first's cached bundle
# through the ordinary reuse path, never starting a second sandbox at all.
_CREATION_LOCKS: dict[str, asyncio.Lock] = {}
# Reference count of callers currently holding or waiting on each scan_id's lock. A lock is only
# ever dropped from _CREATION_LOCKS once this reaches zero, so a caller already waiting to
# acquire it never has it swapped out from under it for a fresh, independent Lock object that a
# concurrent fourth caller could then acquire at the same time - that would silently reopen the
# exact race the lock exists to close. Without this a long-running worker's dict would otherwise
# grow by one entry per distinct scan_id it ever created a session for, never shrinking.
_CREATION_LOCK_WAITERS: dict[str, int] = {}


def _creation_lock(scan_id: str) -> asyncio.Lock:
    lock = _CREATION_LOCKS.get(scan_id)
    if lock is None:
        lock = asyncio.Lock()
        _CREATION_LOCKS[scan_id] = lock
    return lock


def _passes_guard(is_current: Callable[[], bool] | None, caller: str, scan_id: str) -> bool:
    """``True`` when ``is_current`` is absent or says this caller still may act.

    Fails CLOSED: a guard that itself raises is treated exactly like one that returned
    ``False`` - this caller could not confirm it is still current, so it must not act as if it
    were. Without this, an exception from the guard would propagate out of ``cleanup`` /
    ``set_heartbeat_alive`` entirely, and a caller that only wraps the ``await`` in a
    best-effort shield (catching the exception and treating the call as settled with no result)
    could then misread "unconfirmed" as "succeeded."

    Checked by exact identity against ``True``, never ``bool(...)`` (matches
    ``coverage_worker._browser_proof_session_confirmed_current``'s own guard, recon#4803 round
    4 review): an async ``is_current`` called without awaiting returns a coroutine object, which
    is always truthy, so a plain truthiness check would grant access without ever actually
    confirming currency. This guard is documented and tested as synchronous
    (``Callable[[], bool]``); a coroutine or any other non-``True`` truthy value refuses exactly
    like ``False``.
    """
    if is_current is None:
        return True
    try:
        if is_current() is True:
            return True
    except Exception:  # noqa: BLE001 - treated as a refusal, not a failure, below
        logger.warning(
            "%s(%s): is_current raised; treating as not current", caller, scan_id, exc_info=True
        )
        return False
    logger.info("%s(%s): guard refused", caller, scan_id)
    return False


def _require_current(is_current: Callable[[], bool] | None, caller: str, scan_id: str) -> None:
    """Raise :class:`SessionNotCurrentError` unless ``is_current`` is absent or passes.

    Unlike the ``scan_id in _SESSION_CACHE`` short-circuit ``cleanup``/``set_heartbeat_alive``
    apply around :func:`_passes_guard` (nothing cached means nothing to protect), this check is
    unconditional: :func:`create_or_reuse` asks it both before creating a brand new session AND
    before handing back a reused one, and a stale caller creating a new resource is exactly the
    case with nothing cached yet to exempt it.
    """
    if not _passes_guard(is_current, caller, scan_id):
        raise SessionNotCurrentError(
            f"{caller}({scan_id}): is_current refused; nothing was created or handed back"
        )


@contextlib.asynccontextmanager
async def held_creation_lock(scan_id: str) -> AsyncIterator[None]:
    """Hold ``scan_id``'s creation lock, reference-counted (see :func:`_creation_lock`).

    :func:`create_or_reuse` holds it across its own check-cache/bring-up/cache-write sequence;
    :func:`cleanup` and :func:`claim_heartbeat` hold it across checking their own ``is_current``
    guard and acting, so a destructive or state-changing decision is never made from a cache read
    a concurrent creation or teardown could already have invalidated.
    """
    _CREATION_LOCK_WAITERS[scan_id] = _CREATION_LOCK_WAITERS.get(scan_id, 0) + 1
    try:
        async with _creation_lock(scan_id):
            yield
    finally:
        remaining = _CREATION_LOCK_WAITERS.get(scan_id, 1) - 1
        if remaining <= 0:
            _CREATION_LOCK_WAITERS.pop(scan_id, None)
            _CREATION_LOCKS.pop(scan_id, None)
        else:
            _CREATION_LOCK_WAITERS[scan_id] = remaining


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    extra_env: dict[str, str] | None = None,
    heartbeat_path: str = "",
    heartbeat_factory: Callable[[str], Any] | None = None,
    heartbeat_alive: Callable[[], bool] | None = None,
    is_current: Callable[[], bool] | None = None,
    gateway_spec_path: str = "",
    gateway_spec_json: str = "",
    gateway_target_ports: tuple[int, ...] = (),
    engagement_id: str = "",
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    Serializes on ``scan_id`` (see :func:`held_creation_lock`): a second, concurrent call for the
    same ``scan_id`` waits for this one to finish instead of racing it to create its own sandbox.

    ``heartbeat_factory`` (recon#4803), given, makes this function the sandbox's one and only
    heartbeat owner: an existing, still-live cached heartbeat is reused as is; otherwise the
    factory is called, under this same lock, with the path to reuse (the cached session's own, if
    one is cached but its heartbeat has stopped) or ``""`` (a brand new session - the factory
    picks its own fresh path), and the result is started and recorded. Two attempts that both
    miss the cache can no longer each start their own heartbeat before either reaches this lock,
    because the heartbeat is never started outside it. Omitted (``None``, the default):
    unchanged from every caller before this parameter existed - ``heartbeat_path`` alone still
    reaches the backend's own configuration, and nothing in this module touches any heartbeat
    object.

    ``is_current``, given, is checked under this SAME lock acquisition - before creating a brand
    new session, and before handing back a reused one - and ``heartbeat_alive`` is installed as
    the heartbeat's own liveness callback before this function ever releases that lock and
    returns. A refusal, or the guard itself raising, raises :class:`SessionNotCurrentError`
    instead of creating or handing back anything: no sandbox, no heartbeat, no cache entry.

    There is no separate claim step after this function returns. A caller that captured a
    bundle from an earlier call, before ownership existed as a concept, then made a SEPARATE,
    later call to confirm it, had a real gap between those two lock acquisitions where a
    concurrent cleanup - or a replacement session - could invalidate what the first call still
    thought it held. ``is_current`` omitted (``None``, the default): unconditional, unchanged
    from every caller before this guard existed.
    """
    async with held_creation_lock(scan_id):
        return await _create_or_reuse_locked(
            scan_id,
            image=image,
            local_sources=local_sources,
            extra_files=extra_files,
            status_sink=status_sink,
            defer=defer,
            extra_env=extra_env,
            heartbeat_path=heartbeat_path,
            heartbeat_factory=heartbeat_factory,
            heartbeat_alive=heartbeat_alive,
            is_current=is_current,
            gateway_spec_path=gateway_spec_path,
            gateway_spec_json=gateway_spec_json,
            gateway_target_ports=gateway_target_ports,
            engagement_id=engagement_id,
        )


async def _create_or_reuse_locked(  # noqa: PLR0912, PLR0915
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    extra_env: dict[str, str] | None = None,
    heartbeat_path: str = "",
    heartbeat_factory: Callable[[str], Any] | None = None,
    heartbeat_alive: Callable[[], bool] | None = None,
    is_current: Callable[[], bool] | None = None,
    gateway_spec_path: str = "",
    gateway_spec_json: str = "",
    gateway_target_ports: tuple[int, ...] = (),
    engagement_id: str = "",
) -> dict[str, Any]:
    """The actual body of :func:`create_or_reuse`, run under its per-scan_id lock.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container: copied in, or
    bind-mounted read-only when flagged ``mount`` (see
    :func:`build_session_entries`). Kubernetes backends get the tree through
    :func:`_hydrate_k8s_sources` instead.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up. ``extra_files`` may
    also be an awaitable resolving to that list: provisioning starts at once and
    the files are awaited only when the sandbox is ready to receive them.

    ``defer=True`` returns at once with a session that resolves on first use.
    Bring-up still starts immediately in a background task, so it overlaps the
    first model call rather than saving sandbox time. Contained egress refuses
    it, because its proxy evidence client only exists once the gateway is up.

    The gateway policy inputs (``gateway_spec_path`` / ``gateway_spec_json``,
    ``gateway_target_ports``, backend) are fingerprinted; reusing a cached
    session under a different policy raises.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    def ensure_heartbeat(path_hint: str) -> Any:
        """A live heartbeat for this sandbox, started if ``heartbeat_factory`` had to build one.

        ``path_hint`` is the path to reuse (an existing, now-stopped heartbeat's own file) or
        ``""`` to ask the factory for a brand new one. Called only under this function's own
        per-scan lock, so two attempts that both reach here concurrently can never each start
        their own.
        """
        assert heartbeat_factory is not None  # only called when one was given
        hb = heartbeat_factory(path_hint)
        hb.start(f"heartbeat-{scan_id}")
        return hb

    normalized_ports = _normalize_gateway_target_ports(gateway_target_ports)
    backend_name = effective_backend_name(load_settings().runtime.backend)
    fingerprint = _compute_gateway_policy_fingerprint(
        gateway_spec_path=gateway_spec_path,
        gateway_spec_json=gateway_spec_json,
        normalized_ports=normalized_ports,
        backend_name=backend_name,
    )

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        cached_fp = cached.get("_gateway_policy_fingerprint")
        if cached_fp != fingerprint:
            raise RuntimeError(
                f"scan {scan_id!r}: cached session has gateway policy fingerprint "
                f"{cached_fp!r} but caller supplied {fingerprint!r}; "
                "tear down the session before changing the gateway policy"
            )
        if cached.get("_engagement_id", "") != engagement_id:
            raise RuntimeError(
                f"scan {scan_id!r}: cached session belongs to engagement "
                f"{cached.get('_engagement_id', '')!r} but caller supplied {engagement_id!r}; "
                "tear down the session first"
            )
        # Checked before this attempt is handed anything, still under this same lock: nothing
        # released it since the fingerprint/engagement checks above, so there is no window for a
        # concurrent cleanup or a replacement session to invalidate what this call is about to
        # read. A refusal here must still leave the session exactly as it is for whoever does
        # own it - raising is the only safe response, never reusing or touching its heartbeat.
        _require_current(is_current, "create_or_reuse", scan_id)
        if heartbeat_factory is not None:
            existing_heartbeat = cached.get("_heartbeat")
            if existing_heartbeat is None or existing_heartbeat.stopped:
                cached["_heartbeat"] = ensure_heartbeat(cached.get("_heartbeat_path") or "")
                cached["_heartbeat_path"] = str(cached["_heartbeat"].path)
            cached["_heartbeat"].alive = heartbeat_alive
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    # A brand new session: checked before anything at all is created, under this same lock, so
    # a stale caller can never bring up a sandbox nobody will ever be able to claim or tear down.
    _require_current(is_current, "create_or_reuse", scan_id)

    is_k8s = backend_name in _K8S_BACKENDS
    contained = _truthy_env("RECON_CONTAINED_EGRESS") or backend_name in _CONTAINED_BACKENDS
    if defer and contained:
        raise ValueError(
            "deferred sandbox bring-up is not supported with contained egress "
            f"(backend {backend_name!r})"
        )
    if defer and heartbeat_alive is not None:
        # The deferred branch below caches and returns the heartbeat without ever installing a
        # liveness callback on it (that assignment only happens on the non-deferred success path,
        # right before publish) - so a watchdog would run unconditionally forever, even once the
        # deferred bring-up succeeds. No caller combines these today (recon's own runner never
        # passes defer=True), so refuse the combination explicitly instead of silently losing the
        # callback until deferred bring-up can install one of its own without racing a newer
        # caller that reused the session in the meantime.
        raise ValueError(
            "deferred sandbox bring-up does not yet support a heartbeat_alive callback"
        )

    if is_k8s:
        entries: dict[str | Path, BaseEntry] = {}
        bind_mounts: list[dict[str, Any]] = []
    else:
        entries, bind_mounts = build_session_entries(
            local_sources,
            bind_mounts_supported=backend_supports_bind_mounts(backend_name),
        )

    # Caido runs as an in-container sidecar; HTTP(S) traffic from any
    # process started via ``session.exec`` (the SDK's Shell tool, etc.)
    # picks up these env vars automatically. ``NO_PROXY`` keeps the
    # recon-browser CDP daemon's localhost traffic from looping back
    # through Caido.
    container_caido_url = f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"
    # RECON_EGRESS_PROXY routes the sandbox's egress through Recon's RoE-locked
    # gateway, which enforces scope and rate below the agent and uses Caido as
    # its upstream so capture survives: sandbox -> gateway -> Caido -> target.
    sandbox_proxy = os.environ.get("RECON_EGRESS_PROXY", container_caido_url)
    # In contained mode the gateway container, reached by its deterministic
    # name on the internal network, is the agent's only egress. The entrypoint
    # reads RECON_EGRESS_UPSTREAM to re-point its system proxy and browser.
    contained_env: dict[str, str] = {}
    if contained:
        sandbox_proxy = f"http://recon-egress-{scan_id or 'default'}:8888"
        contained_env["RECON_EGRESS_UPSTREAM"] = sandbox_proxy
    manifest = Manifest(
        entries=entries,
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                "HOST_GATEWAY": "host.docker.internal",
                "http_proxy": sandbox_proxy,
                "https_proxy": sandbox_proxy,
                "ALL_PROXY": sandbox_proxy,
                "NO_PROXY": "localhost,127.0.0.1",
                **contained_env,
                # Brokered secrets go into the sandbox env, never the prompt or history.
                **{k: str(v) for k, v in (extra_env or {}).items()},
            },
        ),
    )

    backend = get_backend(backend_name)
    # A contained agent sits on an internal-only network with no host port, and
    # its egress is the gateway, not the in-container Caido.
    exposed_ports: tuple[int, ...] = () if contained else (_CONTAINER_CAIDO_PORT,)

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s)",
        scan_id,
        backend_name,
        image,
    )

    # A brand new session: this is the only attempt that can possibly be creating one right now
    # (the per-scan lock), so its heartbeat is started here, under that same lock, rather than by
    # whichever caller happened to reach this function first outside it. Started only now, after
    # every synchronous setup step above that could still raise has already succeeded, so a
    # rejected or invalid call never leaves a thread behind that nothing will ever stop.
    new_heartbeat = ensure_heartbeat("") if heartbeat_factory is not None else None
    if new_heartbeat is not None:
        heartbeat_path = str(new_heartbeat.path)
        # Left at its constructor default (always considered alive) through the whole bring-up
        # below, deliberately: heartbeat_alive is the AGENT's own progress watchdog, and there is
        # no agent running yet to make any progress during setup. Installing it this early could
        # make a merely slow bring-up, or its own failure-path discard, look stalled and get
        # reaped. It is only ever installed once bring-up has actually succeeded, right before
        # the bundle is published below.

    async def _bring_up() -> tuple[Any, Any]:
        report("Starting sandbox container")
        # Only the Kubernetes backend takes sources, so it can size-check them
        # before it creates any cluster object.
        source_kwargs: dict[str, Any] = (
            {"local_sources": local_sources} if is_k8s and _source_mount_enabled() else {}
        )
        client, session = await _create_or_discard(
            scan_id,
            backend(
                image=image,
                manifest=manifest,
                exposed_ports=exposed_ports,
                bind_mounts=bind_mounts,
                scan_id=scan_id,
                heartbeat_path=heartbeat_path,
                gateway_spec_path=gateway_spec_path,
                gateway_spec_json=gateway_spec_json,
                gateway_target_ports=normalized_ports,
                **_engagement_kwargs(backend, engagement_id),
                **source_kwargs,
            ),
        )
        try:
            if is_k8s and local_sources:
                await _hydrate_k8s_sources(session, local_sources)
            extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
            if extra_file_archive is not None:
                report("Placing workspace files")
                await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise
        return client, session

    async def _caido_url(session: Any) -> str:
        report("Setting up the proxy")
        caido_endpoint = await session.resolve_exposed_port(_CONTAINER_CAIDO_PORT)
        scheme = "https" if caido_endpoint.tls else "http"
        host_caido_url = f"{scheme}://{caido_endpoint.host}:{caido_endpoint.port}"
        logger.debug("Caido host endpoint resolved: %s", host_caido_url)
        # A fronting egress gateway takes this session's Caido as its upstream.
        _recon_set_gateway_upstream(host_caido_url)
        return host_caido_url

    def _caido(session: Any, host_caido_url: str) -> Any:
        return bootstrap_caido(
            session,
            host_url=host_caido_url,
            container_url=container_caido_url,
        )

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        deferred = DeferredSandboxSession(
            bring_up,
            manifest=manifest,
            exposed_ports=exposed_ports,
        )

        async def _caido_when_up() -> Any:
            session = await deferred.resolve()
            return await _caido(session, await _caido_url(session))

        bundle = {
            "client": DeferredSandboxClient(deferred),
            "session": deferred,
            "caido_client": CaidoBootstrapHandle(
                asyncio.create_task(_caido_when_up(), name=f"caido-bootstrap-{scan_id}")
            ),
            "_gateway_policy_fingerprint": fingerprint,
            "_engagement_id": engagement_id,
            "_heartbeat_path": heartbeat_path,
            "_heartbeat": new_heartbeat,
        }
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    try:
        client, session = await _bring_up()
    except BaseException:
        if new_heartbeat is not None:
            _stop_heartbeat_eventually(new_heartbeat, scan_id)
        raise
    caido_client: Any
    # Until the bundle is cached nothing else can tear this sandbox down, so a
    # failed or cancelled proxy setup discards it here.
    try:
        if contained:
            # Proxy tools degrade to "client unavailable" when this is None.
            caido_client = _gateway_capture_client(client, session, scan_id)
        else:
            host_caido_url = await _caido_url(session)
            caido_client = CaidoBootstrapHandle(
                asyncio.create_task(
                    _caido(session, host_caido_url), name=f"caido-bootstrap-{scan_id}"
                )
            )
    except BaseException:
        discard = asyncio.ensure_future(_discard_session(client, session))
        _track_discard(scan_id, discard)
        if new_heartbeat is not None:
            _stop_heartbeat_eventually(new_heartbeat, scan_id)
        with contextlib.suppress(BaseException):
            await asyncio.shield(discard)
        raise

    # Re-checked here, right before publishing - never earlier: the external lease authority
    # can change its mind during the real, genuinely slow work above (_bring_up, the proxy
    # setup), and the per-scan lock only ever protects against a concurrent LOCAL caller, never
    # against that authority itself. A refusal or raise here discards everything just
    # provisioned through the exact same path a failed proxy setup already uses, so a stale
    # attempt never publishes a sandbox nobody will ever be able to claim or tear down. Any
    # window after this point is covered by cleanup's and set_heartbeat_alive's own guards.
    try:
        _require_current(is_current, "create_or_reuse", scan_id)
    except BaseException:
        # caido_client is already live here (a scheduled CaidoBootstrapHandle task on the
        # non-contained path, a connected GatewayCaptureClient on the contained path) - close it
        # the same way cleanup() does, or its background task or connection outlives the sandbox
        # _discard_session is about to delete out from under it.
        try:
            await caido_client.aclose()
        except Exception:  # noqa: BLE001
            logger.debug(
                "create_or_reuse(%s): caido_client.aclose() raised on lease refusal",
                scan_id,
                exc_info=True,
            )
        discard = asyncio.ensure_future(_discard_session(client, session))
        _track_discard(scan_id, discard)
        if new_heartbeat is not None:
            _stop_heartbeat_eventually(new_heartbeat, scan_id)
        with contextlib.suppress(BaseException):
            await asyncio.shield(discard)
        raise
    if new_heartbeat is not None:
        new_heartbeat.alive = heartbeat_alive

    bundle = {
        "client": client,
        "session": session,
        "caido_client": caido_client,
        "_gateway_policy_fingerprint": fingerprint,
        "_engagement_id": engagement_id,
        "_heartbeat_path": heartbeat_path,
        "_heartbeat": new_heartbeat,
    }
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


# Teardowns still running, by scan ID: a sandbox keeps looking live to the reaper until its own
# discard ends, and one scan's slow teardown must not hold another scan's heartbeat open.
_DISCARD_TASKS: dict[str, set[asyncio.Task[None]]] = {}


def _track_discard(scan_id: str, task: asyncio.Task[None]) -> None:
    _DISCARD_TASKS.setdefault(scan_id, set()).add(task)

    def _forget(done: asyncio.Task[None]) -> None:
        tasks = _DISCARD_TASKS.get(scan_id)
        if tasks is not None:
            tasks.discard(done)
            if not tasks:
                del _DISCARD_TASKS[scan_id]

    task.add_done_callback(_forget)


def pending_discards(scan_id: str) -> set[asyncio.Task[None]]:
    """The teardowns still running for ``scan_id``."""
    return set(_DISCARD_TASKS.get(scan_id, ()))


_HEARTBEAT_STOPS: set[asyncio.Task[None]] = set()


def _stop_heartbeat_eventually(heartbeat: Any, scan_id: str) -> None:
    """Stop ``heartbeat`` once any sandbox teardown still running for ``scan_id`` has finished.

    A cancelled or failed bring-up this function itself started the heartbeat for leaves a
    discard running (see :func:`_create_or_discard` / :func:`_discard_session`); until that
    finishes the boundary is still in use, so the heartbeat must keep looking live to the reaper.
    """
    pending = pending_discards(scan_id)

    async def _stop() -> None:
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await heartbeat.stop()

    task = asyncio.get_running_loop().create_task(_stop(), name="heartbeat-stop")
    _HEARTBEAT_STOPS.add(task)
    task.add_done_callback(_HEARTBEAT_STOPS.discard)


async def _create_or_discard(scan_id: str, create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        _track_discard(scan_id, asyncio.create_task(_discard_when_created(pending)))
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never made it into the cache."""
    try:
        await client.delete(session)
    except Exception:  # noqa: BLE001
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


def _is_pod_read_incomplete(line: bytes) -> bool:
    try:
        rec = json.loads(line)
    except (ValueError, RecursionError):
        # Deeply nested JSON raises RecursionError, not ValueError. This runs outside
        # _read_browser_refusals' own try/except, during cleanup after the session cache entry
        # is already gone: an uncaught exception here would skip client.delete entirely, same as
        # a malformed record must never stop the teardown it was read from.
        return False
    return isinstance(rec, dict) and rec.get("pod_read_incomplete") is True


def _parse_record(record: bytes) -> tuple[list[bytes], bool]:
    """Every substantive line in ``record``, in order, and whether any line carried the
    ``pod_read_incomplete`` marker. Each line's JSON is decoded once, not once to find the
    marker and again to drop it."""
    lines = []
    incomplete = False
    for line in record.split(b"\n"):
        if not line:
            continue
        if _is_pod_read_incomplete(line):
            incomplete = True
        else:
            lines.append(line)
    return lines, incomplete


_POD_READ_INCOMPLETE = b'{"pod_read_incomplete": true}'


async def _read_browser_refusals(
    scan_id: str, bundle: dict[str, Any], deadline: float,
    *, is_current: Callable[[], bool] | None = None, also_take: bool = False,
) -> bytes | None:
    """The lines of the live sandbox's record that no earlier read of this bundle returned, or -
    when ``also_take`` is set - those lines together with ``scan_id``'s kept records, taken in
    the same step.

    ``None``, not ``b""``, means the read failed: a caller about to drop the bundle must say so.
    Each read is diffed, by line count in record order, against every line already returned, so a
    re-read returns only what is new and two byte-identical refusals still count twice. A read
    that missed a Pod adds a ``pod_read_incomplete`` line. ``_browser_refusals_read`` says whether
    the latest read was complete; it never stops a read.

    Reads of one bundle are serialized on its lock, held across the read and the update, and
    ``deadline`` bounds the lock wait with the read.

    ``is_current``: rechecked right after ``reader(session)`` returns, before the running dedup
    total (``_browser_refusals_seen``) ever commits - that live network read is the real-time gap
    a newer attempt can take this scan over in. A refusal raises ``SessionNotCurrentError``
    straight out (never folded into the generic "failed read" ``None`` below), so a caller can
    tell a confirmed refusal from an ordinary read failure, which must still let a current
    attempt's kept records through below.

    ``also_take``: a SEPARATE recheck for a later, separately-awaited take can answer differently
    than this one, since ``is_current`` asks the control plane fresh every call - a caller could
    pass this check and fail that one, with the
    live read already committed as "already returned" and nothing handed back for it: lost for
    good, the exact failure this guard exists to prevent. Set only by
    :func:`collect_browser_refusals`, this pops ``_BROWSER_REFUSALS[scan_id]`` and combines it
    with the live lines inside the SAME locked section, under the SAME single ``is_current``
    answer, so the two commits can never disagree. :func:`cleanup`'s own call, which keeps the
    live record via :func:`_keep` rather than taking anything, never sets this and is unaffected.

    Known limit: a line names no Pod, so the same line from two Pods on separate partial reads is
    counted once (recon#4080).
    """
    lock = bundle.setdefault("_browser_refusals_lock", asyncio.Lock())

    async def locked_read() -> bytes:
        async with lock:
            session = bundle.get("session")
            pending = isinstance(session, DeferredSandboxSession) and session.pending
            reader = getattr(bundle.get("client"), "browser_refusals", None)
            no_live_read = reader is None or session is None or pending
            record = b"" if no_live_read else bytes(await reader(session))
            if not _passes_guard(is_current, "_read_browser_refusals", scan_id):
                raise SessionNotCurrentError(
                    f"_read_browser_refusals({scan_id}): is_current refused; "
                    "the read is discarded, not committed"
                )
            if no_live_read:
                # Nothing was read, so none of the live-read bookkeeping below may run - it
                # would otherwise mark this bundle read (``_browser_refusals_read``)
                # for a read that never happened, hiding a later, real read's own incompleteness.
                # The guarded take of ``also_take``'s stored records below still applies: there is
                # just no live record to combine it with.
                live = b""
            else:
                lines, incomplete = _parse_record(record)
                already: Counter[bytes] = bundle.get("_browser_refusals_seen", Counter())
                # Consume the running total's budget in the record's own order, so a line already
                # counted is dropped from wherever it falls, not grouped to the front or back of
                # the result.
                remaining = already.copy()
                new_lines = []
                for line in lines:
                    if remaining[line] > 0:
                        remaining[line] -= 1
                    else:
                        new_lines.append(line)
                # The running total only ever grows: a Pod that already answered keeps its count
                # even when this read could not reach it again.
                merged = already.copy()
                for line, count in Counter(lines).items():
                    merged[line] = max(merged[line], count)
                bundle["_browser_refusals_seen"] = merged
                bundle["_browser_refusals_read"] = not incomplete
                if incomplete:
                    new_lines.append(_POD_READ_INCOMPLETE)
                live = b"\n".join(new_lines) + b"\n" if new_lines else b""
            if not also_take:
                return live
            # Committed together with the dedup total above, under the same lock and the same
            # is_current answer: neither commit can go through while the other is refused.
            kept = _BROWSER_REFUSALS.pop(scan_id, b"")
            joined = b"\n".join(part.rstrip(b"\n") for part in (kept, live) if part)
            return joined + b"\n" if joined else b""

    try:
        return await asyncio.wait_for(locked_read(), deadline)
    except SessionNotCurrentError:
        raise
    except Exception:  # noqa: BLE001 - a lost record must never stop the caller
        logger.warning("browser refusal record of scan %s not read", scan_id, exc_info=True)
        # Checked once here, before either of the two writes below, and reused for both - a
        # stale caller that asked again between them could get a different answer (is_current
        # asks the control plane fresh every call) and clear the read mark on its way to a take
        # this single check would have refused outright.
        if not _passes_guard(is_current, "_read_browser_refusals", scan_id):
            raise SessionNotCurrentError(
                f"_read_browser_refusals({scan_id}): is_current refused after a failed read; "
                "the unread mark and the kept records were left untouched"
            )
        # No lock here, on purpose. Both this write and locked_read's own successful commit run
        # to completion with no ``await`` inside them, so on a
        # single-threaded event loop neither can ever be interrupted mid-write by the other -
        # there is no true interleaving a lock could prevent, only a choice of which one lands
        # last, and a lock changes nothing about that. Acquiring one here would only add a
        # suspension point this call's own deadline has already expired at: a lock that is free
        # but queued behind another waiter still has to await its turn, unbounded, and a
        # cancellation during that await would skip the mark-clear and the pop below entirely -
        # strictly worse than this path's own prior, fully synchronous shape, which could not be
        # interrupted mid-write at all.
        bundle["_browser_refusals_read"] = False
        if also_take:
            # The live read failed for an ordinary reason, not a confirmed ownership refusal
            # (already re-raised above) - this attempt still owns scan_id's kept records, same
            # guarantee take_browser_refusals gives standing alone, just with no live lines to
            # combine them with this time, under the SAME guard answer as the mark above.
            if _SESSION_CACHE.get(scan_id) is not bundle:
                # This bundle's own cache entry is already gone - a concurrent cleanup() already
                # popped it and is tearing the sandbox down, so the mark above lands on a dict
                # nobody will read again. Without this, the failed live read's own loss goes
                # unrecorded: this call still hands back whatever was kept, as a confirmed clean
                # set, though the live record this read was supposed to add never came back.
                _keep(scan_id, None)
            return _BROWSER_REFUSALS.pop(scan_id, b"")
        return None


def _keep(scan_id: str, record: bytes | None) -> None:
    """Record is ``None`` when the read that produced it failed: kept as an explicit marker, not
    silence, since nothing else survives the bundle this read's own failure came from."""
    if not record and record is not None:
        return
    combined = _BROWSER_REFUSALS.pop(scan_id, b"")
    if record:
        combined += record.rstrip(b"\n") + b"\n"
    if record is None:
        combined += b'{"incomplete": true}\n'
    limit = 2 * browser_scope.RECORD_READ_LIMIT
    if len(combined) > limit:
        # Cut at a line boundary, and say so: the oldest records are gone.
        tail = combined[-limit:]
        combined = b'{"truncated": true}\n' + tail[tail.find(b"\n") + 1 :]
    _BROWSER_REFUSALS[scan_id] = combined
    while len(_BROWSER_REFUSALS) > _BROWSER_REFUSALS_KEPT:
        del _BROWSER_REFUSALS[next(iter(_BROWSER_REFUSALS))]


def take_browser_refusals(scan_id: str, *, is_current: Callable[[], bool] | None = None) -> bytes:
    """The refusal records of ``scan_id``'s torn-down sandboxes, once; b"" when there are none.

    ``is_current``: checked immediately before the pop, the same fail-closed guard
    :func:`cleanup`/:func:`create_or_reuse`/:func:`set_heartbeat_alive` already carry. Omitted
    (``None``, the default): unconditional, matching every caller before this guard existed.
    ``_BROWSER_REFUSALS`` keeps growing for a scan_id across however many sandboxes it tears
    down, so a stale caller reaching this pop could otherwise take records a newer attempt's own
    later teardown just deposited, before that attempt ever gets to read them for itself."""
    if not _passes_guard(is_current, "take_browser_refusals", scan_id):
        raise SessionNotCurrentError(
            f"take_browser_refusals({scan_id}): is_current refused; nothing was taken"
        )
    return _BROWSER_REFUSALS.pop(scan_id, b"")


async def collect_browser_refusals(
    scan_id: str, deadline: float = 10.0, *, is_current: Callable[[], bool] | None = None
) -> bytes:
    """Every refusal record of ``scan_id`` not yet collected: those kept from torn-down sandboxes
    and the live sandbox's own, which its teardown then does not keep again.

    ``is_current``: a caller's own recheck immediately before calling this cannot close the
    ownership race by itself. With a bundle cached - live session or not - the live read's own
    dedup commit (if any) and the kept-records take happen together inside
    :func:`_read_browser_refusals` (``also_take=True``), under one ``is_current`` answer: two
    separate checks, one per commit, could each ask the control plane fresh and disagree with
    each other, letting a caller pass the first and fail the second, with the live read already
    committed and nothing handed back for it. With no cached bundle at all there is nothing to
    combine, so the only destructive step is the take itself - already atomic with its own single
    check, no live-read gap to close - and :func:`take_browser_refusals` is called directly."""
    bundle = _SESSION_CACHE.get(scan_id)
    if not bundle:
        return take_browser_refusals(scan_id, is_current=is_current)
    return (
        await _read_browser_refusals(
            scan_id, bundle, deadline, is_current=is_current, also_take=True
        )
        or b""
    )


async def set_heartbeat_alive(
    scan_id: str,
    heartbeat: Any,
    alive: Callable[[], bool] | None,
    *,
    is_current: Callable[[], bool] | None = None,
) -> bool:
    """Set ``heartbeat.alive``, unless ``is_current`` says this caller no longer may.

    There is exactly one heartbeat per sandbox (see :func:`create_or_reuse`'s own
    ``heartbeat_factory``), so a stale attempt that still holds a reference to it is holding the
    SAME object a current attempt also reads - overwriting its liveness callback with a stale
    attempt's own (or clearing it to retain a sandbox the stale attempt no longer owns) would
    silently take over or disable the real owner's own stall detection, even though the object
    itself was never duplicated. Checked under the same per-scan lock :func:`create_or_reuse` and
    :func:`cleanup` use, right before acting, and only when a real session is cached under
    ``scan_id`` - nothing to protect means nothing to refuse. ``is_current`` omitted (``None``,
    the default): unconditional, matching every caller before this guard existed.
    """
    async with held_creation_lock(scan_id):
        guarded = scan_id in _SESSION_CACHE
        if guarded and not _passes_guard(is_current, "set_heartbeat_alive", scan_id):
            return False
        heartbeat.alive = alive
        return True


async def cleanup(scan_id: str, *, is_current: Callable[[], bool] | None = None) -> bool:  # noqa: PLR0912
    """Tear down ``scan_id``'s container and drop its cache entry.

    Best-effort: any error during ``client.delete`` is logged and
    swallowed. We never want a cleanup failure to prevent the next
    scan from starting; the worst case is a stranded container that
    the independent reaper removes at its TTL deadline.

    ``is_current`` is checked under the same per-scan lock :func:`create_or_reuse` and
    :func:`claim_heartbeat` use, right before the cache entry is evicted, so the decision is
    never made from a read a concurrent creation could already have invalidated. Omitted
    (``None``, the default): unconditional, matching every caller before this guard existed -
    for a caller with no single attempt's currency to ask about, such as final engagement-level
    teardown. This module never calls the recon control plane itself; a real guard is the
    caller's own closure (see ``strix.core.runner``).

    Returns ``True`` when this call actually tore the session down, or there was nothing cached
    to tear down; ``False`` only when ``is_current`` refused it. An absent session is never
    "someone else's" to refuse - the guard is only asked when there is something to protect.

    The bundle is popped from ``_SESSION_CACHE`` before any of this runs, so once that happens
    nothing else will ever read or keep this scan's browser-refusal record for it. A cancellation
    landing anywhere before the record is kept (the proxy close, the auth purge, or the read
    itself) still leaves an explicit incomplete marker behind, the same as a failed read does -
    never a silent, confirmed-clean record for work this call never finished.
    """
    async with held_creation_lock(scan_id):
        if scan_id not in _SESSION_CACHE:
            logger.debug("cleanup(%s): no cached session", scan_id)
            return True
        if not _passes_guard(is_current, "cleanup", scan_id):
            return False
        bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        return True

    # Stopped last: until the sandbox is gone the reaper must keep seeing a live owner, or a retry
    # could reap, recreate and then have its new CA volume deleted by this teardown.
    heartbeat = bundle.get("_heartbeat")
    kept = False
    try:
        caido_client = bundle.get("caido_client")
        if caido_client is not None:
            try:
                await caido_client.aclose()
            except Exception:  # noqa: BLE001
                logger.debug("cleanup(%s): caido_client.aclose() raised", scan_id, exc_info=True)

        # Wipe persisted browser cookies before the sandbox is deleted so abort/TTL
        # teardown does not leave /workspace/.recon-auth behind when the volume
        # outlives the process. A deferred session still coming up has none yet.
        session = bundle.get("session")
        pending = isinstance(session, DeferredSandboxSession) and session.pending
        if session is not None and not pending and callable(getattr(session, "exec", None)):
            try:
                await purge_auth_state(session)
            except Exception:  # noqa: BLE001 - never fail cleanup
                logger.debug("cleanup(%s): purge_auth_state raised", scan_id, exc_info=True)

        client = bundle["client"]
        # Short, so the delete below still fits a caller's own cleanup deadline. This is the last
        # read this bundle ever gets: the cache entry is already popped, so a failed read here
        # must be kept as a marker, not dropped, or nothing later can tell it from a clean record.
        last = await _read_browser_refusals(scan_id, bundle, _BROWSER_REFUSALS_READ_S)
        if last and _POD_READ_INCOMPLETE in last.splitlines():
            # A Pod that did not answer this last read never will once the session is deleted, so
            # its loss is final: no later read of another sandbox may clear it.
            last = last.rstrip(b"\n") + b'\n{"incomplete": true}\n'
        _keep(scan_id, last)
        kept = True
        try:
            await client.delete(bundle["session"])
            logger.info("Cleaned up sandbox session for scan %s", scan_id)
        except Exception:
            logger.exception(
                "cleanup(%s): client.delete raised; container may need manual reaping",
                scan_id,
            )

        docker_client = getattr(client, "docker_client", None)
        if docker_client is not None:
            try:
                docker_client.close()
            except Exception:  # noqa: BLE001
                logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)
    finally:
        if not kept:
            # The bundle is already popped from _SESSION_CACHE, so nothing else will ever read or
            # keep this scan's final record for it. A cancellation landing anywhere above before
            # _keep ran (the proxy close, the auth purge, or the read itself) must not let a
            # later caller read this as a confirmed, clean zero - the same loss the None marker
            # above already covers, just arriving here instead of from a failed read.
            _keep(scan_id, None)
        if heartbeat is not None:
            with contextlib.suppress(Exception):
                await heartbeat.stop()
    return True
