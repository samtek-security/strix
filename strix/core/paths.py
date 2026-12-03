# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Run directory path helpers."""

from __future__ import annotations

from contextvars import ContextVar
from pathlib import Path


RUNS_DIR_NAME = "recon_runs"
RUNTIME_STATE_DIR_NAME = ".state"
HEARTBEAT_DIR_NAME = ".heartbeats"
RUN_RECORD_FILENAME = "run.json"


def run_dir_for(run_name: str, *, cwd: Path | None = None) -> Path:
    base = cwd or Path.cwd()
    return base / RUNS_DIR_NAME / run_name


_prepared_dir: ContextVar[tuple[Path, int, int] | None] = ContextVar(
    "prepared_run_dir", default=None
)


def reserve_new_run_dir(path: Path) -> None:
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise ValueError("retained run directory is read-only") from exc
    st = path.lstat()
    _prepared_dir.set((path.absolute(), st.st_dev, st.st_ino))


def claim_run_state(path: Path, state: Path) -> None:
    ticket = _prepared_dir.get()
    _prepared_dir.set(None)
    path.mkdir(parents=True, exist_ok=True)
    st = path.lstat()
    if path.is_symlink() or (
        ticket != (path.absolute(), st.st_dev, st.st_ino) and any(path.iterdir())
    ):
        raise ValueError("session resume is disabled; retained run directory is read-only")
    try:
        state.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise ValueError("session resume is disabled; retained state is read-only") from exc


def heartbeat_dir(run_dir: Path) -> Path:
    """Where a run's sandbox heartbeat files live: beside its run directory, not inside it.

    A cold retry clears the run directory. The previous attempt's heartbeat must stay readable, or
    the orphan reaper cannot see that its owner is dead and waits out the TTL instead.
    """
    return run_dir.parent / HEARTBEAT_DIR_NAME / run_dir.name


def runtime_state_dir(run_dir: Path) -> Path:
    return run_dir / RUNTIME_STATE_DIR_NAME


def run_record_path(run_dir: Path) -> Path:
    return run_dir / RUN_RECORD_FILENAME


def runs_base_dir(*, cwd: Path | None = None) -> Path:
    base = cwd or Path.cwd()
    return base / RUNS_DIR_NAME


def latest_run_dir(*, cwd: Path | None = None) -> Path | None:
    base = runs_base_dir(cwd=cwd)
    if not base.is_dir():
        return None
    candidates = [child for child in base.iterdir() if run_record_path(child).is_file()]
    if not candidates:
        return None
    # run.json is rewritten on status/end changes, so its mtime tracks activity
    # more reliably than the directory mtime (a live run sorts to the top).
    return max(candidates, key=lambda child: run_record_path(child).stat().st_mtime)
