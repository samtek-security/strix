# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
from __future__ import annotations

import asyncio
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from strix.core.sealed_state import fresh_launch
from strix.core.sessions import open_agent_session


if TYPE_CHECKING:
    from collections.abc import Callable


def _fd_dir() -> Path | None:
    for path in (Path("/proc/self/fd"), Path("/dev/fd")):
        if path.is_dir():
            return path
    return None


def _count_open_fds() -> int | None:
    fd_dir = _fd_dir()
    return None if fd_dir is None else len(list(fd_dir.iterdir()))


def _count_open_fds_to(files: list[Path]) -> int | None:
    """Count the descriptors this process holds on exactly ``files``.

    Matching on inode rather than on the process-wide total keeps the check
    immune to sockets and pipes that unrelated background threads open while
    the test runs.
    """
    fd_dir = _fd_dir()
    if fd_dir is None:
        return None
    wanted = {(stat.st_dev, stat.st_ino) for stat in (path.stat() for path in files)}
    held = 0
    for entry in fd_dir.iterdir():
        try:
            stat = os.fstat(int(entry.name))
        except (OSError, ValueError):
            continue
        if (stat.st_dev, stat.st_ino) in wanted:
            held += 1
    return held


@pytest.mark.asyncio
async def test_sessions_hold_no_descriptors_while_parked(tmp_path: Path) -> None:
    """Descriptor use must track live operations, not the number of sessions.

    The SDK keeps a connection per (session, pool thread) open for the session's
    whole life. An agent parks rather than exits, so its session lives for the
    scan, and fan-out multiplies those handles until the process runs out of file
    descriptors (#1018). A session that is not mid-operation should hold none.
    """
    if _fd_dir() is None:
        pytest.skip("no /proc/self/fd or /dev/fd on this platform")

    db_paths = [tmp_path / f"s{i}.db" for i in range(60)]
    sessions = [open_agent_session(f"a{i}", path) for i, path in enumerate(db_paths)]
    try:
        for _ in range(4):
            await asyncio.gather(
                *(s.add_items([{"role": "user", "content": "x"}]) for s in sessions)
            )
            await asyncio.gather(*(s.get_items() for s in sessions))
        parked = _count_open_fds_to(db_paths)
        # 60 parked sessions, yet none of them holds its database open.
        assert parked == 0, f"parked sessions hold {parked} database descriptors"
    finally:
        for s in sessions:
            s.close()


@pytest.mark.asyncio
async def test_in_flight_descriptors_track_concurrency_not_session_count(
    tmp_path: Path,
) -> None:
    if _fd_dir() is None:
        pytest.skip("no /proc/self/fd or /dev/fd on this platform")

    # The default pool grows with the host's CPU count, and the peak with it.
    workers = 8
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=workers))

    db_paths = [tmp_path / f"s{i}.db" for i in range(200)]
    sessions = [open_agent_session(f"a{i}", path) for i, path in enumerate(db_paths)]
    samples: list[int] = []

    def counting(insert: Callable[..., None]) -> Callable[..., None]:
        # Runs on the worker thread while its connection is open, so the peak
        # does not depend on how fast the filesystem is.
        def wrapper(*args: Any) -> None:
            insert(*args)
            samples.append(cast("int", _count_open_fds_to(db_paths)))

        return wrapper

    try:
        for s in sessions:
            s._insert_items = counting(s._insert_items)  # type: ignore[method-assign]
        for _ in range(4):
            await asyncio.gather(
                *(s.add_items([{"role": "user", "content": "x"}]) for s in sessions)
            )
        # One database per busy worker, doubled because the count is not atomic
        # against other workers opening and closing. Retained connections reach 200+.
        peak = max(samples)
        assert 1 <= peak <= 2 * workers, f"in-flight database descriptors peaked at {peak}"
    finally:
        for s in sessions:
            s.close()


@pytest.mark.asyncio
async def test_history_survives_the_per_operation_connection(tmp_path: Path) -> None:
    session = open_agent_session("agent-1", tmp_path / "agents.db")
    try:
        for i in range(30):
            await session.add_items([{"role": "user", "content": f"m{i}"}])
        items = [cast("dict[str, Any]", i) for i in await session.get_items()]
        assert [i["content"] for i in items] == [f"m{i}" for i in range(30)]
    finally:
        session.close()


@pytest.mark.asyncio
@fresh_launch()
async def test_concurrent_sessions_sharing_one_file_stay_consistent(tmp_path: Path) -> None:
    db = tmp_path / "shared.db"
    sessions = [open_agent_session(f"a{i}", db) for i in range(10)]
    try:
        await asyncio.gather(
            *(s.add_items([{"role": "user", "content": s.session_id}]) for s in sessions)
        )
        # Each session sees only its own row despite sharing the file.
        for s in sessions:
            items = [cast("dict[str, Any]", i) for i in await s.get_items()]
            assert [i["content"] for i in items] == [s.session_id]
    finally:
        for s in sessions:
            s.close()


@pytest.mark.asyncio
async def test_a_closed_session_refuses_operations(tmp_path: Path) -> None:
    session = open_agent_session("agent-1", tmp_path / "agents.db")
    await session.add_items([{"role": "user", "content": "x"}])
    session.close()
    with pytest.raises(RuntimeError, match="closed"):
        await session.add_items([{"role": "user", "content": "y"}])
