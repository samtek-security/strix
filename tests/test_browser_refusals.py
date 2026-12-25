# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The browser's refusal listener answers 403 and records where the request was going."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from strix.runtime import session_manager
from strix.runtime.browser_scope import RECORD_READ_LIMIT, read_record_command


if TYPE_CHECKING:
    from types import ModuleType


SCRIPT = Path(__file__).resolve().parents[1] / "containers" / "browser-refusals.py"


@pytest.fixture(autouse=True)
def _fresh_session_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that collects without tearing down (no cleanup() call) leaves its fake session in
    _SESSION_CACHE; neither this test's own leftovers nor an earlier one's may reach another
    test, in this module or any other that runs after it."""
    monkeypatch.setattr(session_manager, "_SESSION_CACHE", {})


def _listener() -> ModuleType:
    spec = importlib.util.spec_from_file_location("browser_refusals", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("line", "target"),
    [
        ("CONNECT evil.test:443 HTTP/1.1", {"scheme": "connect", "host": "evil.test", "port": 443}),
        (
            "GET http://Evil.Test:8000/a?token=s3cret HTTP/1.1",
            {"scheme": "http", "host": "evil.test", "port": 8000},
        ),
        ("GET http://user:pw@evil.test/ HTTP/1.1", {"scheme": "http", "host": "evil.test"}),
        (
            "GET http://[2001:db8::1]:80/x HTTP/1.1",
            {"scheme": "http", "host": "[2001:db8::1]", "port": 80},
        ),
        ("GET /relative HTTP/1.1", {"scheme": "invalid"}),
        ("GET http://ev il/ HTTP/1.1", {"scheme": "invalid"}),
        ("CONNECT \x1b[31m:1 HTTP/1.1", {"scheme": "connect", "host": "invalid"}),
        ("garbage", {"scheme": "invalid"}),
    ],
)
def test_a_record_names_scheme_host_and_port_only(line: str, target: dict[str, object]) -> None:
    assert _listener().target_of(line) == target


def test_requests_are_refused_and_recorded(tmp_path: Path) -> None:
    listener = _listener()
    record = tmp_path / "refusals.jsonl"

    async def run() -> list[bytes]:
        recorder = listener.Recorder(str(record))
        server = await asyncio.start_server(recorder.handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        replies = []
        for request in (
            b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n",
            b"GET http://evil.test/p?k=v HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            # A request line past the read limit is cut there and still refused and recorded.
            b"GET http://long.test:8080/" + b"a" * 20000 + b"?k=v HTTP/1.1\r\n\r\n",
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(request)
            await writer.drain()
            replies.append(await reader.read())
            writer.close()
        server.close()
        await server.wait_closed()
        return replies

    replies = asyncio.run(run())
    assert all(r.startswith(b"HTTP/1.1 403 ") for r in replies)
    lines = [json.loads(x) for x in record.read_text().splitlines()]
    assert [(x["outcome"], x["scheme"], x["host"], x.get("port")) for x in lines] == [
        ("refused", "connect", "evil.test", 443),
        ("refused", "http", "evil.test", None),
        ("refused", "http", "long.test", 8080),
    ]
    assert "k=v" not in record.read_text()


def test_a_connection_that_sends_nothing_records_nothing(tmp_path: Path) -> None:
    listener = _listener()
    record = tmp_path / "refusals.jsonl"

    async def run() -> None:
        recorder = listener.Recorder(str(record))
        server = await asyncio.start_server(recorder.handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.2)
        server.close()
        await server.wait_closed()

    asyncio.run(run())
    assert not record.exists()


def test_the_record_file_stops_growing_at_its_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    listener = _listener()
    monkeypatch.setattr(listener, "MAX_RECORDS", 3)
    recorder = listener.Recorder(str(tmp_path / "r.jsonl"))
    for _ in range(5):
        recorder.record({"scheme": "connect", "host": "evil.test", "port": 443})
    lines = [json.loads(x) for x in (tmp_path / "r.jsonl").read_text().splitlines()]
    assert len(lines) == 3
    assert lines[-1]["truncated"] is True
    assert recorder.count == 5


@pytest.mark.parametrize(
    ("make", "expected"),
    [
        (lambda p: p.write_bytes(b"x" * 10), b"x" * 10),
        (lambda p: p.write_bytes(b"x" * (RECORD_READ_LIMIT + 5)), b"x" * RECORD_READ_LIMIT),
        (lambda p: p.mkdir(), b""),
        (os.mkfifo, b""),
        (lambda p: p.symlink_to("/etc/hostname"), b""),
        (lambda _p: None, b""),
    ],
    ids=["small", "oversized", "directory", "fifo", "symlink", "missing"],
)
def test_reading_a_record_is_bounded_and_takes_only_a_regular_file(
    tmp_path: Path, make: Any, expected: bytes
) -> None:
    path = tmp_path / "record.jsonl"
    make(path)
    done = subprocess.run(  # noqa: S603
        read_record_command(str(path)), capture_output=True, timeout=30, check=False
    )
    assert done.stdout == expected


class _RecordingClient:
    def __init__(self, record: bytes | BaseException) -> None:
        self.record, self.deleted = record, False

    async def browser_refusals(self, _session: object) -> bytes:
        assert not self.deleted, "the record has to be read before the sandbox goes"
        if isinstance(self.record, BaseException):
            raise self.record
        return self.record

    async def delete(self, _session: object) -> None:
        self.deleted = True


@pytest.mark.asyncio
async def test_teardown_keeps_the_record_for_whoever_tears_the_sandbox_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    for record in (b'{"a": 1}\n', b'{"b": 2}\n'):
        client = _RecordingClient(record)
        session_manager._SESSION_CACHE["scan-1"] = {"client": client, "session": object()}
        await session_manager.cleanup("scan-1")
        assert client.deleted
    # A retried scan's sandboxes add up; taking the record empties it.
    assert session_manager.take_browser_refusals("scan-1") == b'{"a": 1}\n{"b": 2}\n'
    assert session_manager.take_browser_refusals("scan-1") == b""


@pytest.mark.asyncio
async def test_a_record_that_cannot_be_read_never_stops_the_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS_READ_S", 0.05)

    class _Hangs(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            await asyncio.sleep(60)
            return b""

    for client in (_RecordingClient(RuntimeError("exec failed")), _Hangs(b"")):
        session_manager._SESSION_CACHE["scan-2"] = {"client": client, "session": object()}
        await asyncio.wait_for(session_manager.cleanup("scan-2"), 5)
        assert client.deleted
    # Neither client's read ever succeeded, and the cache entry is gone once cleanup pops it:
    # a bare b"" here would read as a confirmed, clean record to whoever asks next, though no one
    # ever read it. The marker says so instead.
    kept = session_manager.take_browser_refusals("scan-2").splitlines()
    assert kept and all(json.loads(line) == {"incomplete": True} for line in kept)


@pytest.mark.asyncio
async def test_kept_records_are_bounded_in_number(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    for i in range(session_manager._BROWSER_REFUSALS_KEPT + 3):
        session_manager._SESSION_CACHE[f"s{i}"] = {
            "client": _RecordingClient(b"x\n"),
            "session": object(),
        }
        await session_manager.cleanup(f"s{i}")
    assert len(session_manager._BROWSER_REFUSALS) == session_manager._BROWSER_REFUSALS_KEPT
    assert session_manager.take_browser_refusals("s0") == b""


@pytest.mark.asyncio
async def test_a_collected_record_is_not_kept_again_by_the_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-3": b'{"kept": 1}\n'})
    client = _RecordingClient(b'{"live": 1}\n')
    session_manager._SESSION_CACHE["scan-3"] = {"client": client, "session": object()}
    collected = await session_manager.collect_browser_refusals("scan-3")
    assert collected == b'{"kept": 1}\n{"live": 1}\n'
    await session_manager.cleanup("scan-3")
    assert client.deleted
    assert session_manager.take_browser_refusals("scan-3") == b""


@pytest.mark.asyncio
async def test_a_hung_record_read_leaves_the_delete_inside_a_ten_second_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The elapsed-stop path gives the whole cleanup 10 s; the record read must not use it up."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _Hangs(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            await asyncio.sleep(60)
            return b""

    client = _Hangs(b"")
    session_manager._SESSION_CACHE["scan-4"] = {"client": client, "session": object()}
    await asyncio.wait_for(session_manager.cleanup("scan-4"), 10)
    assert client.deleted


def test_trimming_kept_records_keeps_whole_lines_and_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    monkeypatch.setattr(session_manager.browser_scope, "RECORD_READ_LIMIT", 20)
    for i in range(5):
        session_manager._keep("scan-5", b'{"n": %d}\n' % i)
    lines = session_manager.take_browser_refusals("scan-5").splitlines()
    assert lines[0] == b'{"truncated": true}'
    # Every line left parses, and what is left is the newest records, in order.
    kept = [json.loads(x)["n"] for x in lines[1:]]
    assert kept == list(range(5 - len(kept), 5)) and 0 < len(kept) < 5


@pytest.mark.asyncio
async def test_a_failed_live_read_is_tried_again_at_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _FailsOnce(_RecordingClient):
        calls = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            if type(self).calls == 1:
                raise OSError("daemon busy")
            return b'{"live": 1}\n'

    client = _FailsOnce(b"")
    session_manager._SESSION_CACHE["scan-6"] = {"client": client, "session": object()}
    assert await session_manager.collect_browser_refusals("scan-6") == b""
    await session_manager.cleanup("scan-6")
    assert session_manager.take_browser_refusals("scan-6") == b'{"live": 1}\n'


@pytest.mark.asyncio
async def test_a_failed_cleanup_read_still_reaches_a_later_collection_as_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """cleanup() pops the cache entry before its own retry runs: once that retry also fails,
    nothing else keeps the bundle around for a later caller to notice. A later
    collect_browser_refusals for the same scan must still see that the record was not read,
    not a record that reads as confirmed and empty."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    client = _RecordingClient(RuntimeError("exec failed"))
    session_manager._SESSION_CACHE["scan-8"] = {"client": client, "session": object()}
    await session_manager.cleanup("scan-8")
    assert client.deleted
    assert "scan-8" not in session_manager._SESSION_CACHE

    collected = await session_manager.collect_browser_refusals("scan-8")
    assert collected, "a failed cleanup read must not vanish as a clean, empty collection"
    assert all(json.loads(line) == {"incomplete": True} for line in collected.splitlines())


@pytest.mark.asyncio
async def test_a_cancelled_collection_leaves_the_kept_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-7": b'{"kept": 1}\n'})

    class _Slow(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            await asyncio.sleep(60)
            return b""

    session_manager._SESSION_CACHE["scan-7"] = {"client": _Slow(b""), "session": object()}
    task = asyncio.ensure_future(session_manager.collect_browser_refusals("scan-7"))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    session_manager._SESSION_CACHE.pop("scan-7")
    assert session_manager.take_browser_refusals("scan-7") == b'{"kept": 1}\n'


@pytest.mark.asyncio
async def test_a_partial_pod_read_gets_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """K8sSandboxClient.browser_refusals can answer for only one of a session's Pods and still
    return normally, marked with pod_read_incomplete rather than raising. That must never be
    marked fully read: the Pod that did not answer still has a chance to on a later call."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _OnePodOnly(_RecordingClient):
        calls = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            return b'{"a": 1}\n{"pod_read_incomplete": true}\n'

    client = _OnePodOnly(b"")
    session_manager._SESSION_CACHE["scan-9"] = {"client": client, "session": object()}
    first = await session_manager.collect_browser_refusals("scan-9")
    assert json.loads(first.splitlines()[0]) == {"a": 1}
    assert any(_is_incomplete(line) for line in first.splitlines())
    # Not marked read: a second collection still tries the Pod that never answered.
    second = await session_manager.collect_browser_refusals("scan-9")
    assert client.calls == 2
    assert any(_is_incomplete(line) for line in second.splitlines())


@pytest.mark.asyncio
async def test_a_full_pod_read_returns_each_line_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _BothPods(_RecordingClient):
        calls = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            return b'{"a": 1}\n{"b": 1}\n'

    client = _BothPods(b"")
    bundle = {"client": client, "session": object()}
    session_manager._SESSION_CACHE["scan-10"] = bundle
    first = await session_manager.collect_browser_refusals("scan-10")
    assert [json.loads(line) for line in first.splitlines()] == [{"a": 1}, {"b": 1}]
    assert bundle.get("_browser_refusals_read") is True
    # Read again, since the browser may have refused more since, but nothing is returned twice.
    second = await session_manager.collect_browser_refusals("scan-10")
    assert client.calls == 2
    assert second == b""


@pytest.mark.asyncio
async def test_a_refusal_after_a_collection_is_kept_by_the_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    client = _RecordingClient(b'{"early": 1}\n')
    session_manager._SESSION_CACHE["scan-late"] = {"client": client, "session": object()}
    assert await session_manager.collect_browser_refusals("scan-late") == b'{"early": 1}\n'
    # The browser refuses one more request before the sandbox goes.
    client.record = b'{"early": 1}\n{"late": 1}\n'
    await session_manager.cleanup("scan-late")
    assert client.deleted
    assert session_manager.take_browser_refusals("scan-late") == b'{"late": 1}\n'


@pytest.mark.asyncio
async def test_a_pod_that_already_answered_is_never_counted_twice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The agent Pod answers on both reads with the same line (its file, read again); the worker
    Pod only answers on the second. The agent's line must appear in the combined record once."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _WorkerCatchesUp(_RecordingClient):
        calls = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            if type(self).calls == 1:
                return b'{"agent": 1}\n{"pod_read_incomplete": true}\n'
            return b'{"agent": 1}\n{"worker": 1}\n'

    client = _WorkerCatchesUp(b"")
    session_manager._SESSION_CACHE["scan-11"] = {"client": client, "session": object()}
    first = await session_manager.collect_browser_refusals("scan-11")
    second = await session_manager.collect_browser_refusals("scan-11")
    combined = first.splitlines() + second.splitlines()
    agent_lines = [line for line in combined if line == b'{"agent": 1}']
    worker_lines = [line for line in combined if line == b'{"worker": 1}']
    assert len(agent_lines) == 1, "the agent Pod's own record must not be counted twice"
    assert len(worker_lines) == 1
    assert client.calls == 2


def _is_incomplete(line: bytes) -> bool:
    return json.loads(line) == {"pod_read_incomplete": True}


@pytest.mark.asyncio
async def test_alternating_pods_are_each_counted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pod A answers alone, then Pod B answers alone, then both answer together. Round 2's P2:
    a partial read that only remembers its own lines, not the running total, forgets Pod A was
    already counted once Pod B's turn replaces it on the bundle."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _AlternatingPods(_RecordingClient):
        calls = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            if type(self).calls == 1:
                return b'{"a": 1}\n{"pod_read_incomplete": true}\n'
            if type(self).calls == 2:
                return b'{"b": 1}\n{"pod_read_incomplete": true}\n'
            return b'{"a": 1}\n{"b": 1}\n'

    client = _AlternatingPods(b"")
    session_manager._SESSION_CACHE["scan-12"] = {"client": client, "session": object()}
    collected = b""
    for _ in range(3):
        collected += await session_manager.collect_browser_refusals("scan-12")
    lines = [line for line in collected.splitlines() if not _is_incomplete(line)]
    assert lines.count(b'{"a": 1}') == 1
    assert lines.count(b'{"b": 1}') == 1
    assert client.calls == 3


@pytest.mark.asyncio
async def test_a_genuine_repeated_refusal_is_not_dropped_as_a_duplicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The listener's own timestamp is whole-second, so two distinct refusals of the same
    destination inside one second are byte-identical lines. Round 2's P2: a membership check
    drops every matching line, not just the ones already counted, so the second, genuine
    occurrence in the complete read is lost along with the one re-read from the partial."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _RepeatedRefusal(_RecordingClient):
        calls = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            if type(self).calls == 1:
                return b'{"a": 1}\n{"pod_read_incomplete": true}\n'
            # The same line occurs twice now: the one already counted, plus one genuinely new.
            return b'{"a": 1}\n{"a": 1}\n'

    client = _RepeatedRefusal(b"")
    session_manager._SESSION_CACHE["scan-13"] = {"client": client, "session": object()}
    collected = b""
    for _ in range(2):
        collected += await session_manager.collect_browser_refusals("scan-13")
    lines = [line for line in collected.splitlines() if not _is_incomplete(line)]
    assert lines.count(b'{"a": 1}') == 2


@pytest.mark.asyncio
async def test_a_complete_read_keeps_its_own_line_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 2's P2: rebuilding the output from a Counter groups identical lines by first
    occurrence (A, B, A becomes A, A, B), even on an ordinary first read with nothing already
    counted. _keep()'s own size cap trims from the front, so a regrouped record can discard a
    newer event before an older one."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _Ordered(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            return b'{"a": 1}\n{"b": 1}\n{"a": 1}\n'

    session_manager._SESSION_CACHE["scan-14"] = {"client": _Ordered(b""), "session": object()}
    collected = await session_manager.collect_browser_refusals("scan-14")
    assert collected.splitlines() == [b'{"a": 1}', b'{"b": 1}', b'{"a": 1}']


@pytest.mark.asyncio
async def test_a_malformed_record_never_skips_the_sandbox_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round 3's P2: deeply nested JSON raises RecursionError, not ValueError, from
    json.loads. That ran unguarded during cleanup, after the session cache entry was already
    gone, so it would have skipped client.delete entirely."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    deeply_nested = ("[" * 10000) + ("]" * 10000)
    client = _RecordingClient(deeply_nested.encode() + b"\n")
    session_manager._SESSION_CACHE["scan-15"] = {"client": client, "session": object()}
    await session_manager.cleanup("scan-15")
    assert client.deleted


@pytest.mark.asyncio
async def test_concurrent_reads_never_lose_or_double_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round 5's and round 6's P2s: collect_browser_refusals() and cleanup() can both enter the
    reader for the same bundle before either finishes. Reconciling two independently-read
    snapshots after the fact can either drop a genuine new refusal (discard the slower one
    outright) or double an old one (merge both blindly). Serialize on the bundle's own lock
    instead: launched together, the two calls still run one at a time, the same as two
    sequential calls would, so between them "b" is counted exactly once and "a" (already
    counted by the read below) is not counted again."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _Overlapping(_RecordingClient):
        calls = 0
        inside = 0
        most_inside = 0

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).calls += 1
            if type(self).calls == 1:
                return b'{"a": 1}\n{"pod_read_incomplete": true}\n'
            type(self).inside += 1
            type(self).most_inside = max(type(self).most_inside, type(self).inside)
            # Give the other concurrent caller, if it is not serialized behind the lock, a
            # chance to enter here too before this one returns.
            await asyncio.sleep(0.05)
            type(self).inside -= 1
            return b'{"a": 1}\n{"b": 1}\n'

    client = _Overlapping(b"")
    session_manager._SESSION_CACHE["scan-16"] = {"client": client, "session": object()}
    first = await session_manager.collect_browser_refusals("scan-16")
    assert any(_is_incomplete(line) for line in first.splitlines())

    one, two = await asyncio.gather(
        session_manager.collect_browser_refusals("scan-16"),
        session_manager.collect_browser_refusals("scan-16"),
    )
    combined = [line for line in (one.splitlines() + two.splitlines()) if not _is_incomplete(line)]
    assert combined.count(b'{"b": 1}') == 1
    assert combined.count(b'{"a": 1}') == 0
    assert client.calls == 3
    assert client.most_inside == 1, "the lock must serialize the two concurrent calls' own reads"


@pytest.mark.asyncio
async def test_cleanup_does_not_wait_past_its_own_deadline_for_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round 7's P1: the lock wait itself was not bounded, so a long concurrent collection could
    hold cleanup() past its own short read deadline and delay client.delete(). cleanup's deadline
    must cover the lock wait together with the read, not the read alone."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS_READ_S", 0.05)
    release_slow_read = asyncio.Event()

    class _HoldsTheLock(_RecordingClient):
        entered_slow_read = asyncio.Event()

        async def browser_refusals(self, _session: object) -> bytes:
            type(self).entered_slow_read.set()
            await release_slow_read.wait()
            return b""

    client = _HoldsTheLock(b"")
    bundle = {"client": client, "session": object()}
    session_manager._SESSION_CACHE["scan-17"] = bundle
    slow_collection = asyncio.ensure_future(session_manager.collect_browser_refusals("scan-17"))
    await client.entered_slow_read.wait()

    # cleanup's own 0.05 s deadline must be honored even though the lock is held far longer.
    await asyncio.wait_for(session_manager.cleanup("scan-17"), timeout=1.0)
    assert client.deleted
    # round 6 review: the failure path (no lock to wait for - its own read never got that far)
    # still marks the record unread, so a later collection tries the live sandbox again rather
    # than trusting a read that never happened.
    assert bundle["_browser_refusals_read"] is False

    release_slow_read.set()
    await slow_collection


@pytest.mark.asyncio
async def test_a_partial_read_at_teardown_is_kept_as_a_final_loss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The teardown's read is the last this sandbox gets. A Pod that did not answer it is lost for
    good once the session is deleted, so the kept record carries the marker no later clean read
    of another sandbox can clear."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    client = _RecordingClient(b'{"a": 1}\n{"pod_read_incomplete": true}\n')
    session_manager._SESSION_CACHE["scan-final"] = {"client": client, "session": object()}
    await session_manager.cleanup("scan-final")
    assert client.deleted
    record = session_manager.take_browser_refusals("scan-final")
    kept = [json.loads(line) for line in record.splitlines()]
    assert {"a": 1} in kept and {"incomplete": True} in kept


@pytest.mark.asyncio
async def test_a_complete_read_at_teardown_marks_no_loss(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    client = _RecordingClient(b'{"a": 1}\n')
    session_manager._SESSION_CACHE["scan-clean"] = {"client": client, "session": object()}
    await session_manager.cleanup("scan-clean")
    assert session_manager.take_browser_refusals("scan-clean") == b'{"a": 1}\n'


@pytest.mark.asyncio
async def test_a_failed_or_partial_read_after_a_complete_one_clears_the_read_mark(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mark says the latest read was complete. A caller that checks it after dropping an
    earlier launch's record must not take a failed or partial drop for a complete one."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    client = _RecordingClient(b'{"a": 1}\n')
    bundle = {"client": client, "session": object()}
    session_manager._SESSION_CACHE["scan-mark"] = bundle
    await session_manager.collect_browser_refusals("scan-mark")
    assert bundle["_browser_refusals_read"] is True
    client.record = RuntimeError("exec failed")
    await session_manager.collect_browser_refusals("scan-mark")
    assert bundle["_browser_refusals_read"] is False
    client.record = b'{"a": 1}\n'
    await session_manager.collect_browser_refusals("scan-mark")
    assert bundle["_browser_refusals_read"] is True
    client.record = b'{"a": 1}\n{"pod_read_incomplete": true}\n'
    await session_manager.collect_browser_refusals("scan-mark")
    assert bundle["_browser_refusals_read"] is False
    session_manager._SESSION_CACHE.pop("scan-mark", None)


def _always_current() -> bool:
    return True


def _never_current() -> bool:
    return False


def test_take_browser_refusals_with_no_guard_stays_unconditional(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Backward compatibility: a caller that asks nothing about currency (``is_current`` omitted,
    the default) gets the same unconditional take every caller before this guard existed did."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-take": b'{"kept": 1}\n'})
    assert session_manager.take_browser_refusals("scan-take") == b'{"kept": 1}\n'


def test_take_browser_refusals_honors_a_refusing_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """recon#4856: a stale attempt's own take must not consume records a current attempt has not
    read yet - the record stays for whichever attempt the guard confirms as current."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-take-2": b'{"kept": 1}\n'})
    with pytest.raises(session_manager.SessionNotCurrentError):
        session_manager.take_browser_refusals("scan-take-2", is_current=_never_current)
    assert session_manager._BROWSER_REFUSALS["scan-take-2"] == b'{"kept": 1}\n'  # never popped
    assert (
        session_manager.take_browser_refusals("scan-take-2", is_current=_always_current)
        == b'{"kept": 1}\n'
    )


@pytest.mark.asyncio
async def test_collect_browser_refusals_refuses_the_take_when_the_guard_says_no(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """recon#4856: a caller-side recheck before calling collect_browser_refusals cannot close the
    ownership race by itself, because the live sandbox read inside it is real time a newer attempt
    can take the scan over in. A refusal must raise, not silently hand a stale caller someone
    else's record, and - round 1 review - it must not cost the live record either: the read ran
    and would otherwise mark those lines as already returned, unreadable to whoever the guard
    says is actually current. Both the kept and the just-read live record must survive, whole,
    for a legitimate, later collection."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-take-3": b'{"kept": 1}\n'})
    client = _RecordingClient(b'{"live": 1}\n')
    session_manager._SESSION_CACHE["scan-take-3"] = {"client": client, "session": object()}
    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.collect_browser_refusals("scan-take-3", is_current=_never_current)
    # Nothing was taken, and the live read's own dedup bookkeeping never committed either.
    assert session_manager._BROWSER_REFUSALS["scan-take-3"] == b'{"kept": 1}\n'
    assert "_browser_refusals_seen" not in session_manager._SESSION_CACHE["scan-take-3"]
    # The next, legitimate call gets everything: the kept record the refused take left alone, and
    # the live line the refused read never marked seen.
    collected = await session_manager.collect_browser_refusals(
        "scan-take-3", is_current=_always_current
    )
    assert collected == b'{"kept": 1}\n{"live": 1}\n'
    session_manager._SESSION_CACHE.pop("scan-take-3", None)


@pytest.mark.asyncio
async def test_collect_browser_refusals_checks_ownership_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """recon#4856 round 2 review: is_current asks the control plane fresh every call, so two
    separate rechecks (one gating the live read's own dedup commit, one gating the kept take)
    could answer differently from each other - a caller passing the first and failing the second
    would have the live read committed as "already returned" with nothing handed back for it,
    lost for good. A guard that would refuse a second ask must never get the chance to: both
    commits share exactly one answer."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-take-4": b'{"kept": 1}\n'})
    client = _RecordingClient(b'{"live": 1}\n')
    session_manager._SESSION_CACHE["scan-take-4"] = {"client": client, "session": object()}
    calls = []

    def current_once_then_not() -> bool:
        # True on the first ask; a design with two separate rechecks would make a second ask,
        # which this would answer False.
        calls.append(None)
        return len(calls) == 1

    collected = await session_manager.collect_browser_refusals(
        "scan-take-4", is_current=current_once_then_not
    )
    assert collected == b'{"kept": 1}\n{"live": 1}\n'
    assert len(calls) == 1
    session_manager._SESSION_CACHE.pop("scan-take-4", None)


@pytest.mark.asyncio
async def test_collect_browser_refusals_still_returns_kept_records_on_an_ordinary_read_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An is_current refusal (round 1/2 above) must withhold the kept records; an ordinary read
    failure (a daemon hiccup, nothing to do with ownership) must not - that loss predates this
    guard and collect_browser_refusals must still hand back what this attempt is owed."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-take-5": b'{"kept": 1}\n'})
    client = _RecordingClient(RuntimeError("daemon busy"))
    session_manager._SESSION_CACHE["scan-take-5"] = {"client": client, "session": object()}
    collected = await session_manager.collect_browser_refusals(
        "scan-take-5", is_current=_always_current
    )
    assert collected == b'{"kept": 1}\n'
    assert "scan-take-5" not in session_manager._BROWSER_REFUSALS
    session_manager._SESSION_CACHE.pop("scan-take-5", None)


@pytest.mark.asyncio
async def test_a_read_with_no_live_session_never_marks_an_incomplete_read_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """round 3 review: with no live session to read (pending, torn down, or no reader), the read
    must not run any of the live-read bookkeeping - synthesizing an empty record and then marking
    it complete would paper over an earlier read's own incompleteness, which only a later, real
    read may resolve. The guarded take of kept records still runs regardless."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})
    client = _RecordingClient(b'{"a": 1}\n{"pod_read_incomplete": true}\n')
    bundle = {"client": client, "session": object()}
    session_manager._SESSION_CACHE["scan-no-live"] = bundle
    await session_manager.collect_browser_refusals("scan-no-live")
    assert bundle["_browser_refusals_read"] is False
    # The sandbox is gone: nothing left to read live.
    bundle["session"] = None
    collected = await session_manager.collect_browser_refusals("scan-no-live")
    assert collected == b""
    assert bundle["_browser_refusals_read"] is False  # still the prior read's own answer
    session_manager._SESSION_CACHE.pop("scan-no-live", None)


@pytest.mark.asyncio
async def test_a_read_with_no_live_session_still_takes_non_empty_kept_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """round 5 review: the other no-live-session test above only ever pops an empty
    _BROWSER_REFUSALS dict, so a regression that skipped the guarded take on this branch (only
    the bookkeeping is supposed to be skipped, never the take) would still pass it. Kept records
    must come back whole when there is nothing live to combine them with."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-no-live-2": b'{"kept": 1}\n'})
    bundle = {"client": _RecordingClient(b""), "session": None}
    session_manager._SESSION_CACHE["scan-no-live-2"] = bundle
    collected = await session_manager.collect_browser_refusals("scan-no-live-2")
    assert collected == b'{"kept": 1}\n'
    assert "_browser_refusals_read" not in bundle  # no live read ran, so nothing was marked
    session_manager._SESSION_CACHE.pop("scan-no-live-2", None)


@pytest.mark.asyncio
async def test_a_failed_read_refused_by_the_guard_leaves_the_mark_and_kept_records_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """round 3 review: an ordinary read failure checks the guard once, before either of the two
    writes that follow it (clearing the read mark, taking the kept records). Checking twice, or
    writing before checking, could let a stale caller clear a current attempt's mark on its way
    to a take the same single check would have refused outright."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-fail": b'{"kept": 1}\n'})
    client = _RecordingClient(RuntimeError("daemon busy"))
    bundle = {"client": client, "session": object(), "_browser_refusals_read": True}
    session_manager._SESSION_CACHE["scan-fail"] = bundle
    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.collect_browser_refusals("scan-fail", is_current=_never_current)
    assert bundle["_browser_refusals_read"] is True  # never cleared
    assert session_manager._BROWSER_REFUSALS["scan-fail"] == b'{"kept": 1}\n'  # never taken
    session_manager._SESSION_CACHE.pop("scan-fail", None)


@pytest.mark.asyncio
async def test_a_failed_read_allowed_by_the_guard_still_clears_the_mark_and_takes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The other side of the refusal above: a guard that allows still clears the read mark and
    hands back the kept records, asking the guard exactly once to do both."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-fail-2": b'{"kept": 1}\n'})
    client = _RecordingClient(RuntimeError("daemon busy"))
    bundle = {"client": client, "session": object(), "_browser_refusals_read": True}
    session_manager._SESSION_CACHE["scan-fail-2"] = bundle
    calls = []

    def current_once() -> bool:
        calls.append(None)
        return True

    collected = await session_manager.collect_browser_refusals(
        "scan-fail-2", is_current=current_once
    )
    assert collected == b'{"kept": 1}\n'
    assert bundle["_browser_refusals_read"] is False
    assert len(calls) == 1
    session_manager._SESSION_CACHE.pop("scan-fail-2", None)


@pytest.mark.asyncio
async def test_a_guard_that_turns_during_the_live_read_is_asked_after_it_returns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The success path's single post-read check must see is_current's answer as of when the
    live read actually returned, not a value cached from before awaiting reader(session) - a
    confirmed supersede can land for the whole span of that await. A check moved before the await
    would still see the stale True and go on to commit the dedup state and the take regardless."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-flip-ok": b'{"kept": 1}\n'})
    current = {"v": True}

    class _TurnsDuringTheRead(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            result = await super().browser_refusals(_session)
            current["v"] = False  # the confirmed supersede lands while this read is in flight
            return result

    session_manager._SESSION_CACHE["scan-flip-ok"] = {
        "client": _TurnsDuringTheRead(b'{"live": 1}\n'),
        "session": object(),
    }
    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.collect_browser_refusals(
            "scan-flip-ok", is_current=lambda: current["v"]
        )
    assert session_manager._BROWSER_REFUSALS["scan-flip-ok"] == b'{"kept": 1}\n'  # never popped
    assert "_browser_refusals_seen" not in session_manager._SESSION_CACHE["scan-flip-ok"]
    session_manager._SESSION_CACHE.pop("scan-flip-ok", None)


@pytest.mark.asyncio
async def test_a_guard_that_turns_during_a_read_that_raises_is_asked_after_it_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same timing requirement on the failure path's own single check: is_current must be asked
    for its answer as of when the failed read actually raised, not a value cached from before
    awaiting reader(session). A check moved before the await would still see the stale True and
    go on to clear the read mark and take the kept records regardless."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-flip-fail": b'{"kept": 1}\n'})
    current = {"v": True}

    class _TurnsThenRaises(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            current["v"] = False  # the confirmed supersede lands while this read is in flight
            return await super().browser_refusals(_session)

    bundle = {
        "client": _TurnsThenRaises(RuntimeError("daemon busy")),
        "session": object(),
        "_browser_refusals_read": True,
    }
    session_manager._SESSION_CACHE["scan-flip-fail"] = bundle
    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.collect_browser_refusals(
            "scan-flip-fail", is_current=lambda: current["v"]
        )
    assert bundle["_browser_refusals_read"] is True  # never cleared
    assert session_manager._BROWSER_REFUSALS["scan-flip-fail"] == b'{"kept": 1}\n'  # never taken
    session_manager._SESSION_CACHE.pop("scan-flip-fail", None)


@pytest.mark.asyncio
async def test_collect_browser_refusals_with_no_cached_session_honors_a_refusing_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No bundle at all (never launched, or an earlier teardown already dropped it): the only
    destructive step is the pop take_browser_refusals already guards on its own, and this path
    must go through that guard too, not read as an unconditional clean take."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-none": b'{"kept": 1}\n'})
    session_manager._SESSION_CACHE.pop("scan-none", None)
    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.collect_browser_refusals("scan-none", is_current=_never_current)
    assert session_manager._BROWSER_REFUSALS["scan-none"] == b'{"kept": 1}\n'  # never popped


@pytest.mark.asyncio
async def test_collect_browser_refusals_with_a_cached_bundle_but_no_live_session_honors_a_refusing_guard(  # noqa: E501
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bundle IS cached (so the no-bundle shortcut above does not apply), but it has no live
    session to read (torn down, or still coming up): the take still runs inside
    _read_browser_refusals' own locked section, under the SAME guard, not take_browser_refusals'
    separate one. A refusal there must still withhold the kept records."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-nolive": b'{"kept": 1}\n'})
    session_manager._SESSION_CACHE["scan-nolive"] = {
        "client": _RecordingClient(b""),
        "session": None,
    }
    with pytest.raises(session_manager.SessionNotCurrentError):
        await session_manager.collect_browser_refusals("scan-nolive", is_current=_never_current)
    assert session_manager._BROWSER_REFUSALS["scan-nolive"] == b'{"kept": 1}\n'  # never popped
    session_manager._SESSION_CACHE.pop("scan-nolive", None)


@pytest.mark.asyncio
async def test_a_failed_read_on_an_already_evicted_bundle_adds_an_incomplete_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ordinary read failure normally just clears the read mark on its own bundle
    (``bundle["_browser_refusals_read"] = False``), which a caller still holding that same dict
    can see. If something else (a concurrent cleanup()) has already popped this scan_id's bundle
    out of ``_SESSION_CACHE`` by the time the failure is handled, that mark lands on a dict
    nobody will ever read again, and collect_browser_refusals must not then hand back the kept
    records as a confirmed, clean set: the live read it was also supposed to add never came
    back."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {"scan-evicted": b'{"kept": 1}\n'})
    bundle = {
        "client": _RecordingClient(RuntimeError("daemon busy")),
        "session": object(),
    }
    session_manager._SESSION_CACHE["scan-evicted"] = bundle
    # Simulate a concurrent cleanup() racing in and popping this exact bundle out from under
    # the read before its own failure is handled.
    session_manager._SESSION_CACHE.pop("scan-evicted", None)
    collected = await session_manager._read_browser_refusals(
        "scan-evicted", bundle, 5.0, also_take=True
    )
    lines = [json.loads(line) for line in collected.splitlines()]
    assert {"kept": 1} in lines
    assert {"incomplete": True} in lines


@pytest.mark.asyncio
async def test_a_cancelled_cleanup_still_marks_the_record_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cleanup() cancelled after it has already popped the bundle out of _SESSION_CACHE - while
    closing the proxy, purging auth state, or reading the record itself - must not let the
    record this bundle's teardown was supposed to keep go completely unmarked: nothing else will
    ever read or keep it for this scan_id again."""
    monkeypatch.setattr(session_manager, "_BROWSER_REFUSALS", {})

    class _HangsForever(_RecordingClient):
        async def browser_refusals(self, _session: object) -> bytes:
            await asyncio.sleep(3600)
            return b""

    client = _HangsForever(b"")
    session_manager._SESSION_CACHE["scan-cancel"] = {"client": client, "session": object()}
    task = asyncio.ensure_future(session_manager.cleanup("scan-cancel"))
    await asyncio.sleep(0)  # let cleanup() start and pop the bundle before cancelling it
    assert "scan-cancel" not in session_manager._SESSION_CACHE
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    kept = session_manager.take_browser_refusals("scan-cancel").splitlines()
    assert kept and all(json.loads(line) == {"incomplete": True} for line in kept)
