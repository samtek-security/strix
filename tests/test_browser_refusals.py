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
