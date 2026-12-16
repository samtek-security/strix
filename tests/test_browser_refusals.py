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
    ]
    assert "k=v" not in record.read_text()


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
