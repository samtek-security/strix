# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The sandbox browser's refusal listener.

The browser's managed PAC script sends every out-of-scope request here as a proxy request. Each
one is answered 403 and appended to the record file as one JSON line naming the scheme, host and
port, never the path or query, which may carry a credential. If this process is gone the browser
gets a refused connection, so a stopped listener loses records, never scope.

Usage: browser-refusals.py PORT RECORD_FILE
"""
# ruff: noqa: INP001  (a standalone script the image installs, not a package module)

import asyncio
import json
import re
import sys
import time
from pathlib import Path


MAX_RECORDS = 10000
_HEAD_LIMIT = 8192
_HOST = re.compile(r"^(\[[0-9a-fA-F:.]{2,45}\]|[A-Za-z0-9_.-]{1,253})(?::([0-9]{1,5}))?$")
_ABSOLUTE = re.compile(r"^([a-z][a-z0-9+.-]{0,15})://([^/?#@]*@)?([^/?#]*)", re.IGNORECASE)
_RESPONSE = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def target_of(request_line: str) -> dict[str, object]:
    """Scheme, host and port of a proxy request line; ``invalid`` for anything else. A line cut at
    the read limit has lost its version and the end of its URL, never the authority before them."""
    parts = request_line.split(" ")
    if len(parts) not in (2, 3):
        return {"scheme": "invalid"}
    method, target = parts[0].upper(), parts[1]
    if method == "CONNECT":
        scheme, authority = "connect", target
    else:
        absolute = _ABSOLUTE.match(target)
        if not absolute:
            return {"scheme": "invalid"}
        scheme, authority = absolute.group(1).lower(), absolute.group(3)
    host = _HOST.match(authority)
    if not host:
        return {"scheme": scheme, "host": "invalid"}
    port = host.group(2)
    record: dict[str, object] = {"scheme": scheme, "host": host.group(1).lower()}
    if port is not None:
        record["port"] = int(port)
    return record


class Recorder:
    def __init__(self, path: str) -> None:
        self.path = path
        self.count = 0

    def record(self, target: dict[str, object]) -> None:
        self.count += 1
        if self.count > MAX_RECORDS:
            return
        line = {"ts": int(time.time()), "outcome": "refused", **target}
        if self.count == MAX_RECORDS:
            line["truncated"] = True
        with Path(self.path).open("a", encoding="ascii") as out:
            out.write(json.dumps(line, sort_keys=True) + "\n")

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = b""
            # Only the request line's start matters, so a long URL is read up to the limit, not
            # refused: it is a refusal like any other.
            async with asyncio.timeout(10):
                while b"\r\n" not in head and len(head) < _HEAD_LIMIT:
                    chunk = await reader.read(_HEAD_LIMIT - len(head))
                    if not chunk:
                        break
                    head += chunk
            if not head:
                return
            line = head.split(b"\r\n", 1)[0].decode("ascii", "replace").strip()
            self.record(target_of(line))
            writer.write(_RESPONSE)
            await writer.drain()
        except (TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()


async def main(port: int, path: str) -> None:
    recorder = Recorder(path)
    server = await asyncio.start_server(recorder.handle, "127.0.0.1", port, limit=_HEAD_LIMIT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]), sys.argv[2]))
