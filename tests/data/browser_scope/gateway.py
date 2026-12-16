# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A forwarding proxy standing in for the egress gateway in the browser scope probe."""
# ruff: noqa: INP001  (a script the probe runs inside the image, not a test module)

import asyncio


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    head = await reader.readuntil(b"\r\n\r\n")
    method, target, _version = head.split(b"\r\n", 1)[0].decode().split(" ")
    if method == "CONNECT":
        host, _, port = target.rpartition(":")
        up_reader, up_writer = await asyncio.open_connection(host.strip("[]"), int(port))
        writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
    else:
        authority = target.split("://", 1)[1].split("/", 1)[0]
        host, _, port = (
            authority.rpartition(":")
            if "]:" in authority or authority.count(":") == 1
            else (authority, "", "80")
        )
        up_reader, up_writer = await asyncio.open_connection(host.strip("[]"), int(port))
        up_writer.write(head)
    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


async def main() -> None:
    server = await asyncio.start_server(handle, "127.0.0.1", 3128)
    async with server:
        await server.serve_forever()


asyncio.run(main())
