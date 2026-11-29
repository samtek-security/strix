from __future__ import annotations

import socket
import struct
import threading
import time
from types import SimpleNamespace

import pytest

from strix.runtime.docker_client import ReconDockerSandboxClient


class FakeAPI:
    def __init__(self, response: bytes):
        self.client, peer = socket.socketpair()
        self.received = b""
        self.created = None

        def serve():
            with peer:
                while chunk := peer.recv(4096):
                    self.received += chunk
                peer.sendall(response)

        self.thread = threading.Thread(target=serve)
        self.thread.start()

    def exec_create(self, container, command, **kwargs):
        self.created = (container, command, kwargs)
        return {"Id": "exec-1"}

    def exec_start(self, exec_id, **kwargs):
        assert exec_id == "exec-1"
        assert kwargs == {"socket": True}
        return self.client

    def exec_inspect(self, exec_id):
        assert exec_id == "exec-1"
        return {"ExitCode": 7}


def frame(stream: int, data: bytes) -> bytes:
    return struct.pack(">BxxxL", stream, len(data)) + data


def test_stdin_is_sent_on_exec_socket_and_output_is_demultiplexed():
    api = FakeAPI(frame(1, b"out") + frame(2, b"err") + frame(1, b"more"))
    client = ReconDockerSandboxClient.__new__(ReconDockerSandboxClient)
    client.docker_client = SimpleNamespace(api=api)
    result = client._gateway_exec_with_stdin(
        SimpleNamespace(id="gateway"), ["reader"], b"canary", 2
    )
    api.thread.join(timeout=2)
    assert api.received == b"canary"
    assert api.created == ("gateway", ["reader"], {"stdin": True, "stdout": True, "stderr": True})
    assert result == (7, (b"outmore", b"err"))
    assert api.client.fileno() == -1


def test_truncated_output_fails_closed():
    api = FakeAPI(frame(1, b"hello")[:-1])
    client = ReconDockerSandboxClient.__new__(ReconDockerSandboxClient)
    client.docker_client = SimpleNamespace(api=api)
    with pytest.raises(RuntimeError, match="truncated frame"):
        client._gateway_exec_with_stdin(SimpleNamespace(id="gateway"), ["reader"], b"", 2)
    api.thread.join(timeout=2)
    assert api.client.fileno() == -1


def test_tls_is_refused_before_creating_exec():
    api = SimpleNamespace(base_url="https://daemon.example:2376")
    client = ReconDockerSandboxClient.__new__(ReconDockerSandboxClient)
    client.docker_client = SimpleNamespace(api=api)
    with pytest.raises(RuntimeError, match="unavailable over TLS"):
        client._gateway_exec_with_stdin(SimpleNamespace(id="gateway"), ["reader"], b"secret", 2)


def test_expired_create_never_starts_exec():
    def create(*_args, **_kwargs):
        time.sleep(0.03)
        return {"Id": "exec-1"}

    api = SimpleNamespace(exec_create=create)
    client = ReconDockerSandboxClient.__new__(ReconDockerSandboxClient)
    client.docker_client = SimpleNamespace(api=api)
    with pytest.raises(TimeoutError):
        client._gateway_exec_with_stdin(SimpleNamespace(id="gateway"), ["reader"], b"secret", 0.01)
