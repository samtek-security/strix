# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""The proof browser's own container and network on Docker (Recon #4918).

A browser proof counts only when nothing the agent can drive sent it, so the browser that renders
one is out of the agent's reach, and holds nothing a target that broke out of it could use.
"""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import threading
import time
import types
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import docker
import pytest

from strix.runtime import backends, docker_client, gateway_staging, host_isolation


SCAN, ENG = "scan-1", "eng-1"
OWNER = {
    "recon.sandbox": "true",
    "recon.scan_id": SCAN,
    "recon.engagement_id": ENG,
    "recon.owner": "contained-egress",
}
AGENT_NET, PROOF_NET = f"recon-net-{SCAN}", f"recon-proof-net-{SCAN}"


class _StopAtAgentError(Exception):
    """The backend reached the agent step, after the gateway is fully attached."""


def _network(name: str, labels: dict[str, str], events: list[str]) -> MagicMock:
    net = MagicMock()
    net.name = name
    net.attrs = {
        "Name": name,
        "Driver": "bridge",
        "Internal": True,
        "Labels": labels,
        "Containers": {},
        "Options": host_isolation.isolated_options(),
        "IPAM": {"Config": [{"Subnet": "10.250.97.0/29"}]},
    }
    net.connect.side_effect = lambda _c, **kw: events.append(f"join {name} {kw}")
    net.remove.side_effect = lambda: events.append(f"remove {name}")
    return net


def _start(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    *,
    capture: str = "1",
    switch: str = "1",
    listeners: tuple[int, bytes | None] = (0, b"10.1.0.2:8888 10.2.0.2:8911\n"),
) -> tuple[MagicMock, list[str], list[Any]]:
    """The backend up to the agent, on a fake daemon: the daemon, the events, the agent's client."""
    for name, body in (
        ("gateway.json", '{"scope": {"allow_hosts": ["app.example.gov"]}}'),
        ("token", "t" * 32),
    ):
        (tmp_path / name).write_text(body)
        (tmp_path / name).chmod(0o600)
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_URL", "http://10.250.250.1:8090")
    monkeypatch.setenv("RECON_TARGET_HEALTH_REPORTER_TOKEN_FILE", str(tmp_path / "token"))
    monkeypatch.setenv("RECON_GATEWAY_CAPTURE", capture)
    monkeypatch.setenv("RECON_CAPTURE_TOKEN_KEY", "k")
    monkeypatch.setenv("RECON_PROOF_BROWSER", switch)
    monkeypatch.delenv("RECON_TARGETS_NETWORK", raising=False)
    token: Any = types.ModuleType("recon_engine.backends.capture_token")
    token.CaptureSecretMissing, token.capture_token_for = ValueError, lambda _scan: "c" * 32
    proof: Any = types.ModuleType("recon_engine.proof_browser")
    proof.environment = lambda url: {"RECON_EGRESS_UPSTREAM": url}
    for name, module in (
        ("recon_engine", types.ModuleType("recon_engine")),
        ("recon_engine.proof_browser", proof),
        ("recon_engine.backends", types.ModuleType("recon_engine.backends")),
        ("recon_engine.backends.capture_token", token),
    ):
        monkeypatch.setitem(sys.modules, name, module)

    events: list[str] = []
    dc = MagicMock()
    dc.version.return_value = {"Version": "29.9.2"}
    dc.networks.create.side_effect = lambda name, **kw: _network(name, kw["labels"], events)
    dc.networks.list.return_value = dc.containers.list.return_value = []
    dc.volumes.create.side_effect = lambda **kw: SimpleNamespace(
        name=kw["name"],
        attrs={"Labels": kw["labels"]},
        reload=lambda: None,
        remove=lambda **_k: None,
    )
    gateway = MagicMock()
    gateway.attrs = {
        "NetworkSettings": {
            "Networks": {
                AGENT_NET: {"IPAddress": "10.1.0.2"},
                PROOF_NET: {"IPAddress": "10.2.0.2"},
            }
        }
    }
    gateway.exec_run.side_effect = lambda command, **_k: (
        listeners if command == ["cat", "/ca/recon-proof-listener"] else (0, b"CLOSED")
    )
    gateway.start.side_effect = lambda: events.append("start gateway")
    gateway.remove.side_effect = lambda **_k: events.append("remove gateway")
    dc.containers.create.return_value = dc.containers.run.return_value = gateway
    monkeypatch.setattr(docker, "from_env", lambda: dc)
    monkeypatch.setattr(gateway_staging, "needs_staging", lambda *_a, **_k: False)
    monkeypatch.setattr(backends.report_network, "ensure_network", lambda *_a: MagicMock())
    monkeypatch.setattr(backends, "_wait_gateway_ready", lambda *_a, **_k: True)
    clients: list[Any] = []

    class Client:
        def __init__(self, _dc: Any) -> None:
            clients.append(self)

        async def create(self, **_k: Any) -> None:
            raise _StopAtAgentError

    monkeypatch.setattr(docker_client, "ReconDockerSandboxClient", Client)
    return dc, events, clients


def _proxy_script(policy: str) -> str:
    url = json.loads(policy)["ProxySettings"]["ProxyPacUrl"]
    return base64.b64decode(url.partition(";base64,")[2]).decode()


async def _backend(tmp_path: Any) -> None:
    await backends._contained_docker_backend(
        image="agent:1",
        manifest=SimpleNamespace(),
        exposed_ports=(),
        scan_id=SCAN,
        engagement_id=ENG,
        gateway_spec_path=str(tmp_path / "gateway.json"),
    )


def _run(tmp_path: Any) -> None:
    asyncio.run(_backend(tmp_path))


def test_the_gateway_is_on_both_private_networks_before_it_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    dc, events, clients = _start(monkeypatch, tmp_path)
    probed: list[str] = []
    monkeypatch.setattr(
        host_isolation, "check_host_unreachable", lambda _gw, attrs: probed.append(attrs["Name"])
    )
    with pytest.raises(_StopAtAgentError):
        _run(tmp_path)
    assert probed == [AGENT_NET, PROOF_NET]
    assert events[:2] == [
        f"join {PROOF_NET} {{'aliases': ['recon-proof-gateway']}}",
        "start gateway",
    ]
    dc.containers.run.assert_not_called()
    kwargs = dc.containers.create.call_args.kwargs
    assert kwargs["network"] == AGENT_NET
    assert kwargs["environment"]["RECON_PROOF_LISTENER"] == "1"
    assert kwargs["environment"]["RECON_PROOF_LISTEN_NAME"] == "recon-proof-gateway"
    made = {c.args[0]: c.kwargs for c in dc.networks.create.call_args_list}
    assert set(made) == {AGENT_NET, PROOF_NET}
    assert all(
        k["internal"] is True and k["options"] == host_isolation.isolated_options()
        for k in made.values()
    )
    [client] = clients
    assert client.recon_network == AGENT_NET
    assert client.recon_proof.network.name == PROOF_NET
    assert client.recon_proof.image == "agent:1"
    upstream = "http://recon-proof-gateway:8911"
    assert client.recon_proof.environment == {"RECON_EGRESS_UPSTREAM": upstream}
    assert "PROXY recon-proof-gateway:8911" in _proxy_script(client.recon_proof.policy)
    assert "8911" not in _proxy_script(client.recon_browser_policy)
    # Nothing is left once the agent could not start.
    assert {"remove gateway", f"remove {AGENT_NET}", f"remove {PROOF_NET}"} <= set(events)


@pytest.mark.parametrize(("capture", "switch"), [("1", ""), ("1", "true"), ("", "1")])
def test_nothing_changes_until_it_is_switched_on_beside_capture(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, capture: str, switch: str
) -> None:
    dc, _events, clients = _start(
        monkeypatch, tmp_path, capture=capture, switch=switch, listeners=(1, None)
    )
    with pytest.raises(_StopAtAgentError):
        _run(tmp_path)
    assert [c.args[0] for c in dc.networks.create.call_args_list] == [AGENT_NET]
    dc.containers.create.assert_not_called()
    assert "RECON_PROOF_LISTENER" not in dc.containers.run.call_args.kwargs["environment"]
    assert not hasattr(clients[0], "recon_proof")


@pytest.mark.parametrize(
    "listeners",
    [
        (1, None),  # an older image writes no report
        (0, b""),
        (0, None),
        (0, b"10.2.0.2:8888 10.1.0.2:8911\n"),  # the agent reaches the proof listener
        (0, b"10.1.0.2:8888 10.1.0.2:8911\n"),
        (0, b"10.1.0.2:8888\n"),
        (0, b"10.1.0.3:8888 10.2.0.2:8911\n"),  # left by another gateway
        (0, b"10.1.0.2:8888 10.2.0.2:8912\n"),
    ],
)
def test_no_agent_starts_unless_the_gateway_reports_the_proof_listener_apart(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, listeners: tuple[int, bytes | None]
) -> None:
    _dc, events, clients = _start(monkeypatch, tmp_path, listeners=listeners)
    with pytest.raises(RuntimeError, match="gateway image built from the same release"):
        _run(tmp_path)
    assert not clients
    assert {"remove gateway", f"remove {AGENT_NET}", f"remove {PROOF_NET}"} <= set(events)


def test_no_agent_starts_when_the_daemon_names_no_address_on_the_proof_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    dc, _events, clients = _start(monkeypatch, tmp_path)
    del dc.containers.create.return_value.attrs["NetworkSettings"]["Networks"][PROOF_NET]
    with pytest.raises(RuntimeError, match="gateway image built from the same release"):
        _run(tmp_path)
    assert not clients


def test_a_gateway_that_cannot_join_the_proof_network_never_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    dc, events, clients = _start(monkeypatch, tmp_path)
    create = dc.networks.create.side_effect

    def refuse(name: str, **kw: Any) -> Any:
        net = create(name, **kw)
        net.connect.side_effect = docker.errors.APIError("no")
        return net

    dc.networks.create.side_effect = refuse
    with pytest.raises(docker.errors.APIError):
        _run(tmp_path)
    assert sorted(events) == ["remove gateway", f"remove {AGENT_NET}", f"remove {PROOF_NET}"]
    assert clients == []


def test_an_agent_network_is_not_left_behind_when_the_proof_network_cannot_be_made(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    dc, events, clients = _start(monkeypatch, tmp_path)
    create = dc.networks.create.side_effect

    def refuse(name: str, **kw: Any) -> Any:
        if name == PROOF_NET:
            raise docker.errors.APIError("no more subnets")
        return create(name, **kw)

    dc.networks.create.side_effect = refuse
    with pytest.raises(RuntimeError, match="no more subnets"):
        _run(tmp_path)
    assert events == [f"remove {AGENT_NET}"]
    assert clients == []


def _with_agent(monkeypatch: pytest.MonkeyPatch, events: list[str], start: Any) -> None:
    """A client whose agent comes up, and whose proof browser is started by ``start``."""

    class Client:
        def __init__(self, _dc: Any) -> None: ...

        async def create(self, **_k: Any) -> Any:
            async def started() -> None:
                events.append("start agent")

            return SimpleNamespace(start=started)

        def start_proof_browser(self) -> None:
            start()

        async def delete(self, _session: Any) -> None:
            events.append("teardown")

    monkeypatch.setattr(docker_client, "ReconDockerSandboxClient", Client)
    monkeypatch.setattr(backends, "_wait_agent_ready", lambda *_a: True)


@pytest.mark.parametrize("switch", ["1", ""])
def test_the_proof_browser_is_up_before_the_run_begins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, switch: str
) -> None:
    _dc, events, _clients = _start(monkeypatch, tmp_path, switch=switch)
    _with_agent(monkeypatch, events, lambda: events.append("start proof browser"))
    _run(tmp_path)
    proof = ["start proof browser"] if switch else []
    assert events[events.index("start agent") :] == ["start agent", *proof]


def test_no_run_begins_without_its_proof_browser(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _dc, events, _clients = _start(monkeypatch, tmp_path)

    def start() -> None:
        raise RuntimeError("not ready")

    _with_agent(monkeypatch, events, start)
    with pytest.raises(RuntimeError, match="not ready"):
        _run(tmp_path)
    assert events[-1] == "teardown"


def test_a_cancelled_start_is_over_before_the_teardown_begins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _dc, events, _clients = _start(monkeypatch, tmp_path)
    starting, go_on = threading.Event(), threading.Event()

    def start() -> None:
        starting.set()
        go_on.wait(10)
        events.append("start proof browser")

    _with_agent(monkeypatch, events, start)

    async def cancel_twice() -> None:
        run = asyncio.create_task(_backend(tmp_path))
        await asyncio.to_thread(starting.wait, 10)
        for _ in range(2):
            run.cancel()
            await asyncio.sleep(0.05)
        assert "teardown" not in events
        go_on.set()
        with pytest.raises(asyncio.CancelledError):
            await run

    asyncio.run(cancel_twice())
    assert events[-2:] == ["start proof browser", "teardown"]


def test_a_cancelled_start_that_never_ends_does_not_hold_up_the_teardown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _dc, events, _clients = _start(monkeypatch, tmp_path)
    monkeypatch.setattr(backends, "_CANCELLED_WAIT_S", 0.3)
    starting, removed = threading.Event(), threading.Event()

    def start() -> None:
        starting.set()
        removed.wait(10)  # as a command Docker accepted and never answered
        events.append("start ended")
        raise RuntimeError("its container is gone")

    _with_agent(monkeypatch, events, start)

    async def cancelled() -> None:
        run = asyncio.create_task(_backend(tmp_path))
        await asyncio.to_thread(starting.wait, 10)
        began = time.monotonic()
        while not run.done():  # each further cancel must not start the wait again
            run.cancel()
            await asyncio.wait({run}, timeout=0.1)
            assert time.monotonic() - began < 5
        assert run.cancelled()
        assert events[-1] == "teardown"
        removed.set()

    asyncio.run(cancelled())


def test_a_crashed_workers_proof_network_is_reaped_with_the_rest() -> None:
    events: list[str] = []
    dc = MagicMock()
    nets = {n: _network(n, dict(OWNER), events) for n in (AGENT_NET, PROOF_NET)}
    for net in nets.values():
        net.attrs["Created"] = "2020-01-01T00:00:00Z"
    dc.networks.list.side_effect = lambda names: [nets[n] for n in names]
    dc.volumes.list.return_value = dc.containers.list.return_value = []
    reap: Any = {
        "scan_id": SCAN,
        "engagement_id": ENG,
        "net_name": AGENT_NET,
        "proof_net_name": PROOF_NET,
        "gw_name": "gw",
    }
    backends._reap_orphaned_boundary(dc, **reap)
    assert events == [f"remove {AGENT_NET}", f"remove {PROOF_NET}"]
    nets[PROOF_NET].attrs["Labels"] = {**OWNER, "recon.engagement_id": "other"}
    with pytest.raises(RuntimeError, match=PROOF_NET):
        backends._reap_orphaned_boundary(dc, **reap)
    assert len(events) == 2


def test_a_retry_removes_the_crashed_workers_proof_network_before_it_makes_its_own(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    dc, events, _clients = _start(monkeypatch, tmp_path)
    left = _network(PROOF_NET, dict(OWNER), events)
    left.attrs["Created"] = "2020-01-01T00:00:00Z"
    dc.networks.list.side_effect = lambda names: [left] if names == [PROOF_NET] else []
    with pytest.raises(_StopAtAgentError):
        _run(tmp_path)
    assert events[0] == f"remove {PROOF_NET}"


# the container --------------------------------------------------------------------------------


class _Container:
    def __init__(
        self, name: str, events: list[str], record: Any = (3, None), ended: Any = (0, b"")
    ) -> None:
        self.name, self.events, self.record, self.status = name, events, record, "running"
        self.ended = ended

    def exec_run(self, command: Any, **_k: Any) -> Any:
        if command == "test -f /tmp/recon-agent-ready":
            return 0, b""
        ends = command == ["/bin/sh", "-c", "kill -9 -1; exit 0"]
        self.events.append(f"{'end' if ends else 'read'} {self.name}")
        answer = self.ended if ends else self.record
        if isinstance(answer, Exception):
            raise answer
        return answer

    def reload(self) -> None: ...

    def start(self) -> None:
        self.events.append(f"start {self.name}")

    def remove(self, **_k: Any) -> None:
        self.events.append(f"remove {self.name}")


LOST = b'{"incomplete": true}\n'


def _client(
    monkeypatch: pytest.MonkeyPatch, *made: _Container
) -> tuple[Any, list[dict[str, Any]], Any]:
    asked: list[dict[str, Any]] = []
    queue = list(made)

    def create(**kwargs: Any) -> _Container:
        asked.append(kwargs)
        return queue.pop(0)

    agent = _Container("agent", [], (0, (b'{"now": "agent"}\n', None)))
    client = docker_client.StrixDockerSandboxClient.__new__(docker_client.StrixDockerSandboxClient)
    client.docker_client = SimpleNamespace(
        containers=SimpleNamespace(create=create, get=lambda _id: agent),
        info=lambda: {
            "Architecture": "x86_64",
            "SecurityOptions": ["name=seccomp,profile=builtin"],
        },
    )
    client.recon_scan_id, client.recon_engagement_id = SCAN, ENG
    client.recon_heartbeat_path = "/run/beat"
    client.recon_gateway_ca_volume = SimpleNamespace(name="ca")
    client.strix_bind_mounts = [{"source": "/src", "target": "/workspace/src"}]
    client.recon_proof = docker_client.ProofBrowser(
        SimpleNamespace(name=PROOF_NET), {"RECON_EGRESS_UPSTREAM": "http://g:8911"}, "{}", "agent:1"
    )
    for name in ("_require_browser_wrapper", "_install_gateway_trust", "_install_browser_policy"):
        monkeypatch.setattr(docker_client, name, lambda *_a: None)
    monkeypatch.setattr(docker_client, "_require_unprivileged_image", lambda *_a: "sha256:checked")
    session = SimpleNamespace(_inner=SimpleNamespace(state=SimpleNamespace(container_id="agent")))
    return client, asked, session


def test_the_proof_browser_is_alone_with_the_gateway_and_holds_nothing_of_the_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRIX_DOCKER_SANDBOX_NETWORK", "host-lan")
    monkeypatch.setenv("ROLE_PASSWORD", "pw")
    client, asked, _ = _client(monkeypatch, _Container("one", []))
    client.start_proof_browser()
    [kwargs] = asked
    assert kwargs["network"] == PROOF_NET
    assert kwargs["image"] == "sha256:checked"
    assert kwargs["environment"] == {
        "RECON_EGRESS_UPSTREAM": "http://g:8911",
        "RECON_CHROMIUM_SANDBOX": "required",
        "AGENT_BROWSER_EXECUTABLE_PATH": "/usr/local/bin/recon-chromium",
    }
    assert [(m["Source"], m["Target"], m["ReadOnly"]) for m in kwargs["mounts"]] == [
        ("ca", "/recon-ca", True)
    ]
    assert kwargs["cap_drop"] == ["ALL"]
    assert kwargs["user"] == "1000:1000"
    assert kwargs["security_opt"][0] == "no-new-privileges"
    assert kwargs["security_opt"][1].startswith("seccomp={")
    assert not {"cap_add", "ports", "extra_hosts", "devices"} & set(kwargs)
    # What the reaper finds a crashed run's containers by.
    assert OWNER.items() <= kwargs["labels"].items()
    assert kwargs["labels"]["recon.role"] == "proof"
    assert kwargs["labels"]["recon.heartbeat_path"] == "/run/beat"
    assert int(kwargs["labels"]["recon.ttl_deadline"]) > 0


def test_the_proof_browser_is_checked_and_given_its_own_policy_before_it_starts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    one = _Container("one", events)
    client, _, _ = _client(monkeypatch, one)
    client.recon_gateway_container = "gateway"
    client.recon_browser_policy = "the agent's"
    client.recon_proof.policy = "its own"
    for name in ("_require_browser_wrapper", "_install_gateway_trust", "_install_browser_policy"):

        def note(container: Any, *given: str, name: str = name) -> None:
            assert container is one
            events.append(" ".join([name, *given]))

        monkeypatch.setattr(docker_client, name, note)
    client.start_proof_browser()
    assert events == [
        "_require_browser_wrapper",
        "_install_gateway_trust gateway",
        "_install_browser_policy its own",
        "start one",
    ]


def test_a_proof_browser_that_failed_and_cannot_be_removed_stays_known_to_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stuck = _Container("stuck", [])
    stuck.status = "exited"
    client, _, session = _client(monkeypatch, stuck)

    def refuse(**_k: Any) -> None:
        raise docker.errors.APIError("busy")

    monkeypatch.setattr(stuck, "remove", refuse)
    with pytest.raises(RuntimeError, match="readiness marker"):
        client.start_proof_browser()
    assert client.recon_proof.container is stuck
    with pytest.raises(RuntimeError, match="no proof browser"):
        asyncio.run(client.exec_proof_browser(session, "true", timeout=5))


def test_a_proof_browser_that_never_becomes_ready_is_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    dead = _Container("dead", events)
    dead.status = "exited"
    client, _, _ = _client(monkeypatch, dead)
    with pytest.raises(RuntimeError, match="readiness marker"):
        client.start_proof_browser()
    assert events == ["start dead", "remove dead"]
    assert client.recon_proof.container is None


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        ((0, (b"out", None)), 0),
        ((None, (None, None)), 137),
        ((None, None), 137),
        (docker.errors.NotFound("no such exec"), 137),
    ],
)
def test_a_command_runs_in_the_proof_browser_and_a_lost_container_reads_as_a_failure(
    monkeypatch: pytest.MonkeyPatch, answer: Any, code: int
) -> None:
    client, _, session = _client(monkeypatch, _Container("proof", []))
    client.start_proof_browser()
    ran: list[Any] = []

    def exec_run(command: Any, **_k: Any) -> Any:
        ran.append(command)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(client.recon_proof.container, "exec_run", exec_run)
    done = asyncio.run(
        client.exec_proof_browser(session, "recon-browser", "open", "a b", timeout=5)
    )
    assert ran == [["sh", "-lc", "recon-browser open 'a b'"]]
    assert (done.exit_code, done.stdout) == (code, b"out" if code == 0 else b"")


def test_the_host_finds_the_proof_browser_on_the_capture_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture: Any = types.ModuleType("recon_engine.backends.gateway_capture_client")
    capture.GatewayCaptureClient = lambda _exec, gateway_pod: SimpleNamespace(pod=gateway_pod)
    monkeypatch.setitem(sys.modules, capture.__name__, capture)
    client, _, _ = _client(monkeypatch)
    client.recon_gateway_container = _Container("gateway", [])
    assert client.gateway_capture_client().proof_browser is client
    client.recon_proof = None
    assert client.gateway_capture_client().proof_browser is None


def test_a_command_never_falls_back_to_the_agents_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _, session = _client(monkeypatch)
    with pytest.raises(RuntimeError, match="no proof browser"):
        asyncio.run(client.exec_proof_browser(session, "true", timeout=5))


def test_a_start_that_is_still_waiting_is_already_known_to_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    waiting = _Container("waiting", [])
    client, _, _ = _client(monkeypatch, waiting)
    known: list[Any] = []
    monkeypatch.setattr(waiting, "reload", lambda: known.append(client.recon_proof.container))
    client.start_proof_browser()
    assert known == [waiting]


@pytest.mark.parametrize(
    ("ended", "record", "kept"),
    [
        ((0, b""), (0, (b'{"old": 1}\n', None)), b'{"old": 1}\n'),
        ((0, b""), (3, None), b""),
        ((0, b""), (1, None), LOST),
        ((0, b""), docker.errors.APIError("gone"), LOST),
        # Not ended: what it is refused after that read is in no record, so the count is short.
        ((137, b""), (0, (b'{"old": 1}\n', None)), LOST + b'{"old": 1}\n'),
        (docker.errors.APIError("gone"), (0, (b'{"old": 1}\n', None)), LOST + b'{"old": 1}\n'),
    ],
)
def test_a_replaced_proof_browser_is_ended_and_gone_first_and_its_refusals_still_count(
    monkeypatch: pytest.MonkeyPatch, ended: Any, record: Any, kept: bytes
) -> None:
    events: list[str] = []
    client, _, session = _client(
        monkeypatch,
        _Container("old", events, record, ended),
        _Container("new", events, (0, (b'{"now": "proof"}\n', None))),
    )
    client.start_proof_browser()
    asyncio.run(client.replace_proof_browser(session))
    assert events == ["start old", "end old", "read old", "remove old", "start new"]
    assert asyncio.run(client.browser_refusals(session)) == kept + (
        b'{"now": "agent"}\n{"now": "proof"}\n'
    )
    client.recon_proof.container.record = (1, None)
    assert asyncio.run(client.browser_refusals(session)) == kept + (
        b'{"now": "agent"}\n{"pod_read_incomplete": true}\n'
    )


@pytest.mark.parametrize("written", [b"x", b"x\n", b"x\n\n"])
def test_a_record_without_a_last_newline_hides_nothing_after_it(
    monkeypatch: pytest.MonkeyPatch, written: bytes
) -> None:
    short, one = b'{"pod_read_incomplete": true}\n', b'{"host": "a"}\n'
    old, new = _Container("old", [], (0, (written, None))), _Container("new", [], (0, (one, None)))
    client, _, session = _client(monkeypatch, old, new)
    agent = client.docker_client.containers.get("agent")
    agent.record = (0, (written, None))
    client.start_proof_browser()
    asyncio.run(client.replace_proof_browser(session))
    assert asyncio.run(client.browser_refusals(session)) == b"x\nx\n" + one
    new.record = (1, None)
    assert asyncio.run(client.browser_refusals(session)) == b"x\nx\n" + short
    # A replacement whose own read fails puts its mark after what was kept before.
    new.ended = (137, b"")
    monkeypatch.setattr(client, "start_proof_browser", lambda: None)
    asyncio.run(client.replace_proof_browser(session))
    assert client.recon_proof.replaced_refusals == b"x\n" + LOST


def test_the_proof_browsers_refusals_survive_an_agent_read_that_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    old, new = _Container("old", [], (0, (b'{"old": 1}\n', None))), _Container("new", [], (1, None))
    short = b'{"pod_read_incomplete": true}\n'
    client, _, session = _client(monkeypatch, old, new)
    client.start_proof_browser()

    def gone(_id: str) -> Any:
        raise docker.errors.NotFound("gone")

    monkeypatch.setattr(client.docker_client.containers, "get", gone)
    assert asyncio.run(client.browser_refusals(session)) == short + b'{"old": 1}\n'
    asyncio.run(client.replace_proof_browser(session))
    assert asyncio.run(client.browser_refusals(session)) == b'{"old": 1}\n' + short * 2
    # Nothing at all could be read, which is not the same as no refusal.
    client.recon_proof.replaced_refusals = b""
    with pytest.raises(docker.errors.NotFound):
        asyncio.run(client.browser_refusals(session))


def test_a_replacement_cancelled_while_it_reads_loses_no_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    client, _, session = _client(
        monkeypatch,
        _Container("old", events, (0, (b'{"old": 1}\n', None))),
        _Container("new", events),
    )
    client.start_proof_browser()
    reading, over = threading.Event(), threading.Event()

    def stalled(_container: Any) -> bytes:
        reading.set()
        over.wait(10)
        return b""

    async def cancelled() -> None:
        replacing = asyncio.create_task(client.replace_proof_browser(session))
        await asyncio.to_thread(reading.wait, 10)
        assert client.recon_proof.replaced_refusals == LOST  # a count taken now says it is short
        replacing.cancel()
        with pytest.raises(asyncio.CancelledError):
            await replacing
        over.set()

    with monkeypatch.context() as patched:
        patched.setattr(docker_client, "_refusal_record", stalled)
        asyncio.run(cancelled())
    assert events == ["start old", "end old"] and client.recon_proof.replaced_refusals == b""
    # Its browser is gone already, so nothing renders in there; its record can still be read.
    with pytest.raises(RuntimeError, match="no proof browser"):
        asyncio.run(client.exec_proof_browser(session, "true", timeout=5))
    assert b'{"old": 1}\n' in asyncio.run(client.browser_refusals(session))
    events[2:] = []
    asyncio.run(client.replace_proof_browser(session))
    assert events[2:] == ["end old", "read old", "remove old", "start new"]
    assert client.recon_proof.replaced_refusals == b'{"old": 1}\n'


def test_a_proof_browser_that_cannot_be_removed_is_never_joined_by_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stuck = _Container("stuck", [], (0, (b'{"old": 1}\n', None)))
    client, asked, session = _client(monkeypatch, stuck, _Container("new", []))
    client.start_proof_browser()

    def refuse(**_k: Any) -> None:
        raise docker.errors.APIError("busy")

    remove = stuck.remove
    monkeypatch.setattr(stuck, "remove", refuse)
    with pytest.raises(docker.errors.APIError):
        asyncio.run(client.replace_proof_browser(session))
    assert len(asked) == 1
    # Still known, so teardown tries it again, and nothing renders in it.
    assert client.recon_proof.container is stuck
    with pytest.raises(RuntimeError, match="no proof browser"):
        asyncio.run(client.exec_proof_browser(session, "true", timeout=5))
    # Its record was read before the removal, so a count does not read it a second time.
    counted = asyncio.run(client.browser_refusals(session))
    assert counted == b'{"old": 1}\n{"now": "agent"}\n'
    # Asked again, it goes, and its record is still counted once.
    monkeypatch.setattr(stuck, "remove", remove)
    asyncio.run(client.replace_proof_browser(session))
    assert len(asked) == 2
    assert client.recon_proof.replaced_refusals == b'{"old": 1}\n'


def test_teardown_removes_the_proof_browser_before_its_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    client, _, session = _client(monkeypatch, _Container("proof", events))
    client.docker_client.containers.get = MagicMock()
    client.recon_gateway_container = _Container("gateway", events)
    client.recon_gateway_ca_volume = MagicMock()
    client.recon_internal_network = MagicMock()
    client.recon_internal_network.remove.side_effect = lambda: events.append("remove agent net")
    client.recon_proof.network.remove = lambda: events.append("remove proof net")

    async def deleted(_self: Any, given: Any) -> Any:
        events.append("remove agent")
        return given

    monkeypatch.setattr(docker_client.DockerSandboxClient, "delete", deleted)
    client.start_proof_browser()
    asyncio.run(client.delete(session))
    assert events[1:] == [
        "remove proof",
        "remove agent",
        "remove gateway",
        "remove agent net",
        "remove proof net",
    ]
