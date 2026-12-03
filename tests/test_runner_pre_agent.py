"""The ``pre_agent`` hook runs on a ready sandbox before any model turn."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import types
from typing import Any

import httpx
import pytest
from openai import RateLimitError

from strix.core import runner
from strix.core.agents import AgentCoordinator
from strix.core.hooks import BudgetExceededError
from strix.core.interception import AuditUnavailableError
from strix.report.state import ReportState
from strix.runtime import session_manager


_wiring: Any = importlib.import_module("tests.test_runner_mcp")


class _RefusedError(Exception):
    def __init__(self, message: str, *, role: str) -> None:
        super().__init__(message)
        self.role = role


def _scan(hook: Any, **kwargs: Any) -> Any:
    return asyncio.run(
        runner.run_recon_scan(
            scan_config={"targets": [], "user_instructions": "base"},
            scan_id="pre-agent",
            image="img",
            model="openai/gpt-4o",
            mcp_connection_requests=[],
            pre_agent=hook,
            **kwargs,
        )
    )


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> dict[str, Any]:
    _wiring._wire_runner(monkeypatch, tmp_path)
    bundle = {"client": object(), "session": "box", "caido_client": None}
    record: dict[str, Any] = {"bundle": bundle}

    class Session:
        def __init__(self) -> None:
            self.items: list[Any] = []

        async def get_items(self, limit: int | None = None) -> list[Any]:
            return self.items[-limit:] if limit else list(self.items)

        async def add_items(self, items: list[Any]) -> None:
            self.items.extend(items)

        def close(self) -> None:
            pass

    sessions: dict[str, Session] = {}
    monkeypatch.setattr(
        runner, "open_agent_session", lambda aid, _path: sessions.setdefault(aid, Session())
    )

    async def _create(*_a: Any, **_k: Any) -> dict[str, Any]:
        return record["bundle"]

    def _task(config: dict[str, Any]) -> str:
        record["config"] = config
        return "task"

    async def _loop(**_kwargs: Any) -> None:
        record["agent_ran"] = True

    async def _coverage(*_a: Any, **_k: Any) -> None:
        record["coverage_ran"] = True

    async def _capture(*_a: Any, **_k: Any) -> None:
        record["traffic_captured"] = True

    monkeypatch.setattr(session_manager, "create_or_reuse", _create)
    monkeypatch.setattr(runner, "build_root_task", _task)
    monkeypatch.setattr(runner, "run_agent_loop", _loop)
    monkeypatch.setattr(runner, "_run_coverage_on_exit", _coverage)
    monkeypatch.setattr(runner, "_capture_gateway_coverage", _capture)
    return record


@pytest.mark.parametrize("status", ["waiting", "budget_paused", "failed", "crashed", "stopped"])
def test_retained_session_refused_before_hook_or_delivery(
    seen: dict[str, Any], tmp_path: Any, status: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / ".state"
    state.mkdir()
    snapshot = json.dumps({"statuses": {"root": status}, "pending": {"root": ["prior"]}}).encode()
    files = {"agents.json": snapshot, "agents.db": b"retained database sentinel"}
    for name, data in files.items():
        (state / name).write_bytes(data)

    report = tmp_path / "run.json"
    report.write_bytes(b"original report")

    def unexpected(*_args, **_kwargs):
        pytest.fail("retained state reached a startup callback")

    for owner, name in [
        (runner, "setup_scan_logging"),
        (session_manager, "create_or_reuse"),
        (AgentCoordinator, "restore"),
        (runner, "open_agent_session"),
    ]:
        monkeypatch.setattr(owner, name, unexpected)

    async def hook(*_args: Any) -> str:
        pytest.fail("resume reached the fresh-session hook")

    with pytest.raises(ValueError, match="session resume is disabled"):
        _scan(hook, run_coverage_worker_on_exit=True)
    assert report.read_bytes() == b"original report"
    assert set(seen) == {"bundle"}
    assert {p.name: p.read_bytes() for p in state.iterdir()} == files


async def test_failure_capture_preserves_retry_state(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = types.ModuleType("recon_engine.backends.gateway_capture_client")

    async def persist(_scan_id: str, run_dir: Any) -> None:
        (run_dir / "gateway_endpoints.json").write_text("traffic")

    module.persist_gateway_coverage = persist  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    previous = tmp_path / "gateway_endpoints.json"
    previous.write_text("previous")
    await runner._capture_gateway_coverage("scan", tmp_path, failed_attempt=True)
    await runner._capture_gateway_coverage("scan", tmp_path, failed_attempt=True)
    assert previous.read_text() == "previous"
    captures = list((tmp_path / "failed-attempt-traffic").glob("*/gateway_endpoints.json"))
    assert len(captures) == 2
    assert all(capture.read_text() == "traffic" for capture in captures)


def test_its_text_joins_the_instructions_and_only_one_call_sees_a_new_sandbox(
    seen: dict[str, Any],
) -> None:
    calls: list[tuple[Any, bool]] = []

    async def hook(session: Any, new_sandbox: bool) -> str:
        calls.append((session, new_sandbox))
        return "signed in as admin"

    _scan(hook, cleanup_on_exit=False)
    assert seen["config"]["user_instructions"] == "base\n\nsigned in as admin"
    assert seen["agent_ran"]

    with pytest.raises(ValueError, match="session resume is disabled"):
        _scan(hook, cleanup_on_exit=False)
    assert calls == [("box", True)]


def test_a_refusal_leaves_unchanged_and_nothing_else_runs(seen: dict[str, Any]) -> None:
    refusal = _RefusedError("login check failed", role="admin")

    async def hook(_session: Any, _new_sandbox: bool) -> str:
        raise refusal

    with pytest.raises(_RefusedError) as raised:
        _scan(hook, run_coverage_worker_on_exit=True)

    assert raised.value is refusal
    assert "agent_ran" not in seen
    assert "coverage_ran" not in seen
    assert "config" not in seen


def _rate_limited() -> RateLimitError:
    request = httpx.Request("POST", "http://model.invalid")
    return RateLimitError("slow down", response=httpx.Response(429, request=request), body=None)


@pytest.mark.parametrize("error", [BudgetExceededError("spent"), _rate_limited()])
def test_a_hook_error_the_scan_normally_absorbs_still_reaches_the_caller(
    seen: dict[str, Any], error: Exception
) -> None:
    async def hook(_session: Any, _new_sandbox: bool) -> str:
        raise error

    with pytest.raises(type(error)) as raised:
        _scan(hook, run_coverage_worker_on_exit=True)

    assert raised.value is error
    assert "agent_ran" not in seen
    assert "coverage_ran" not in seen


@pytest.mark.parametrize("coverage_enabled", [False, True])
def test_audit_failure_captures_passive_traffic_without_active_coverage(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, coverage_enabled: bool
) -> None:
    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(runner._SandboxHeartbeat, "start", lambda *_args: None)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(None, run_coverage_worker_on_exit=coverage_enabled)
    assert seen.get("traffic_captured") is True
    assert not seen.get("coverage_ran")


def test_cancellation_during_passive_capture_preserves_audit_failure(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    async def cancel_capture(*_args: Any, **_kwargs: Any) -> None:
        seen["traffic_captured"] = True
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(runner, "_capture_gateway_coverage", cancel_capture)
    monkeypatch.setattr(runner._SandboxHeartbeat, "start", lambda *_args: None)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(None, run_coverage_worker_on_exit=True)
    assert seen["traffic_captured"]
    assert not seen.get("coverage_ran")


@pytest.mark.parametrize("initial_status", ["running", "completed"])
def test_audit_failure_persists_failed_status(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Any, initial_status: str
) -> None:
    assert seen["bundle"]
    state = ReportState("pre-agent")
    state._run_dir = tmp_path
    state.run_record["status"] = initial_status
    state.vulnerability_reports = []
    coordinator = AgentCoordinator()
    record_failure = state.record_audit_failure
    recorded_statuses: list[str] = []

    def record_after_root_status() -> None:
        roots = [agent for agent, parent in coordinator.parent_of.items() if parent is None]
        recorded_statuses.append(coordinator.statuses[roots[0]])
        record_failure()

    monkeypatch.setattr(state, "record_audit_failure", record_after_root_status)
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    with pytest.raises(AuditUnavailableError):
        _scan(None, coordinator=coordinator)

    assert recorded_statuses and all(status == "failed" for status in recorded_statuses)
    record = json.loads((tmp_path / "run.json").read_text())
    assert record["status"] == "failed"
    assert record["end_time"] is not None


@pytest.mark.parametrize("cleanup_on_exit", [True, False])
def test_cancellation_during_teardown_preserves_audit_failure(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Any, cleanup_on_exit: bool
) -> None:
    assert seen["bundle"]
    state = ReportState("pre-agent")
    state._run_dir = tmp_path
    state.run_record["status"] = "completed"
    monkeypatch.setattr(runner, "get_global_report_state", lambda: state)

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    async def cancel_cleanup(*_args: Any, **_kwargs: Any) -> None:
        assert json.loads((tmp_path / "run.json").read_text())["status"] == "failed"
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        await asyncio.sleep(0)

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cancel_cleanup)
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        _scan(None, cleanup_on_exit=cleanup_on_exit)

    assert json.loads((tmp_path / "run.json").read_text())["status"] == "failed"


@pytest.mark.parametrize("cleanup_on_exit", [True, False])
@pytest.mark.asyncio
async def test_audit_failure_joins_teardown_after_cancellation(
    seen: dict[str, Any], monkeypatch: pytest.MonkeyPatch, cleanup_on_exit: bool
) -> None:
    assert seen["bundle"]
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()

    async def fail_loop(**_kwargs: Any) -> None:
        raise AuditUnavailableError("audit unavailable")

    async def cleanup(*_args: Any, **_kwargs: Any) -> None:
        started.set()
        await release.wait()
        finished.set()

    monkeypatch.setattr(runner, "run_agent_loop", fail_loop)
    monkeypatch.setattr(session_manager, "cleanup", cleanup)
    task = asyncio.create_task(
        runner.run_recon_scan(
            scan_config={"targets": [], "user_instructions": "base"},
            scan_id="pre-agent",
            image="img",
            model="openai/gpt-4o",
            mcp_connection_requests=[],
            cleanup_on_exit=cleanup_on_exit,
        )
    )
    await asyncio.wait_for(started.wait(), 1)
    task.cancel()
    await asyncio.sleep(0)
    assert not task.done()
    release.set()
    with pytest.raises(AuditUnavailableError, match="audit unavailable"):
        await asyncio.wait_for(task, 1)
    assert finished.is_set()


def test_log_only_directory_is_refused_before_startup(seen, tmp_path, monkeypatch):
    log = tmp_path / "reconcore.log"
    log.write_bytes(b"retained log")

    def unexpected(*_args, **_kwargs):
        pytest.fail("retained log reached startup")

    monkeypatch.setattr(runner, "setup_scan_logging", unexpected)
    monkeypatch.setattr(session_manager, "create_or_reuse", unexpected)
    with pytest.raises(ValueError, match="retained run directory"):
        _scan(unexpected)
    assert set(tmp_path.iterdir()) == {log}
    assert log.read_bytes() == b"retained log"
    assert set(seen) == {"bundle"}
