"""Resume instructions reach the root before any saved specialist runs."""

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest

from strix.core import runner
from tests.test_runner_mcp import _wire_runner


class RootSession:
    def __init__(self, *, fail: bool = False) -> None:
        self.items: list[dict[str, Any]] = []
        self.fail = fail

    async def add_items(self, items: list[dict[str, Any]]) -> None:
        if self.fail:
            raise RuntimeError("session write failed")
        self.items.extend(items)

    def close(self) -> None:
        pass


def prepare_resume(monkeypatch: pytest.MonkeyPatch, tmp_path: Any, session: RootSession) -> None:
    _wire_runner(monkeypatch, tmp_path)
    (tmp_path / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"root": "stopped", "child": "completed"},
                "parent_of": {"root": None, "child": "root"},
                "names": {"root": "root", "child": "child"},
            }
        )
    )
    (tmp_path / "agents.db").touch()
    monkeypatch.setattr(runner, "open_agent_session", lambda *_args: session)


@pytest.mark.asyncio
async def test_headless_resume_persists_instruction_and_keeps_root_resumable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    session = RootSession()
    prepare_resume(monkeypatch, tmp_path, session)
    checked = False

    async def run_loop(**kwargs: Any) -> None:
        nonlocal checked
        coordinator = kwargs["coordinator"]
        assert session.items == [{"role": "user", "content": "Only test the synthetic target"}]
        assert coordinator.runtimes["root"].resumable
        assert not coordinator.runtimes["child"].resumable
        checked = True

    monkeypatch.setattr(runner, "run_agent_loop", run_loop)
    await runner.run_strix_scan(
        scan_id="resume-test",
        image="image",
        model="openai/gpt-4o",
        interactive=False,
        scan_config={"targets": [], "resume_instruction": "Only test the synthetic target"},
        mcp_connection_requests=[],
    )
    assert checked


@pytest.mark.asyncio
async def test_headless_resume_aborts_before_respawn_when_instruction_write_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    prepare_resume(monkeypatch, tmp_path, RootSession(fail=True))
    respawn = AsyncMock()
    monkeypatch.setattr(runner, "respawn_subagents", respawn)
    with pytest.raises(Exception, match="session write failed"):
        await runner.run_strix_scan(
            scan_id="resume-test",
            image="image",
            model="openai/gpt-4o",
            interactive=False,
            scan_config={"targets": [], "resume_instruction": "Do not test further"},
            mcp_connection_requests=[],
        )
    respawn.assert_not_awaited()


@pytest.mark.asyncio
async def test_instruction_is_saved_before_specialist_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from strix.core import execution  # noqa: PLC0415

    session = RootSession()
    prepare_resume(monkeypatch, tmp_path, session)
    snapshot_path = tmp_path / "agents.json"
    snapshot = json.loads(snapshot_path.read_text())
    snapshot["statuses"]["child"] = "running"
    snapshot_path.write_text(json.dumps(snapshot))
    started = False

    async def start(**_kwargs: Any) -> None:
        nonlocal started
        assert session.items == [{"role": "user", "content": "Limit the scope"}]
        started = True

    monkeypatch.setattr(execution, "_start_child_runner", start)
    await runner.run_strix_scan(
        scan_id="resume-test",
        image="image",
        model="openai/gpt-4o",
        interactive=False,
        scan_config={"targets": [], "resume_instruction": "Limit the scope"},
        mcp_connection_requests=[],
    )
    assert started
