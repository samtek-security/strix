# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Ownership, leasing, and concurrency checks for the test-object registry."""

from __future__ import annotations

import asyncio
import csv
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest
from agents import RunConfig
from agents.tool_context import ToolContext

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.inputs import child_initial_input
from strix.tools.test_objects import tools as registry


def _fresh(tmp_path: Path) -> None:
    registry.hydrate_test_objects_from_disk(tmp_path / ".state")


async def test_registration_and_lookup_are_scoped_to_owner(tmp_path: Path) -> None:
    _fresh(tmp_path)
    coordinator = SimpleNamespace(names={"a1": "Uploader", "a2": "Other"})
    context = ToolContext(
        context={"agent_id": "a1", "coordinator": coordinator},
        tool_name="register_test_object",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    result = await registry.register_test_object.on_invoke_tool(
        context,
        json.dumps(
            {
                "identifiers": ["upload-4102"],
                "kind": "upload",
                "target": "https://shop.example",
                "cleanup_hint": "DELETE /api/uploads/4102",
            }
        ),
    )

    assert json.loads(result) == {"success": True, "registered": ["upload-4102"]}
    assert registry.lookup_test_objects("a2") == []
    owned = registry.lookup_test_objects("a1")
    assert owned[0]["agent_name"] == "Uploader"
    assert owned[0]["target"] == "https://shop.example"
    assert owned[0]["cleanup_hint"] == "DELETE /api/uploads/4102"
    assert not registry.register(
        "upload-4103",
        "upload",
        "agent",
        target="https://shop.example",
        cleanup_hint="DELETE /api/uploads/4103",
    )


def test_kind_scopes_identifiers_and_short_alphabetic_ids_are_valid(tmp_path: Path) -> None:
    _fresh(tmp_path)
    target = "https://one.example"
    assert registry.register(
        "42", "upload", "agent", "a1", target=target, cleanup_hint="delete upload"
    )
    assert registry.register(
        "42", "record", "agent", "a1", target=target, cleanup_hint="delete record"
    )
    assert registry.register(
        "alice", "account", "agent", "a1", target=target, cleanup_hint="delete alice"
    )
    assert registry.register(
        "42",
        "upload",
        "agent",
        "a1",
        target="https://two.example",
        cleanup_hint="delete other target upload",
    )
    assert not registry.register(
        "42", "upload", "agent", "a2", target=target, cleanup_hint="other upload"
    )
    assert {(item["kind"], item["identifier"]) for item in registry.lookup_test_objects("a1")} == {
        ("upload", "42"),
        ("record", "42"),
        ("account", "alice"),
    }
    assert len(registry.lookup_test_objects("a1")) == 4


def test_provisioned_account_is_exclusive_until_release(tmp_path: Path) -> None:
    _fresh(tmp_path)
    instructions = """
    <credential/>
    <username>not-granted@example.com</username>
    <credential><username>qa-one@example.com</username></credential>
    <credential><username>qa-two@example.com</username></credential>
    """
    assert registry.seed_provisioned_accounts(instructions) == 2
    first = registry.claim_provisioned_account("a1")
    second = registry.claim_provisioned_account("a2")

    assert first and second and first != second
    assert registry.claim_provisioned_account("a1") == first
    assert registry.claim_provisioned_account("a3") is None
    assert all(
        item["identifier"] != "not-granted@example.com"
        for agent_id in ("a1", "a2")
        for item in registry.lookup_test_objects(agent_id)
    )
    registry.release_provisioned_accounts("a1")
    assert registry.claim_provisioned_account("a3") == first


async def test_agent_loop_releases_account_on_exit(tmp_path: Path, monkeypatch: Any) -> None:
    _fresh(tmp_path)
    registry.seed_provisioned_accounts(
        "<credential><username>qa-one@example.com</username></credential>"
    )
    assert registry.claim_provisioned_account("a1") == "qa-one@example.com"

    async def finished(**kwargs: Any) -> None:
        await kwargs["coordinator"].set_status(kwargs["agent_id"], "completed")

    monkeypatch.setattr(execution, "_run_agent_loop", finished)
    coordinator = AgentCoordinator()
    await coordinator.register("a1", "Specialist", "root")
    await execution.run_agent_loop(
        agent=SimpleNamespace(name="Specialist"),
        initial_input=[],
        run_config=RunConfig(model="test"),
        context={},
        max_turns=1,
        coordinator=coordinator,
        agent_id="a1",
        interactive=False,
    )
    assert registry.claim_provisioned_account("a2") == "qa-one@example.com"


async def test_cancelled_resumable_agent_keeps_and_reclaims_lease(
    tmp_path: Path, monkeypatch: Any
) -> None:
    _fresh(tmp_path)
    registry.seed_provisioned_accounts(
        "<credential><username>qa-one@example.com</username></credential>"
    )
    assert registry.claim_provisioned_account("child") == "qa-one@example.com"
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("child", "Child", "root", task="test")

    async def cancelled(**_kwargs: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(execution, "_run_agent_loop", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await execution.run_agent_loop(
            agent=SimpleNamespace(name="Child"),
            initial_input=[],
            run_config=RunConfig(model="test"),
            context={},
            max_turns=1,
            coordinator=coordinator,
            agent_id="child",
            interactive=True,
        )

    _fresh(tmp_path)
    start = AsyncMock()
    monkeypatch.setattr(execution, "_start_child_runner", start)

    def factory(**_kwargs: Any) -> object:
        return object()

    await execution.respawn_subagents(
        coordinator=coordinator,
        factory=factory,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=False,
        parent_ctx={},
        root_id="root",
    )
    call = start.await_args
    assert call is not None
    assert "qa-one@example.com" in call.kwargs["resume_instruction"]
    assert registry.claim_provisioned_account("other") is None


@pytest.mark.parametrize("existing_lease", [False, True])
async def test_terminal_restore_preserves_but_does_not_allocate_lease(
    tmp_path: Path, monkeypatch: Any, existing_lease: bool
) -> None:
    _fresh(tmp_path)
    registry.seed_provisioned_accounts(
        "<credential><username>qa-one@example.com</username></credential>"
    )
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("child", "Child", "root", task="test")
    await coordinator.set_status("child", "completed")
    if existing_lease:
        assert registry.claim_provisioned_account("child") == "qa-one@example.com"

    start = AsyncMock()
    monkeypatch.setattr(execution, "_start_child_runner", start)
    await execution.respawn_subagents(
        coordinator=coordinator,
        factory=lambda **_kwargs: object(),
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=True,
        parent_ctx={},
        root_id="root",
    )

    expected = "qa-one@example.com" if existing_lease else None
    assert registry.provisioned_account_for_agent("child") == expected
    other_account = registry.claim_provisioned_account("other")
    assert other_account == (None if existing_lease else "qa-one@example.com")


async def test_respawn_startup_failure_releases_lease(tmp_path: Path, monkeypatch: Any) -> None:
    _fresh(tmp_path)
    registry.seed_provisioned_accounts(
        "<credential><username>qa-one@example.com</username></credential>"
    )
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("child", "Child", "root", task="test")

    monkeypatch.setattr(execution, "_start_child_runner", AsyncMock(side_effect=RuntimeError))
    await execution.respawn_subagents(
        coordinator=coordinator,
        factory=lambda **_kwargs: object(),
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=False,
        parent_ctx={},
        root_id="root",
    )

    assert coordinator.statuses["child"] == "crashed"
    assert registry.claim_provisioned_account("other") == "qa-one@example.com"


async def test_child_loop_failure_releases_lease(tmp_path: Path, monkeypatch: Any) -> None:
    _fresh(tmp_path)
    registry.seed_provisioned_accounts(
        "<credential><username>qa-one@example.com</username></credential>"
    )
    assert registry.claim_provisioned_account("child") == "qa-one@example.com"
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root", None)
    await coordinator.register("child", "Child", "root", task="test")

    async def failed(**_kwargs: Any) -> None:
        raise RuntimeError("loop failed")

    monkeypatch.setattr(execution, "run_agent_loop", failed)
    await execution._start_child_runner(
        parent_ctx={},
        coordinator=coordinator,
        agents_db_path=tmp_path / "agents.db",
        sessions_to_close=[],
        run_config=RunConfig(),
        max_turns=1,
        interactive=False,
        child_agent=SimpleNamespace(name="Child"),
        child_id="child",
        name="Child",
        parent_id="root",
        task="test",
        skills=[],
        initial_input=[],
    )
    task = coordinator.runtimes["child"].task
    assert task is not None
    await task

    assert coordinator.statuses["child"] == "failed"
    assert registry.claim_provisioned_account("other") == "qa-one@example.com"


def test_concurrent_registration_has_one_owner(tmp_path: Path) -> None:
    _fresh(tmp_path)

    def attempt(agent_id: str) -> bool:
        return registry.register(
            "record-7319",
            "record",
            "agent",
            agent_id,
            target="https://shop.example",
            cleanup_hint="DELETE /records/7319",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        won = list(pool.map(attempt, (f"a{i}" for i in range(8))))

    assert sum(won) == 1
    owners = [
        agent_id
        for agent_id in (f"a{i}" for i in range(8))
        if registry.lookup_test_objects(agent_id)
    ]
    assert len(owners) == 1


def test_persistence_failure_rolls_back_and_allows_retry(tmp_path: Path, monkeypatch: Any) -> None:
    _fresh(tmp_path)
    original = Path.write_text
    failing = True

    def write_text(path: Path, *args: Any, **kwargs: Any) -> int:
        if failing and path.name == ".test_objects.json.tmp":
            raise OSError("disk full")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", write_text)
    arguments = ("alice", "account", "agent", "a1")
    assert not registry.register(
        *arguments, target="https://shop.example", cleanup_hint="DELETE /users/alice"
    )
    assert registry.lookup_test_objects("a1") == []
    failing = False
    assert registry.register(
        *arguments, target="https://shop.example", cleanup_hint="DELETE /users/alice"
    )


def test_failed_hydration_disables_writes_and_preserves_file(tmp_path: Path) -> None:
    state = tmp_path / ".state"
    state.mkdir()
    path = state / "test_objects.json"
    path.write_text("{broken", encoding="utf-8")
    registry.hydrate_test_objects_from_disk(state)

    assert not registry.register(
        "42",
        "record",
        "agent",
        "a1",
        target="https://shop.example",
        cleanup_hint="DELETE /records/42",
    )
    assert (
        registry.seed_provisioned_accounts(
            "<credential><username>qa@example.com</username></credential>"
        )
        == 0
    )
    assert path.read_text(encoding="utf-8") == "{broken"


def test_missing_state_preserves_surviving_cleanup_export(tmp_path: Path) -> None:
    export = tmp_path / "test_objects.csv"
    export.write_text("surviving cleanup inventory\n", encoding="utf-8")

    _fresh(tmp_path)

    assert export.read_text(encoding="utf-8") == "surviving cleanup inventory\n"
    assert not registry.register("seed", "object", "provisioned")


def test_partial_hydration_duplicate_preserves_cleanup_export(tmp_path: Path) -> None:
    state = tmp_path / ".state"
    state.mkdir()
    (state / "test_objects.json").write_text(
        json.dumps(
            {
                "valid": {
                    "target": "https://shop.example",
                    "identifier": "42",
                    "kind": "record",
                    "source": "agent",
                    "created_at": "2026-12-05T00:00:00+00:00",
                    "agent_id": "a1",
                    "cleanup_hint": "DELETE /records/42",
                },
                "invalid": {"identifier": "99"},
            }
        ),
        encoding="utf-8",
    )
    export = tmp_path / "test_objects.csv"
    export.write_text("surviving cleanup inventory\n", encoding="utf-8")

    registry.hydrate_test_objects_from_disk(state)

    assert not registry.register(
        "42",
        "record",
        "agent",
        "a1",
        target="https://shop.example",
        cleanup_hint="DELETE /records/42",
    )
    assert export.read_text(encoding="utf-8") == "surviving cleanup inventory\n"


def test_fresh_hydration_persists_empty_state_before_export(tmp_path: Path) -> None:
    state = tmp_path / ".state"
    _fresh(tmp_path)
    assert json.loads((state / "test_objects.json").read_text(encoding="utf-8")) == {}

    _fresh(tmp_path)

    assert registry.register("seed", "object", "provisioned")


def test_workspace_target_keys_preserve_case(tmp_path: Path) -> None:
    _fresh(tmp_path)
    for target in ("/workspace/A", "/workspace/a"):
        assert registry.register(
            "42", "record", "agent", "a1", target=target, cleanup_hint="delete record"
        )

    assert {item["target"] for item in registry.lookup_test_objects("a1")} == {
        "/workspace/A",
        "/workspace/a",
    }


def test_url_key_normalizes_scheme_and_host_but_preserves_path_case(tmp_path: Path) -> None:
    _fresh(tmp_path)
    assert registry.register(
        "42",
        "record",
        "agent",
        "a1",
        target="HTTPS://SHOP.Example/Records",
        cleanup_hint="delete record",
    )
    assert not registry.register(
        "42",
        "record",
        "agent",
        "a2",
        target="https://shop.example/Records",
        cleanup_hint="conflicting cleanup",
    )
    assert registry.register(
        "42",
        "record",
        "agent",
        "a1",
        target="https://shop.example/records",
        cleanup_hint="delete lowercase record",
    )


def test_hydration_rebuilds_missing_cleanup_export(tmp_path: Path) -> None:
    _fresh(tmp_path)
    assert registry.register(
        "42",
        "record",
        "agent",
        "a1",
        target="https://shop.example",
        cleanup_hint="DELETE /records/42",
    )
    export = tmp_path / "test_objects.csv"
    export.unlink()

    _fresh(tmp_path)

    with export.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    assert [(row["target"], row["identifier"]) for row in rows] == [("https://shop.example", "42")]


def test_duplicate_retry_repairs_failed_cleanup_export(tmp_path: Path, monkeypatch: Any) -> None:
    _fresh(tmp_path)
    original = Path.open
    failing = True

    def open_file(path: Path, *args: Any, **kwargs: Any) -> Any:
        if failing and path.name == ".test_objects.csv.tmp":
            raise OSError("export unavailable")
        return cast("Any", original(path, *args, **kwargs))

    monkeypatch.setattr(Path, "open", open_file)
    arguments = ("42", "record", "agent", "a1")
    options = {
        "target": "https://shop.example",
        "cleanup_hint": "DELETE /records/42",
    }
    assert registry.register(*arguments, **options)
    failing = False
    assert not registry.register(*arguments, **options)

    with (tmp_path / "test_objects.csv").open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    assert [(row["target"], row["identifier"]) for row in rows] == [("https://shop.example", "42")]


def test_creation_reminder_requires_http_status_context() -> None:
    for output in ("HTTP/1.1 201 Created", "HTTP status: 201", "201 Created"):
        assert "register_test_object" in registry.with_registration_reminder(output)
    for output in ("201 files", "job status 201", "host 10.0.2.201 up"):
        assert registry.with_registration_reminder(output) == output


def test_child_input_names_only_the_leased_account() -> None:
    message = child_initial_input(
        name="Auth",
        child_id="a1",
        parent_id="root",
        task="Test login",
        parent_history=[],
        provisioned_account="qa-one@example.com",
    )[0]["content"]
    assert "qa-one@example.com" in message
    assert "exclusively" in message
