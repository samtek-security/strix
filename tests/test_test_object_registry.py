# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Ownership, leasing, and concurrency checks for the test-object registry."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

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
                "cleanup_hint": "DELETE /api/uploads/4102",
            }
        ),
    )

    assert json.loads(result) == {"success": True, "registered": ["upload-4102"]}
    assert registry.lookup_test_objects("a2") == []
    owned = registry.lookup_test_objects("a1")
    assert owned[0]["agent_name"] == "Uploader"
    assert owned[0]["cleanup_hint"] == "DELETE /api/uploads/4102"
    assert not registry.register(
        "upload-4103", "upload", "agent", cleanup_hint="DELETE /api/uploads/4103"
    )


def test_kind_scopes_identifiers_and_short_alphabetic_ids_are_valid(tmp_path: Path) -> None:
    _fresh(tmp_path)
    assert registry.register("42", "upload", "agent", "a1", cleanup_hint="delete upload")
    assert registry.register("42", "record", "agent", "a1", cleanup_hint="delete record")
    assert registry.register("alice", "account", "agent", "a1", cleanup_hint="delete alice")
    assert not registry.register("42", "upload", "agent", "a2", cleanup_hint="other upload")
    assert {(item["kind"], item["identifier"]) for item in registry.lookup_test_objects("a1")} == {
        ("upload", "42"),
        ("record", "42"),
        ("account", "alice"),
    }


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

    async def finished(**_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(execution, "_run_agent_loop", finished)
    coordinator = AgentCoordinator()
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


def test_concurrent_registration_has_one_owner(tmp_path: Path) -> None:
    _fresh(tmp_path)

    def attempt(agent_id: str) -> bool:
        return registry.register(
            "record-7319",
            "record",
            "agent",
            agent_id,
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
    assert not registry.register(*arguments, cleanup_hint="DELETE /users/alice")
    assert registry.lookup_test_objects("a1") == []
    failing = False
    assert registry.register(*arguments, cleanup_hint="DELETE /users/alice")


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
