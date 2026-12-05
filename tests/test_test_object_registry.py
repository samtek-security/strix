# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Ownership, leasing, and concurrency checks for the test-object registry."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from agents import RunConfig
from agents.tool_context import ToolContext

from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.inputs import child_initial_input
from strix.tools.test_objects import tools as registry


if TYPE_CHECKING:
    from pathlib import Path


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


def test_provisioned_account_is_exclusive_until_release(tmp_path: Path) -> None:
    _fresh(tmp_path)
    instructions = """
    <credential><username>qa-one@example.com</username></credential>
    <credential><username>qa-two@example.com</username></credential>
    """
    assert registry.seed_provisioned_accounts(instructions) == 2
    first = registry.claim_provisioned_account("a1")
    second = registry.claim_provisioned_account("a2")

    assert first and second and first != second
    assert registry.claim_provisioned_account("a1") == first
    assert registry.claim_provisioned_account("a3") is None
    registry.release_provisioned_accounts("a1")
    assert registry.claim_provisioned_account("a3") == first


async def test_agent_loop_releases_account_on_exit(tmp_path: Path, monkeypatch: Any) -> None:
    _fresh(tmp_path)
    registry.seed_provisioned_accounts("<username>qa-one@example.com</username>")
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
