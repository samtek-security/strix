"""The root agent must follow up open coverage rows before finishing."""

from __future__ import annotations

import pytest

from strix.agents.prompt import render_system_prompt


_FOLLOW_UP = 'calls `list_coverage(outcome="needs_follow_up")` and follows up every row it returns'
_KEEP_GENUINE_GAPS = "stays `needs_follow_up` only when it is genuinely blocked"
_DISCOVERY = "DISCOVERY COMPLETENESS"
_SCOPE_LIMITED = "SCOPE-LIMITED DISCOVERY"
_NO_EXHAUSTION = "A COMPLETED CHECKLIST IS NOT EXHAUSTION"
_ROOT_OWNS = "ROUTE DISCOVERY IS YOURS TO ACCOUNT FOR"
_WORKER_STAYS = "ROUTE DISCOVERY IS NOT YOURS UNLESS ASSIGNED"

_HTTP_SCOPE = {
    "authorized_targets": [{"type": "web_application", "value": "https://app.example.test"}]
}
_SOURCE_SCOPE = {
    "authorized_targets": [
        {"type": "repository", "value": "repo", "workspace_path": "/workspace/repo"}
    ]
}


@pytest.mark.parametrize("scan_mode", ["quick", "standard", "deep"])
@pytest.mark.parametrize("is_whitebox", [False, True])
@pytest.mark.parametrize("is_root", [False, True])
def test_prompt_follows_up_open_coverage(scan_mode: str, is_whitebox: bool, is_root: bool) -> None:
    prompt = render_system_prompt(scan_mode=scan_mode, is_whitebox=is_whitebox, is_root=is_root)

    assert prompt
    assert _FOLLOW_UP in prompt
    assert _KEEP_GENUINE_GAPS in prompt


@pytest.mark.parametrize("is_root", [False, True])
def test_live_discovery_instruction_only_appears_for_http_scope(is_root: bool) -> None:
    source_only = render_system_prompt(is_root=is_root, system_prompt_context=_SOURCE_SCOPE)
    http = render_system_prompt(is_root=is_root, system_prompt_context=_HTTP_SCOPE)

    assert _DISCOVERY not in source_only
    assert _DISCOVERY in http
    assert _NO_EXHAUSTION not in source_only
    assert _NO_EXHAUSTION in http


def test_the_root_owns_discovery_and_sees_the_scope_exception_first() -> None:
    root = render_system_prompt(is_root=True, system_prompt_context=_HTTP_SCOPE)

    assert _SCOPE_LIMITED in root
    assert _ROOT_OWNS in root
    assert _WORKER_STAYS not in root
    assert "discovery_out_of_scope" in root
    assert root.index(_SCOPE_LIMITED) < root.index(_ROOT_OWNS) < root.index(_DISCOVERY)


def test_a_worker_is_told_to_stay_inside_its_assignment() -> None:
    worker = render_system_prompt(is_root=False, system_prompt_context=_HTTP_SCOPE)

    assert _WORKER_STAYS in worker
    assert _ROOT_OWNS not in worker
    # finish_scan is root-only, so a worker is never told to call it.
    assert _SCOPE_LIMITED not in worker
    assert "discovery_out_of_scope" not in worker
    assert "unless your task assigns route discovery for a named target" in worker
    assert worker.index(_WORKER_STAYS) < worker.index(_DISCOVERY)


def test_the_assigned_checklist_is_the_same_work_for_either_role() -> None:
    root = render_system_prompt(is_root=True, system_prompt_context=_HTTP_SCOPE)
    worker = render_system_prompt(is_root=False, system_prompt_context=_HTTP_SCOPE)
    checklist = "when route discovery for a target is yours"

    for prompt in (root, worker):
        assert checklist in prompt
        assert "at least 50 wordlist entries" in prompt
        assert "absent_artifacts" in prompt


@pytest.mark.parametrize("is_root", [False, True])
def test_the_http_prompt_forbids_a_route_space_exhaustion_claim(is_root: bool) -> None:
    http = render_system_prompt(is_root=is_root, system_prompt_context=_HTTP_SCOPE)

    assert _NO_EXHAUSTION in http
    assert http.index(_DISCOVERY) < http.index(_NO_EXHAUSTION)
    assert "Never write that the route space is exhausted" in http


@pytest.mark.parametrize("is_root", [True, False])
def test_the_agent_is_told_to_think_where_it_plans(is_root: bool) -> None:
    prompt = render_system_prompt(is_root=is_root)
    assert "Use think for non-trivial planning" in prompt
    assert "DELIBERATE" not in prompt
    assert "One test at a time" not in prompt
