"""The root agent must follow up open coverage rows before finishing."""

from __future__ import annotations

import pytest

from strix.agents.prompt import render_system_prompt


_FOLLOW_UP = 'calls `list_coverage(outcome="needs_follow_up")` and follows up every row it returns'
_KEEP_GENUINE_GAPS = "stays `needs_follow_up` only when it is genuinely blocked"
_DISCOVERY = "DISCOVERY COMPLETENESS"
_SCOPE_LIMITED = "SCOPE-LIMITED DISCOVERY"
_NO_EXHAUSTION = "A COMPLETED CHECKLIST IS NOT EXHAUSTION"


@pytest.mark.parametrize("scan_mode", ["quick", "standard", "deep"])
@pytest.mark.parametrize("is_whitebox", [False, True])
@pytest.mark.parametrize("is_root", [False, True])
def test_prompt_follows_up_open_coverage(scan_mode: str, is_whitebox: bool, is_root: bool) -> None:
    prompt = render_system_prompt(scan_mode=scan_mode, is_whitebox=is_whitebox, is_root=is_root)

    assert prompt
    assert _FOLLOW_UP in prompt
    assert _KEEP_GENUINE_GAPS in prompt


def test_live_discovery_instruction_only_appears_for_http_scope() -> None:
    source_only = render_system_prompt(
        system_prompt_context={
            "authorized_targets": [
                {"type": "repository", "value": "repo", "workspace_path": "/workspace/repo"}
            ]
        }
    )
    http = render_system_prompt(
        system_prompt_context={
            "authorized_targets": [{"type": "web_application", "value": "https://app.example.test"}]
        }
    )

    assert _DISCOVERY not in source_only
    assert _DISCOVERY in http
    assert _SCOPE_LIMITED not in source_only
    assert _SCOPE_LIMITED in http
    assert http.index(_SCOPE_LIMITED) < http.index(_DISCOVERY)
    assert "discovery_out_of_scope" in http


def test_the_http_prompt_forbids_a_route_space_exhaustion_claim() -> None:
    http = render_system_prompt(
        system_prompt_context={
            "authorized_targets": [{"type": "web_application", "value": "https://app.example.test"}]
        }
    )

    assert _NO_EXHAUSTION in http
    assert http.index(_DISCOVERY) < http.index(_NO_EXHAUSTION)
    assert "Never write that the route space is exhausted" in http
    assert "absent_artifacts" in http
