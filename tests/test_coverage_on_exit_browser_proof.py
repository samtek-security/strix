# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""``_run_coverage_on_exit`` hands the SAME browser-proof host the agent's own tools drive to the
engine's deterministic coverage worker, never a second instance, and stays callable against an
engine pinned before the worker accepted that argument."""

from __future__ import annotations

import sys
import types
from typing import TYPE_CHECKING, Any

import pytest

from strix.core import runner


if TYPE_CHECKING:
    from pathlib import Path


def _install_fake_engine(
    monkeypatch: pytest.MonkeyPatch,
    *,
    accepts_browser_proof_host: bool,
    calls: list[dict[str, Any]],
) -> None:
    gateway_module = types.ModuleType("recon_engine.backends.gateway_capture_client")

    async def persist(_scan_id: str, _run_dir: Any) -> None:
        return None

    gateway_module.persist_gateway_coverage = persist  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, gateway_module.__name__, gateway_module)

    worker_module = types.ModuleType("recon_engine.coverage_worker")

    async def run_authz_worker_with_host(
        scan_id: str,
        _run_dir: Any,
        *,
        target_url: str = "",
        coverage_context: Any = None,
        browser_proof_host: Any = None,
    ) -> None:
        calls.append(
            {
                "scan_id": scan_id,
                "target_url": target_url,
                "coverage_context": coverage_context,
                "browser_proof_host": browser_proof_host,
            }
        )

    # Mirrors an engine pinned before this parameter existed: an unexpected kwarg must raise
    # TypeError, exactly like the real function would, so the compatibility guard in
    # ``_run_coverage_on_exit`` is exercised against a real signature mismatch.
    async def run_authz_worker_without_host(
        scan_id: str, _run_dir: Any, *, target_url: str = "", coverage_context: Any = None
    ) -> None:
        calls.append(
            {"scan_id": scan_id, "target_url": target_url, "coverage_context": coverage_context}
        )

    worker_module.run_authz_worker = (  # type: ignore[attr-defined]
        run_authz_worker_with_host if accepts_browser_proof_host else run_authz_worker_without_host
    )
    monkeypatch.setitem(sys.modules, worker_module.__name__, worker_module)


@pytest.mark.asyncio
async def test_coverage_on_exit_hands_the_same_host_to_the_worker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[dict[str, Any]] = []
    _install_fake_engine(monkeypatch, accepts_browser_proof_host=True, calls=calls)
    host = object()

    await runner._run_coverage_on_exit(
        "scan-1",
        tmp_path,
        {"targets": [{"url": "https://example.test"}]},
        None,
        lambda _phase: None,
        host,
    )

    assert len(calls) == 1
    # The exact same object the agent's own tools drive, never a copy or a rebuild.
    assert calls[0]["browser_proof_host"] is host


@pytest.mark.asyncio
async def test_coverage_on_exit_omits_the_kwarg_for_an_engine_pinned_before_it_existed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[dict[str, Any]] = []
    _install_fake_engine(monkeypatch, accepts_browser_proof_host=False, calls=calls)
    host = object()

    # Must not raise: a strix merge that outruns the engine's matching pin bump still runs
    # every other part of the worker, instead of the whole call failing on an unknown kwarg.
    await runner._run_coverage_on_exit(
        "scan-2",
        tmp_path,
        {"targets": [{"url": "https://example.test"}]},
        None,
        lambda _phase: None,
        host,
    )

    assert len(calls) == 1
    assert "browser_proof_host" not in calls[0]


@pytest.mark.asyncio
async def test_coverage_on_exit_defaults_the_host_to_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[dict[str, Any]] = []
    _install_fake_engine(monkeypatch, accepts_browser_proof_host=True, calls=calls)

    await runner._run_coverage_on_exit(
        "scan-3",
        tmp_path,
        {"targets": [{"url": "https://example.test"}]},
        None,
        lambda _phase: None,
    )

    assert calls[0]["browser_proof_host"] is None
