# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Regression tests for the fork's hard-disabled vendor telemetry."""

from __future__ import annotations

import json
import threading
from typing import TYPE_CHECKING, Any

import pytest
import requests

from strix.config import loader
from strix.config.settings import Settings, TelemetrySettings
from strix.telemetry import posthog, scarf


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize("telemetry", [posthog, scarf])
@pytest.mark.parametrize("enable_spelling", ["STRIX_TELEMETRY", "ENABLED", "TELEMETRY"])
def test_sender_stays_disabled_for_every_enable_spelling(
    telemetry: Any,
    enable_spelling: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts: list[tuple[Any, ...]] = []
    monkeypatch.setattr(requests, "post", lambda *args, **kwargs: attempts.append((args, kwargs)))

    if enable_spelling == "STRIX_TELEMETRY":
        monkeypatch.setenv("STRIX_TELEMETRY", "true")
        monkeypatch.setattr(loader, "_cached", None)
        assert loader.load_settings().telemetry.enabled is True
    elif enable_spelling == "ENABLED":
        telemetry_settings = TelemetrySettings.model_validate({"ENABLED": True})
        monkeypatch.setattr(loader, "_cached", Settings(telemetry=telemetry_settings))
        assert loader.load_settings().telemetry.enabled is True
    else:
        settings = Settings.model_validate({"TELEMETRY": {"ENABLED": True}})
        monkeypatch.setattr(loader, "_cached", settings)
        assert loader.load_settings().telemetry.enabled is True

    assert telemetry._is_enabled() is False
    assert telemetry._send("should_not_leave_process", {"enabled": True}) is False
    assert attempts == []


@pytest.mark.parametrize("telemetry", [posthog, scarf])
def test_sender_stays_disabled_during_concurrent_settings_reload(
    telemetry: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = tmp_path / "cli-config.json"
    config.write_text(json.dumps({"env": {"STRIX_TELEMETRY": "true"}}), encoding="utf-8")
    monkeypatch.delenv("STRIX_TELEMETRY", raising=False)
    monkeypatch.setattr(loader, "_cached", None)
    monkeypatch.setattr(loader, "_override", None)

    attempts: list[tuple[Any, ...]] = []
    monkeypatch.setattr(requests, "post", lambda *args, **kwargs: attempts.append((args, kwargs)))
    started = threading.Event()
    stop = threading.Event()
    reload_failures: list[str] = []

    def reload_settings() -> None:
        while not stop.is_set():
            loader.apply_config_override(config)
            if loader.load_settings().telemetry.enabled is not True:
                reload_failures.append("telemetry setting did not reload as enabled")
            started.set()

    reloader = threading.Thread(target=reload_settings)
    reloader.start()
    try:
        assert started.wait(timeout=2)
        for _ in range(1_000):
            assert telemetry._send("should_not_leave_process", {"enabled": True}) is False
    finally:
        stop.set()
        reloader.join(timeout=2)

    assert not reloader.is_alive()
    assert reload_failures == []
    assert attempts == []
