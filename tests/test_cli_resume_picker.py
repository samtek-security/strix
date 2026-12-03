# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Tests for `recon --resume` without a run name."""

from __future__ import annotations

import importlib
import json
import sys
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.paths import RUNS_DIR_NAME


if TYPE_CHECKING:
    from pathlib import Path


cli_main: Any = importlib.import_module("strix.interface.main")


def _write_run(base: Path, name: str, *, state: bool = True) -> None:
    run_dir = base / name
    (run_dir / ".state").mkdir(parents=True)
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "run_name": name,
                "status": "completed",
                "start_time": "2026-10-04T10:00:00+00:00",
                "targets_info": [
                    {
                        "type": "web_application",
                        "details": {"target_url": "https://example.com"},
                        "original": "https://example.com",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    if state:
        (run_dir / ".state" / "agents.json").write_text("{}", encoding="utf-8")


@pytest.mark.parametrize("argv", [["--resume"], ["-r", "previous"], ["-n", "--resume", "previous"]])
def test_resume_refused_before_opening_report(tmp_path, monkeypatch, capsys, argv):
    monkeypatch.chdir(tmp_path)
    _write_run(tmp_path / RUNS_DIR_NAME, "previous")
    report = tmp_path / RUNS_DIR_NAME / "previous" / "run.json"
    before = report.read_bytes()
    monkeypatch.setattr(sys, "argv", ["strix", *argv])
    with pytest.raises(SystemExit) as exc:
        cli_main.parse_arguments()
    assert exc.value.code == 2
    assert "session resume is disabled" in capsys.readouterr().err
    assert report.read_bytes() == before


def test_name_collision_preserves_existing_report(tmp_path, monkeypatch):
    from argparse import Namespace

    from strix.interface import scan_setup

    monkeypatch.chdir(tmp_path)
    _write_run(tmp_path / RUNS_DIR_NAME, "previous")
    report = tmp_path / RUNS_DIR_NAME / "previous" / "run.json"
    before = report.read_bytes()
    monkeypatch.setattr(scan_setup, "generate_run_name", lambda _: "previous")
    with pytest.raises(ValueError, match="run directory already exists"):
        scan_setup.prepare_run(Namespace(resume=None, targets_info=[]))
    assert report.read_bytes() == before
