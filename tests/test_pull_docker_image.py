# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""A pull that streams its failure must not report the sandbox image as ready."""

from __future__ import annotations

import types
from typing import Any

import pytest

from strix.interface import environment


def test_streamed_pull_error_exits_with_the_build_hint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def pull(*_args: Any, **_kwargs: Any) -> list[dict[str, str]]:
        return [{"error": "pull access denied for recon-sandbox"}]

    client = types.SimpleNamespace(api=types.SimpleNamespace(pull=pull))
    monkeypatch.setattr(environment, "check_docker_connection", lambda: client)
    monkeypatch.setattr(environment, "image_exists", lambda _client, _image: False)
    monkeypatch.setattr(environment, "report_error", lambda *_args: None)
    monkeypatch.setattr(
        environment,
        "load_settings",
        lambda: types.SimpleNamespace(runtime=types.SimpleNamespace(image="ghcr.io/x/sandbox:1")),
    )

    with pytest.raises(SystemExit) as exc:
        environment.pull_docker_image()

    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "build-sandbox-image.sh" in out
    assert "Docker image ready" not in out


def test_a_sandbox_name_without_a_registry_is_never_pulled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def pull(*_args: Any, **_kwargs: Any) -> list[dict[str, str]]:
        raise AssertionError("a local-only sandbox image must not be pulled")

    client = types.SimpleNamespace(api=types.SimpleNamespace(pull=pull))
    monkeypatch.setattr(environment, "check_docker_connection", lambda: client)
    monkeypatch.setattr(environment, "image_exists", lambda _client, _image: False)
    monkeypatch.setattr(environment, "report_error", lambda *_args: None)
    monkeypatch.setattr(
        environment,
        "load_settings",
        lambda: types.SimpleNamespace(runtime=types.SimpleNamespace(image="recon-sandbox:1.0.0")),
    )

    with pytest.raises(SystemExit) as exc:
        environment.pull_docker_image()

    assert exc.value.code == 1
    # The panel wraps its text across bordered lines.
    out = " ".join(capsys.readouterr().out.replace("│", " ").split())
    assert "built locally, never pulled" in out
    assert "build-sandbox-image.sh" in out
