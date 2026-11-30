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

    with pytest.raises(SystemExit) as exc:
        environment.pull_docker_image()

    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "build-sandbox-image.sh" in out
    assert "Docker image ready" not in out
