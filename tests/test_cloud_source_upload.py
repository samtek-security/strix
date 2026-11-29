"""Local-source packaging and scan upload tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import zipfile
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface import cloud
from strix.interface.cloud import http, source_upload


if TYPE_CHECKING:
    from pathlib import Path


class FakeResponse:
    def __init__(self, payload: Any, status_code: int = 200) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)
        self.content = b""
        self.ok = 200 <= status_code < 400
        self.headers = {"content-type": "application/json"}

    def json(self) -> Any:
        return self._payload


class MalformedJsonResponse(FakeResponse):
    def json(self) -> Any:
        raise ValueError("malformed JSON")


@pytest.fixture(autouse=True)
def _token_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_API_TOKEN", "test-token")


@pytest.fixture(autouse=True)
def _isolated_git_config(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Keep the operator's real global and system git config out of every test."""
    home = tmp_path_factory.mktemp("git-home")
    global_config = home / "gitconfig"
    global_config.write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "xdg"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    return global_config


def _git_source(tmp_path: Path) -> Path:
    git = shutil.which("git")
    assert git is not None
    subprocess.run([git, "init", "-q", str(tmp_path)], check=True)  # noqa: S603
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("hello\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("ignored.log\n", encoding="utf-8")
    (tmp_path / "ignored.log").write_text("ignored\n", encoding="utf-8")
    subprocess.run(  # noqa: S603
        [git, "-C", str(tmp_path), "add", "app.py", ".gitignore"], check=True
    )
    return tmp_path


def test_source_defaults_are_private_and_git_aware(tmp_path: Path) -> None:
    source = _git_source(tmp_path)
    (source / ".hidden.py").write_text("hidden\n", encoding="utf-8")
    (source / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    (source / "private.pem").write_text("secret\n", encoding="utf-8")
    (source / "fixture.zip").write_bytes(b"not really a zip")
    (source / "node_modules").mkdir()
    (source / "node_modules" / "dep.js").write_text("dep\n", encoding="utf-8")
    (source / "linked.py").symlink_to(source / "app.py")

    bundle = source_upload.prepare_source(
        str(source),
        include_hidden=False,
        include_sensitive=False,
        include_archives=False,
        exclude=[],
    )
    try:
        names = [item.archive_name for item in bundle.manifest.files]
        assert names == ["README.md", "app.py"]
        assert bundle.manifest.total_bytes > 0
        assert bundle.archive_bytes <= source_upload.MAX_ARCHIVE_BYTES
        assert bundle.manifest.excluded["hidden"] == 3
        assert bundle.manifest.excluded["sensitive_filename"] == 1
        assert bundle.manifest.excluded["nested_archive"] == 1
        assert bundle.manifest.excluded["dependency_or_build_output"] == 1
        assert bundle.manifest.excluded["symlink_or_non_file"] == 1
        with zipfile.ZipFile(bundle.archive_path) as archive:
            assert archive.namelist() == names
    finally:
        source_upload.remove_bundle(bundle)


def test_hidden_and_sensitive_files_need_separate_opt_ins(tmp_path: Path) -> None:
    source = _git_source(tmp_path)
    (source / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    (source / ".github").mkdir()
    (source / ".github" / "workflow.yml").write_text("name: test\n", encoding="utf-8")

    hidden = source_upload.select_source(source, include_hidden=True)
    hidden_names = {item.archive_name for item in hidden.files}
    assert ".github/workflow.yml" in hidden_names
    assert ".env" not in hidden_names

    sensitive = source_upload.select_source(source, include_hidden=True, include_sensitive=True)
    assert ".env" in {item.archive_name for item in sensitive.files}
    assert all(
        not name.startswith(".git/") for name in (item.archive_name for item in sensitive.files)
    )


def test_hidden_opt_in_still_excludes_common_credential_paths(tmp_path: Path) -> None:
    paths = [
        ".aws/credentials",
        ".git-credentials",
        ".docker/config.json",
        ".config/gcloud/application_default_credentials.json",
        ".config/gcloud/credentials.db",
        ".azure/accessTokens.json",
        ".kube/config",
    ]
    for relative in paths:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("credential material\n", encoding="utf-8")

    hidden_only = source_upload.select_source(tmp_path, include_hidden=True)
    assert not ({item.archive_name for item in hidden_only.files} & set(paths))
    assert hidden_only.excluded["sensitive_filename"] == len(paths)

    explicitly_sensitive = source_upload.select_source(
        tmp_path, include_hidden=True, include_sensitive=True
    )
    assert set(paths) <= {item.archive_name for item in explicitly_sensitive.files}


def test_hidden_opt_in_cannot_reenable_dependency_cache_or_build_dirs(tmp_path: Path) -> None:
    excluded_dirs = [
        ".venv",
        "env",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".gradle",
    ]
    for directory in excluded_dirs:
        path = tmp_path / directory / "artifact.txt"
        path.parent.mkdir(parents=True)
        path.write_text("generated\n", encoding="utf-8")
    (tmp_path / ".github" / "workflow.yml").parent.mkdir()
    (tmp_path / ".github" / "workflow.yml").write_text("name: test\n", encoding="utf-8")

    manifest = source_upload.select_source(tmp_path, include_hidden=True)

    names = {item.archive_name for item in manifest.files}
    assert ".github/workflow.yml" in names
    assert not any(name.split("/", 1)[0] in excluded_dirs for name in names)
    assert manifest.excluded["dependency_or_build_output"] == len(excluded_dirs)


def test_strixignore_and_cli_excludes_are_applied(tmp_path: Path) -> None:
    (tmp_path / "keep.py").write_text("keep\n", encoding="utf-8")
    (tmp_path / "generated.py").write_text("generated\n", encoding="utf-8")
    (tmp_path / "test_app.py").write_text("test\n", encoding="utf-8")
    (tmp_path / ".strixignore").write_text("generated.py\n", encoding="utf-8")

    manifest = source_upload.select_source(tmp_path, exclude=["test_*.py"])
    assert [item.archive_name for item in manifest.files] == ["keep.py"]
    assert manifest.excluded["user_pattern"] == 2


def test_strixignore_trailing_slash_excludes_the_whole_directory(tmp_path: Path) -> None:
    (tmp_path / "keep.py").write_text("keep\n", encoding="utf-8")
    private = tmp_path / "private" / "nested"
    private.mkdir(parents=True)
    (private / "secret.txt").write_text("do not upload\n", encoding="utf-8")
    cache = tmp_path / "packages" / "cache"
    cache.mkdir(parents=True)
    (cache / "artifact.txt").write_text("do not upload\n", encoding="utf-8")
    (tmp_path / ".strixignore").write_text("private/\n", encoding="utf-8")

    manifest = source_upload.select_source(tmp_path, exclude=["cache/"])

    assert [item.archive_name for item in manifest.files] == ["keep.py"]
    assert manifest.excluded["user_pattern"] >= 2


def test_source_limits_expanded_bytes_before_compression(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_upload, "MAX_TOTAL_BYTES", 5)
    (tmp_path / "large.py").write_bytes(b"a" * 6)
    with pytest.raises(http.CloudError, match="expanded-size limit"):
        source_upload.select_source(tmp_path)


def test_source_rejects_archives_by_suffix_and_actual_bytes(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (tmp_path / "dependency.jar").write_bytes(b"not-even-a-valid-archive")
    (tmp_path / "renamed-source.txt").write_bytes(b"PK\x03\x04" + b"x" * 32)
    tar_header = bytearray(512)
    tar_header[257:262] = b"ustar"
    (tmp_path / "renamed-tar.bin").write_bytes(tar_header)

    manifest = source_upload.select_source(tmp_path)

    assert [item.archive_name for item in manifest.files] == ["app.py"]
    assert manifest.excluded["nested_archive"] == 3


def test_source_enumeration_is_bounded_before_filtering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_upload, "MAX_CANDIDATE_PATHS", 2)
    for index in range(3):
        (tmp_path / f"file-{index}.py").write_text("safe\n", encoding="utf-8")

    with pytest.raises(http.CloudError, match="enumeration exceeded 2 paths"):
        source_upload.select_source(tmp_path)


def test_strixignore_size_and_pattern_counts_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ignore = tmp_path / ".strixignore"
    monkeypatch.setattr(source_upload, "MAX_IGNORE_BYTES", 4)
    ignore.write_text("12345", encoding="utf-8")
    with pytest.raises(http.CloudError, match="larger than the 4-byte limit"):
        source_upload.select_source(tmp_path)

    monkeypatch.setattr(source_upload, "MAX_IGNORE_BYTES", 1_000)
    monkeypatch.setattr(source_upload, "MAX_IGNORE_PATTERNS", 1)
    ignore.write_text("one\ntwo\n", encoding="utf-8")
    with pytest.raises(http.CloudError, match="more than 1 exclusion patterns"):
        source_upload.select_source(tmp_path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are not supported")
def test_strixignore_must_be_a_nonblocking_regular_file(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    os.mkfifo(tmp_path / ".strixignore")

    with pytest.raises(http.CloudError, match="must be a regular file"):
        source_upload.select_source(tmp_path)


def test_source_archive_rejects_a_path_swapped_after_manifest_review(tmp_path: Path) -> None:
    source_path = tmp_path / "app.py"
    source_path.write_bytes(b"safe")
    manifest = source_upload.select_source(tmp_path)

    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"oops")
    replacement.replace(source_path)

    with pytest.raises(http.CloudError, match="changed while the source archive was being built"):
        source_upload._write_archive(tmp_path / "source.zip", manifest.files)


def test_source_archive_rejects_same_inode_same_size_change_after_review(tmp_path: Path) -> None:
    source_path = tmp_path / "app.py"
    source_path.write_bytes(b"safe")
    manifest = source_upload.select_source(tmp_path)

    source_path.write_bytes(b"evil")
    selected = manifest.files[0]
    os.utime(
        source_path,
        ns=(selected.mtime_ns + 1_000_000, selected.mtime_ns + 1_000_000),
    )

    with pytest.raises(http.CloudError, match="changed while the source archive was being built"):
        source_upload._write_archive(tmp_path / "source.zip", manifest.files)


def test_source_dry_run_never_calls_the_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")

    def fail_request(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("dry-run must not make an API request")

    monkeypatch.setattr(http, "request", fail_request)
    assert (
        cloud.run_cloud(
            ["scans", "start", "--source", str(tmp_path), "--dry-run", "--show-files", "--json"]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["source"]["files"] == ["app.py"]
    assert payload["source"]["archive_sha256"]


def test_noninteractive_source_upload_requires_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    monkeypatch.setattr(
        http,
        "request",
        lambda *_args, **_kwargs: pytest.fail("approval must happen before any API request"),
    )
    assert cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--json"]) == 1
    output = capsys.readouterr().out
    assert "requires explicit approval" in output
    assert "--approve-sha256 <reviewed hash>" in output
    assert "--yes" in output
    assert "one-shot approval" in output


def test_source_digest_approval_rejects_a_changed_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    source = tmp_path / "app.py"
    source.write_text("print('reviewed')\n", encoding="utf-8")
    assert (
        cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--dry-run", "--json"]) == 0
    )
    approved = json.loads(capsys.readouterr().out)["source"]["archive_sha256"]
    source.write_text("print('changed')\n", encoding="utf-8")
    monkeypatch.setattr(
        http,
        "request",
        lambda *_args, **_kwargs: pytest.fail("a changed snapshot must not reach the API"),
    )

    assert (
        cloud.run_cloud(
            [
                "scans",
                "start",
                "--source",
                str(tmp_path),
                "--approve-sha256",
                approved,
                "--json",
            ]
        )
        == http.EXIT_ERROR
    )
    assert "does not match" in json.loads(capsys.readouterr().out)["error"]


def test_source_upload_is_completed_and_attached_to_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    calls: list[tuple[str, str, dict[str, Any]]] = []
    uploaded_path: Path | None = None

    def fake_request(method: str, path: str, **kwargs: Any) -> FakeResponse:
        calls.append((method, path, kwargs))
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-1",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/complete":
            return FakeResponse({"id": "upload-1"})
        if path == "/scans":
            return FakeResponse({"scan_id": "scan-1", "status": "pending"})
        raise AssertionError(path)

    def fake_upload(_url: str, _token: str, path: Path) -> None:
        nonlocal uploaded_path
        uploaded_path = path
        assert path.exists()

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(http, "upload_file", fake_upload)

    assert (
        cloud.run_cloud(
            ["scans", "start", "--source", str(tmp_path), "--yes", "--show-files", "--json"]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["upload_id"] == "upload-1"
    assert payload["scan"]["scan_id"] == "scan-1"
    assert payload["source"]["files"] == ["app.py"]
    scan_call = next(call for call in calls if call[1] == "/scans")
    assert scan_call[2]["body"] == {
        "engagement_type": "code_review",
        "upload_ids": ["upload-1"],
    }
    assert uploaded_path is not None and not uploaded_path.exists()


def test_source_upload_with_domain_is_a_live_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    calls: list[tuple[str, str, dict[str, Any]]] = []

    def fake_request(method: str, path: str, **kwargs: Any) -> FakeResponse:
        calls.append((method, path, kwargs))
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-1",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/complete":
            return FakeResponse({"id": "upload-1"})
        if path == "/scans":
            return FakeResponse({"scan_id": "scan-1", "status": "pending"})
        raise AssertionError(path)

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(http, "upload_file", lambda *_args, **_kwargs: None)

    assert (
        cloud.run_cloud(
            [
                "scans",
                "start",
                "--source",
                str(tmp_path),
                "--domain-ids",
                "domain-1",
                "--yes",
                "--json",
            ]
        )
        == 0
    )
    scan_call = next(call for call in calls if call[1] == "/scans")
    assert scan_call[2]["body"] == {
        "engagement_type": "live_test",
        "domain_ids": ["domain-1"],
        "upload_ids": ["upload-1"],
    }
    assert json.loads(capsys.readouterr().out)["scan"]["scan_id"] == "scan-1"


def test_failed_scan_deletes_completed_source_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    paths: list[tuple[str, str]] = []

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        paths.append((method, path))
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-1",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/complete":
            return FakeResponse({"id": "upload-1"})
        if path == "/scans":
            return FakeResponse({"detail": "not enough credits"}, status_code=402)
        if path == "/uploads/upload-1":
            return FakeResponse({"ok": True})
        raise AssertionError(path)

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(http, "upload_file", lambda *_args, **_kwargs: None)
    assert cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--yes", "--json"]) == 5
    assert ("DELETE", "/uploads/upload-1") in paths


@pytest.mark.parametrize(
    "failure",
    ["network", "server", "malformed_success", "malformed_json_success", "wrong_shape_success"],
)
def test_ambiguous_scan_launch_retains_completed_source_upload(
    failure: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: Any,
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    paths: list[tuple[str, str]] = []

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        paths.append((method, path))
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-ambiguous",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/complete":
            return FakeResponse({"id": "upload-ambiguous"})
        if path == "/scans":
            if failure == "network":
                raise http.CloudError("connection closed before a response")
            if failure == "server":
                return FakeResponse({"detail": "temporary failure"}, status_code=500)
            if failure == "malformed_json_success":
                return MalformedJsonResponse("accepted")
            if failure == "wrong_shape_success":
                return FakeResponse({})
            response = FakeResponse("accepted")
            response.headers = {"content-type": "text/html"}
            return response
        if path == "/uploads/upload-ambiguous":
            pytest.fail("an upload with an ambiguous launch must not be deleted")
        raise AssertionError(path)

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(http, "upload_file", lambda *_args, **_kwargs: None)

    assert (
        cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--yes", "--json"])
        == http.EXIT_ERROR
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["upload_id"] == "upload-ambiguous"
    assert payload["upload_retained"] is True
    assert payload["launch_outcome_unknown"] is True
    assert "outcome is unknown" in payload["error"]
    assert ("DELETE", "/uploads/upload-ambiguous") not in paths


def test_mismatched_upload_completion_response_is_cleaned_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    paths: list[tuple[str, str]] = []

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        paths.append((method, path))
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-expected",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/complete":
            return FakeResponse({"id": "upload-different"})
        if path == "/uploads/upload-expected":
            return FakeResponse({"ok": True})
        if path == "/scans":
            pytest.fail("a scan must not launch before upload completion is confirmed")
        raise AssertionError(path)

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(http, "upload_file", lambda *_args, **_kwargs: None)

    assert cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--yes"]) == 1
    assert ("DELETE", "/uploads/upload-expected") in paths


def test_interrupted_scan_launch_retains_completed_source_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    paths: list[tuple[str, str]] = []

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        paths.append((method, path))
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-interrupted",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/complete":
            return FakeResponse({"id": "upload-interrupted"})
        if path == "/scans":
            raise KeyboardInterrupt
        if path == "/uploads/upload-interrupted":
            pytest.fail("an upload with an interrupted launch must not be deleted")
        raise AssertionError(path)

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(http, "upload_file", lambda *_args, **_kwargs: None)

    assert cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--yes", "--json"]) == 130
    payload = json.loads(capsys.readouterr().out)
    assert payload["interrupted"] is True
    assert payload["upload_id"] == "upload-interrupted"
    assert payload["upload_retained"] is True
    assert payload["launch_outcome_unknown"] is True
    assert "scans list" in payload["error"]
    assert ("DELETE", "/uploads/upload-interrupted") not in paths


@pytest.mark.parametrize("cleanup_failure", ["timeout", "server"])
def test_failed_automatic_upload_cleanup_reports_retained_id(
    cleanup_failure: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: Any,
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        if path == "/uploads/request":
            return FakeResponse(
                {
                    "upload_id": "upload-orphaned",
                    "signed_url": "https://storage.test/object",
                    "token": "signed",
                }
            )
        if path == "/uploads/upload-orphaned" and method == "DELETE":
            if cleanup_failure == "timeout":
                raise http.CloudError("cleanup timed out")
            return FakeResponse({"detail": "cleanup unavailable"}, status_code=500)
        raise AssertionError((method, path))

    monkeypatch.setattr(http, "request", fake_request)
    monkeypatch.setattr(
        http,
        "upload_file",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(http.CloudError("upload failed")),
    )

    assert (
        cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--yes", "--json"])
        == http.EXIT_ERROR
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["upload_id"] == "upload-orphaned"
    assert payload["upload_retained"] is True
    assert payload["cleanup_unknown"] is True
    assert "uploads delete upload-orphaned" in payload["error"]


def test_incomplete_upload_credentials_delete_the_reserved_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    paths: list[tuple[str, str]] = []

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        paths.append((method, path))
        if path == "/uploads/request":
            return FakeResponse({"upload_id": "upload-incomplete"})
        if path == "/uploads/upload-incomplete":
            return FakeResponse({"ok": True})
        raise AssertionError(path)

    monkeypatch.setattr(http, "request", fake_request)
    assert cloud.run_cloud(["scans", "start", "--source", str(tmp_path), "--yes", "--json"]) == 1
    assert ("DELETE", "/uploads/upload-incomplete") in paths


def test_archive_source_is_rejected_with_directory_guidance(tmp_path: Path) -> None:
    archive = tmp_path / "backend.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("app.py", "print('safe')\n")

    with pytest.raises(http.CloudError, match="not an archive") as raised:
        source_upload.prepare_source(
            str(archive),
            include_hidden=False,
            include_sensitive=False,
            include_archives=False,
            exclude=[],
        )
    assert raised.value.next_step is not None
    assert "--source" in raised.value.next_step
    assert "--dry-run --show-files" in raised.value.next_step


def test_oversize_archive_names_largest_files_and_exclude_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (tmp_path / "big.bin").write_bytes(os.urandom(4096))
    monkeypatch.setattr(source_upload, "MAX_ARCHIVE_BYTES", 1024)

    with pytest.raises(http.CloudError, match=r"larger than the 0\.0 MiB upload limit") as raised:
        source_upload.prepare_source(
            str(tmp_path),
            include_hidden=False,
            include_sensitive=False,
            include_archives=False,
            exclude=[],
        )
    message = str(raised.value)
    assert message.index("big.bin") < message.index("app.py")
    assert raised.value.next_step is not None
    assert "--exclude" in raised.value.next_step
    assert "--dry-run --show-files" in raised.value.next_step
    assert not list(tmp_path.glob("strix-source-*.zip"))


def _set_global_excludes(global_config: Path, patterns: str) -> None:
    excludes = global_config.parent / "global-excludes"
    excludes.write_text(patterns, encoding="utf-8")
    global_config.write_text(f"[core]\n\texcludesFile = {excludes}\n", encoding="utf-8")


def test_global_excludes_preserve_upload_selection_and_report_archives(
    tmp_path: Path, _isolated_git_config: Path
) -> None:
    _set_global_excludes(_isolated_git_config, "*.zip\n")
    source = _git_source(tmp_path / "repo")
    (source / "hidden-by-global.zip").write_bytes(b"PK\x03\x04 not really a zip")

    manifest = source_upload.select_source(source)

    assert [item.archive_name for item in manifest.files] == ["README.md", "app.py"]
    assert manifest.excluded["git_ignored"] == 1
    assert manifest.excluded["nested_archive"] == 1
    assert manifest.excluded_total == 3  # plus the hidden .gitignore

    opted_in = source_upload.select_source(source, include_archives=True)
    assert [item.archive_name for item in opted_in.files] == ["README.md", "app.py"]
    assert opted_in.excluded["nested_archive"] == 1


def test_archives_in_globally_ignored_directory_are_counted_within_cap(
    tmp_path: Path, _isolated_git_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_global_excludes(_isolated_git_config, "private/\n")
    source = _git_source(tmp_path / "repo")
    private = source / "private"
    private.mkdir()
    (private / "secret.txt").write_text("secret", encoding="utf-8")
    (private / "one.zip").write_bytes(b"archive")
    (private / "disguised").write_bytes(b"PK\x03\x04 archive")
    (private / "link.zip").symlink_to(private / "one.zip")

    manifest = source_upload.select_source(source, include_archives=True)
    assert [item.archive_name for item in manifest.files] == ["README.md", "app.py"]
    assert manifest.excluded["nested_archive"] == 2
    assert manifest.excluded["git_ignored"] == 2  # ignored.log and private/

    monkeypatch.setattr(source_upload, "MAX_GIT_IGNORED_COUNT", 2)
    capped = source_upload.select_source(source)
    assert capped.excluded["git_ignored_truncated"] == 1
    assert capped.excluded_total <= 3  # two ignored entries plus the hidden .gitignore


def test_ignored_parent_audit_stays_inside_selected_source(tmp_path: Path) -> None:
    ignored = tmp_path / "ignored"
    selected = ignored / "selected"
    selected.mkdir(parents=True)
    (selected / "inside.zip").write_bytes(b"archive")
    (ignored / "outside.zip").write_bytes(b"archive")

    counts, truncated, _ = source_upload._tally_ignored(
        io.BytesIO(b"ignored/\0"), tmp_path, selected
    )

    assert not truncated
    assert counts["nested_archive"] == 1
    assert counts["git_ignored"] == 1


def test_ignored_directory_walk_budget_does_not_hide_later_git_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ignored = tmp_path / "ignored"
    ignored.mkdir()
    for index in range(12):
        (ignored / f"file{index}.txt").write_text("ordinary", encoding="utf-8")
    (tmp_path / "later.zip").write_bytes(b"archive")
    monkeypatch.setattr(source_upload, "MAX_GIT_IGNORED_COUNT", 3)
    monkeypatch.setattr(source_upload, "_RAW_RECORD_FACTOR", 1)

    counts, truncated, _ = source_upload._tally_ignored(
        io.BytesIO(b"ignored/\0later.zip\0"), tmp_path, tmp_path
    )

    assert truncated
    assert counts["git_ignored"] == 1
    assert counts["nested_archive"] == 1


def test_ignored_directory_swap_to_symlink_cannot_escape_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    ignored = source / "ignored"
    ignored.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "outside.zip").write_bytes(b"archive")
    real_open = os.open
    swapped = False

    def swap_directory(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        nonlocal swapped
        if path == "ignored" and kwargs.get("dir_fd") is not None and not swapped:
            swapped = True
            ignored.rename(source / "ignored-saved")
            ignored.symlink_to(outside, target_is_directory=True)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(source_upload.os, "open", swap_directory)
    counts, truncated, _ = source_upload._tally_ignored(
        io.BytesIO(b"source/ignored/\0"), tmp_path, source
    )
    assert swapped
    assert truncated
    assert counts["nested_archive"] == 0


def test_ignored_regular_file_replaced_by_fifo_does_not_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    candidate = tmp_path / "payload"
    candidate.write_bytes(b"ordinary")
    real_open = os.open
    swapped = False

    def swap_file(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        nonlocal swapped
        if path == "payload" and kwargs.get("dir_fd") is not None:
            assert flags & os.O_NONBLOCK
            swapped = True
            candidate.unlink()
            os.mkfifo(candidate)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(source_upload.os, "open", swap_file)
    counts, truncated, _ = source_upload._tally_ignored(
        io.BytesIO(b"payload\0"), tmp_path, tmp_path
    )
    assert swapped
    assert not truncated
    assert counts["git_ignored"] == 1


def test_unreadable_ignored_directory_marks_incomplete_and_counts_other_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "denied").mkdir()
    accessible = tmp_path / "accessible"
    accessible.mkdir()
    (accessible / "inside.zip").write_bytes(b"archive")
    real_open_directory = source_upload._open_ignored_directory

    def reject_directory(parent_fd: int, relative: Path) -> int:
        if relative.as_posix() == "denied":
            raise PermissionError("denied")
        return real_open_directory(parent_fd, relative)

    monkeypatch.setattr(source_upload, "_open_ignored_directory", reject_directory)
    counts, truncated, _ = source_upload._tally_ignored(
        io.BytesIO(b"denied/\0accessible/\0"), tmp_path, tmp_path
    )
    assert truncated
    assert counts["nested_archive"] == 1
    assert counts["git_ignored"] == 2


@pytest.mark.parametrize("kind", ["directory", "symlink"])
def test_ignored_tree_budget_counts_every_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    ignored = tmp_path / "ignored"
    ignored.mkdir()
    for index in range(8):
        entry = ignored / f"entry{index}"
        if kind == "directory":
            entry.mkdir()
        else:
            entry.symlink_to(tmp_path / "missing")
    monkeypatch.setattr(source_upload, "MAX_GIT_IGNORED_COUNT", 2)
    monkeypatch.setattr(source_upload, "_RAW_RECORD_FACTOR", 2)

    counts, truncated, listing_stopped = source_upload._tally_ignored(
        io.BytesIO(b"ignored/\0"), tmp_path, tmp_path
    )
    assert counts["git_ignored"] == 1
    assert truncated
    assert not listing_stopped


def test_git_listing_error_is_not_masked_by_incomplete_archive_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "private").mkdir()
    wrapper = tmp_path / "git-wrapper"
    wrapper.write_text("#!/bin/sh\nprintf 'private/\\000'\nexit 128\n", encoding="utf-8")
    wrapper.chmod(0o755)
    real_open_directory = source_upload._open_ignored_directory

    def reject_directory(parent_fd: int, relative: Path) -> int:
        if relative.as_posix() == "private":
            raise PermissionError("denied")
        return real_open_directory(parent_fd, relative)

    monkeypatch.setattr(source_upload, "_open_ignored_directory", reject_directory)
    with pytest.raises(http.CloudError, match="ignored source paths"):
        source_upload._count_git_ignored(str(wrapper), tmp_path, tmp_path, source_upload.Counter())


@pytest.mark.parametrize("failure", ["source_open", "missing_flags"])
def test_git_listing_error_survives_unavailable_archive_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    wrapper = tmp_path / "git-wrapper"
    wrapper.write_text("#!/bin/sh\nprintf 'private/\\000'\nexit 128\n", encoding="utf-8")
    wrapper.chmod(0o755)
    if failure == "source_open":

        def reject_source(_parent_fd: int, _relative: Path) -> int:
            raise PermissionError("denied")

        monkeypatch.setattr(source_upload, "_open_ignored_directory", reject_source)
    else:
        monkeypatch.delattr(source_upload.os, "O_NOFOLLOW")

    counts, truncated, listing_stopped = source_upload._tally_ignored(
        io.BytesIO(b"private/\0other.txt\0"), tmp_path, tmp_path
    )
    assert counts["git_ignored"] == 2
    assert truncated
    assert not listing_stopped
    with pytest.raises(http.CloudError, match="ignored source paths"):
        source_upload._count_git_ignored(str(wrapper), tmp_path, tmp_path, source_upload.Counter())


def test_ignored_directory_counts_once_and_classifier_exclusions_are_not_double_counted(
    tmp_path: Path,
) -> None:
    source = _git_source(tmp_path / "repo")
    (source / ".gitignore").write_text("build/\n.env\nsecrets.pem\n", encoding="utf-8")
    (source / "build").mkdir()
    for index in range(50):
        (source / "build" / f"out{index}.js").write_text("x\n", encoding="utf-8")
    (source / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    (source / "secrets.pem").write_text("secret\n", encoding="utf-8")

    manifest = source_upload.select_source(source, include_hidden=True)

    assert manifest.excluded["git_ignored"] == 3
    assert manifest.excluded["sensitive_filename"] == 0
    assert manifest.excluded["dependency_or_build_output"] == 0


def test_ignored_count_is_capped_and_never_rejects_the_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _git_source(tmp_path / "repo")
    (source / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
    for index in range(12):
        (source / f"f{index}.tmp").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(source_upload, "MAX_GIT_IGNORED_COUNT", 5)

    manifest = source_upload.select_source(source)

    assert [item.archive_name for item in manifest.files] == ["README.md", "app.py", "ignored.log"]
    assert manifest.excluded["git_ignored"] == 5
    assert manifest.excluded["git_ignored_truncated"] == 1
    assert manifest.excluded_total == 6  # the marker is not a path
    assert manifest.as_dict(show_files=False)["excluded_count"] == 6


def test_ignored_listing_failure_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _git_source(tmp_path / "repo")
    real_git = shutil.which("git")
    assert real_git is not None
    wrapper = tmp_path / "git-wrapper"
    wrapper.write_text(
        "#!/bin/sh\n"
        'for arg in "$@"; do [ "$arg" = "--ignored" ] && exit 128; done\n'
        f'exec {real_git} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    monkeypatch.setattr(source_upload.shutil, "which", lambda _name: str(wrapper))

    with pytest.raises(http.CloudError, match="ignored source paths"):
        source_upload.select_source(source)


def test_directory_with_its_own_gitignore_counts_once(tmp_path: Path) -> None:
    source = _git_source(tmp_path / "repo")
    cache = source / ".pytest_cache"
    (cache / "v" / "cache").mkdir(parents=True)
    (cache / ".gitignore").write_text("*\n", encoding="utf-8")
    (cache / "README.md").write_text("cache\n", encoding="utf-8")
    (cache / "v" / "cache" / "lastfailed").write_text("{}\n", encoding="utf-8")

    manifest = source_upload.select_source(source)

    assert manifest.excluded["git_ignored"] == 2  # ignored.log and .pytest_cache/


def test_self_ignoring_directory_children_are_bounded_by_the_raw_record_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _git_source(tmp_path / "repo")
    cache = source / ".cache"
    cache.mkdir()
    (cache / ".gitignore").write_text("*\n", encoding="utf-8")
    for index in range(40):
        (cache / f"f{index}").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(source_upload, "MAX_GIT_IGNORED_COUNT", 2)
    monkeypatch.setattr(source_upload, "_RAW_RECORD_FACTOR", 5)

    manifest = source_upload.select_source(source)

    assert manifest.excluded["git_ignored_truncated"] == 1
    assert manifest.excluded_truncated
