import shutil
import subprocess
from pathlib import Path

import pytest


CONTAINERS = Path(__file__).resolve().parents[1] / "containers"
CHECK = CONTAINERS / "check-notices.sh"


def _check(directory):
    return subprocess.run(  # noqa: S603
        [shutil.which("sh") or "sh", str(CHECK), str(directory)],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def notices(tmp_path):
    copy = tmp_path / "notices"
    shutil.copytree(CONTAINERS / "notices", copy)
    return copy


def test_the_shipped_notices_pass(notices):
    result = _check(notices)
    assert result.returncode == 0, result.stderr


def test_the_image_runs_the_check_before_it_copies():
    dockerfile = (CONTAINERS / "Dockerfile").read_text()
    assert "source=containers/check-notices.sh" in dockerfile
    assert dockerfile.index("check-notices.sh /tmp/standalone-notices") < dockerfile.index(
        "cp -R $tools /usr/share/doc/"
    )


@pytest.mark.parametrize(
    "where", ["gitleaks/EXTRA", "uv/nested/EXTRA", "TOPLEVEL", "uv/SHA256SUMS"]
)
def test_a_file_the_list_does_not_name_is_refused(notices, where):
    extra = notices / where
    extra.parent.mkdir(parents=True, exist_ok=True)
    extra.write_text("unlisted\n")
    result = _check(notices)
    assert result.returncode == 1
    assert where in result.stderr


def test_a_listed_file_that_changed_is_refused(notices):
    (notices / "trivy/LICENSE").write_text("changed\n")
    assert _check(notices).returncode == 1


def test_a_listed_file_that_is_missing_is_refused(notices):
    (notices / "trivy/LICENSE").unlink()
    assert _check(notices).returncode == 1


def test_a_link_is_refused(notices):
    (notices / "gitleaks/LINK").symlink_to("LICENSE")
    result = _check(notices)
    assert result.returncode == 1
    assert "link or special file" in result.stderr


def test_a_name_with_a_newline_is_refused(notices):
    (notices / "gitleaks/odd\nname").write_text("x\n")
    result = _check(notices)
    assert result.returncode == 1
    assert "newline" in result.stderr
