import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest


CONTAINERS = Path(__file__).resolve().parents[1] / "containers"
SCRIPT = CONTAINERS / "opengrep-source-bundle.sh"

# Answers codeload URLs from a local directory, so build runs offline.
FAKE_CURL = r"""#!/usr/bin/env bash
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac
done
key="${url#https://codeload.github.com/}"
cp "$FAKE_CODELOAD/${key//\//_}" "$out"
"""


def _bash():
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required for the bundle script")
    return bash


def _run(bash, script, *args, env=None):
    return subprocess.run(  # noqa: S603
        [bash, str(script), *args], capture_output=True, text=True, check=False, env=env
    )


def _layout(tmp_path, version="2.0.0"):
    """A minimal containers tree pinning a top archive and one submodule archive."""
    root = tmp_path / "containers"
    (root / "notices/opengrep").mkdir(parents=True)
    (root / "opengrep-source").mkdir()
    shutil.copy(SCRIPT, root / SCRIPT.name)
    (root / "Dockerfile").write_text(f"FROM scratch\nARG OPENGREP_VERSION={version}\n")
    (root / "notices/opengrep/VERSION").write_text(f"{version}\n")
    (root / "notices/opengrep/LICENSE").write_text("LGPL-2.1 text\n")
    (root / "notices/opengrep/SOURCE").write_text(f"Published as opengrep-source-{version}.\n")
    codeload = tmp_path / "codeload"
    codeload.mkdir()
    commit = "a" * 40
    lines = [f"version {version}"]
    for path, repo, ref, url_ref in [
        (".", "opengrep/opengrep", f"v{version}", f"refs/tags/v{version}"),
        ("libs/dep", "example/dep", commit, commit),
    ]:
        data = f"{repo}@{ref}".encode()
        (codeload / f"{repo}/tar.gz/{url_ref}".replace("/", "_")).write_bytes(data)
        lines.append(f"archive {path} {repo} {ref} {hashlib.sha256(data).hexdigest()}")
    (root / "opengrep-source/MANIFEST").write_text("\n".join(lines) + "\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL)
    (bin_dir / "curl").chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "FAKE_CODELOAD": str(codeload)}
    return root, codeload, env


def test_shipped_pins_agree_with_the_image_version():
    bash = _bash()
    version = re.search(
        r"^ARG OPENGREP_VERSION=(\S+)$", (CONTAINERS / "Dockerfile").read_text(), re.M
    ).group(1)
    check = _run(bash, SCRIPT, "check")
    assert check.returncode == 0, check.stderr
    tag = _run(bash, SCRIPT, "tag")
    assert tag.stdout.strip() == f"opengrep-source-{version}"


def test_build_then_verify(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    bundle = tmp_path / "bundle"
    built = _run(bash, root / SCRIPT.name, "build", str(bundle), env=env)
    assert built.returncode == 0, built.stderr
    assert "verified opengrep-source-2.0.0: 2 archives" in built.stdout
    assert (bundle / "archives/libs__dep.tar.gz").read_bytes() == b"example/dep@" + b"a" * 40
    assert "-C opengrep/libs/dep" in (bundle / "ASSEMBLE").read_text()


def test_version_bump_without_new_pins_is_refused(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    (root / "Dockerfile").write_text("FROM scratch\nARG OPENGREP_VERSION=2.0.1\n")
    result = _run(bash, root / SCRIPT.name, "tag", env=env)
    assert result.returncode == 1
    assert "OPENGREP_VERSION is 2.0.1, MANIFEST pins 2.0.0" in result.stderr


def test_source_notice_must_name_the_tag(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    (root / "notices/opengrep/SOURCE").write_text("Published as opengrep-source-1.9.0.\n")
    result = _run(bash, root / SCRIPT.name, "check", env=env)
    assert result.returncode == 1
    assert "does not name opengrep-source-2.0.0" in result.stderr


def test_build_refuses_an_archive_that_does_not_match_its_pin(tmp_path):
    bash = _bash()
    root, codeload, env = _layout(tmp_path)
    (codeload / f"example_dep_tar.gz_{'a' * 40}").write_bytes(b"swapped")
    bundle = tmp_path / "bundle"
    result = _run(bash, root / SCRIPT.name, "build", str(bundle), env=env)
    assert result.returncode == 1
    assert "example/dep" in result.stderr
    assert not (bundle / "archives/libs__dep.tar.gz").exists()


@pytest.mark.parametrize("damage", ["tamper", "extra", "missing"])
def test_verify_refuses_a_damaged_bundle(tmp_path, damage):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    bundle = tmp_path / "bundle"
    assert _run(bash, root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
    archive = bundle / "archives/libs__dep.tar.gz"
    if damage == "tamper":
        archive.write_bytes(b"changed")
    elif damage == "extra":
        (bundle / "archives/unpinned.tar.gz").write_bytes(b"x")
    else:
        archive.unlink()
    result = _run(bash, root / SCRIPT.name, "verify", str(bundle), env=env)
    assert result.returncode == 1, result.stdout
