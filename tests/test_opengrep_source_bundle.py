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


def _git(cwd, *args):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(cwd),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)  # noqa: S603, S607


def _repo(base, name, gitlinks=(), tag=None):
    """A local stand-in for github.com/<name>: one commit that carries the given submodules."""
    if shutil.which("git") is None:
        pytest.skip("git is required for the upstream pin check")
    repo = base / f"{name}.git"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    (repo / "README").write_text(name)
    _git(repo, "add", "README")
    if gitlinks:
        modules = "".join(
            f'[submodule "{path}"]\n\tpath = {path}\n\turl = https://github.com/{sub}.git\n'
            for path, sub, _ in gitlinks
        )
        (repo / ".gitmodules").write_text(modules)
        _git(repo, "add", ".gitmodules")
        for path, _, commit in gitlinks:
            _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{commit},{path}")
    _git(repo, "commit", "-q", "-m", "commit")
    if tag:
        _git(repo, "tag", tag)
    out = subprocess.run(
        ["git", "rev-parse", "HEAD"],  # noqa: S607
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


def _layout(tmp_path, version="2.0.0", pinned_dep=None, nested=None):
    """A minimal containers tree pinning a top archive and one submodule archive.

    The upstream stand-in is real git. pinned_dep overrides the commit the MANIFEST pins for the
    submodule. nested adds a submodule inside it: "pinned" lists it in the MANIFEST, "missing"
    leaves it out.
    """
    root = tmp_path / "containers"
    (root / "notices/opengrep").mkdir(parents=True)
    (root / "opengrep-source").mkdir()
    shutil.copy(SCRIPT, root / SCRIPT.name)
    (root / "Dockerfile").write_text(f"FROM scratch\nARG OPENGREP_VERSION={version}\n")
    (root / "notices/opengrep/VERSION").write_text(f"{version}\n")
    (root / "notices/opengrep/LICENSE").write_text("LGPL-2.1 text\n")
    (root / "notices/opengrep/SOURCE").write_text(f"Published as opengrep-source-{version}.\n")
    upstream = tmp_path / "upstream"
    inner = _repo(upstream, "example/nested") if nested else None
    dep = _repo(upstream, "example/dep", [("vendor/n", "example/nested", inner)] if nested else [])
    _repo(upstream, "opengrep/opengrep", [("libs/dep", "example/dep", dep)], tag=f"v{version}")
    codeload = tmp_path / "codeload"
    codeload.mkdir()
    pins = [
        (".", "opengrep/opengrep", f"v{version}", f"refs/tags/v{version}"),
        ("libs/dep", "example/dep", pinned_dep or dep, pinned_dep or dep),
    ]
    if nested == "pinned":
        pins.append(("libs/dep/vendor/n", "example/nested", inner, inner))
    lines = [f"version {version}"]
    for path, repo, ref, url_ref in pins:
        data = f"{repo}@{ref}".encode()
        (codeload / f"{repo}/tar.gz/{url_ref}".replace("/", "_")).write_bytes(data)
        lines.append(f"archive {path} {repo} {ref} {hashlib.sha256(data).hexdigest()}")
    (root / "opengrep-source/MANIFEST").write_text("\n".join(lines) + "\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL)
    (bin_dir / "curl").chmod(0o755)
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "FAKE_CODELOAD": str(codeload),
        "OPENGREP_SOURCE_GIT_BASE": f"file://{upstream}",
    }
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
    assert (bundle / "archives/libs__dep.tar.gz").read_bytes().startswith(b"example/dep@")
    assert "-C opengrep/libs/dep" in (bundle / "ASSEMBLE").read_text()


def test_build_and_standalone_verify_each_fetch_every_tree_once(tmp_path):
    root, _, env = _layout(tmp_path, nested="pinned")
    log = tmp_path / "fetches"
    env["FETCH_LOG"] = str(log)
    git = tmp_path / "bin/git"
    git.write_text(
        "#!/bin/bash\nfor arg do\n"
        '  case "$arg" in file://*.git) echo "${arg##*/}" >> "$FETCH_LOG" ;; esac\n'
        'done\nexec /usr/bin/git "$@"\n'
    )
    git.chmod(0o755)
    for command in ("build", "verify"):
        log.write_text("")
        result = _run(_bash(), root / SCRIPT.name, command, str(tmp_path / "bundle"), env=env)
        assert result.returncode == 0, result.stderr
        assert log.read_text().splitlines() == ["opengrep.git", "dep.git", "nested.git"]


def test_version_bump_without_new_pins_is_refused(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    (root / "Dockerfile").write_text("FROM scratch\nARG OPENGREP_VERSION=2.0.1\n")
    result = _run(bash, root / SCRIPT.name, "tag", env=env)
    assert result.returncode == 1
    assert "OPENGREP_VERSION is 2.0.1, MANIFEST pins 2.0.0" in result.stderr


@pytest.mark.parametrize(
    "text",
    [
        "Published as opengrep-source-1.9.0.\n",
        "Published as opengrep-source-2.0.0.1.\n",
        "Published as opengrep-source-2.0.0, formerly opengrep-source-1.9.0.\n",
        "Published next to the image.\n",
    ],
)
def test_source_notice_must_name_exactly_the_tag(tmp_path, text):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    (root / "notices/opengrep/SOURCE").write_text(text)
    result = _run(bash, root / SCRIPT.name, "check", env=env)
    assert result.returncode == 1
    assert "must name exactly opengrep-source-2.0.0" in result.stderr


def test_a_manifest_line_with_a_short_digest_is_refused(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    manifest = root / "opengrep-source/MANIFEST"
    lines = manifest.read_text().splitlines()
    lines[-1] = lines[-1][:-1]
    manifest.write_text("\n".join(lines) + "\n")
    result = _run(bash, root / SCRIPT.name, "check", env=env)
    assert result.returncode == 1
    assert "malformed MANIFEST line for libs/dep" in result.stderr


def test_a_pin_the_upstream_tag_does_not_hold_is_refused(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path, pinned_dep="b" * 40)
    assert _run(bash, root / SCRIPT.name, "check", env=env).returncode == 0
    for args in (["pins"], ["build", str(tmp_path / "bundle")]):
        result = _run(bash, root / SCRIPT.name, *args, env=env)
        assert result.returncode == 1, args
        assert "MANIFEST submodules differ from the v2.0.0 tree" in result.stderr
    assert not (tmp_path / "bundle").exists()


def test_a_nested_submodule_the_manifest_omits_is_refused(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path, nested="missing")
    assert _run(bash, root / SCRIPT.name, "check", env=env).returncode == 0
    for args in (["pins"], ["build", str(tmp_path / "bundle")]):
        result = _run(bash, root / SCRIPT.name, *args, env=env)
        assert result.returncode == 1, args
        assert "libs/dep/vendor/n example/nested" in result.stderr
    assert not (tmp_path / "bundle").exists()


def test_a_nested_submodule_is_bundled_at_its_pin(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path, nested="pinned")
    bundle = tmp_path / "bundle"
    built = _run(bash, root / SCRIPT.name, "build", str(bundle), env=env)
    assert built.returncode == 0, built.stderr
    assert "3 archives" in built.stdout
    assert (bundle / "archives/libs__dep__vendor__n.tar.gz").is_file()
    assembly = (bundle / "ASSEMBLE").read_text()
    assert "mkdir -p opengrep/libs/dep/vendor/n" in assembly


def test_a_nested_submodule_pinned_to_another_commit_is_refused(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path, nested="pinned")
    manifest = root / "opengrep-source/MANIFEST"
    lines = manifest.read_text().splitlines()
    parts = lines[-1].split()
    parts[3] = "c" * 40
    lines[-1] = " ".join(parts)
    manifest.write_text("\n".join(lines) + "\n")
    result = _run(bash, root / SCRIPT.name, "pins", env=env)
    assert result.returncode == 1
    assert "libs/dep/vendor/n" in result.stderr


def test_build_refuses_an_archive_that_does_not_match_its_pin(tmp_path):
    bash = _bash()
    root, codeload, env = _layout(tmp_path)
    (next(codeload.glob("example_dep_tar.gz_*"))).write_bytes(b"swapped")
    bundle = tmp_path / "bundle"
    result = _run(bash, root / SCRIPT.name, "build", str(bundle), env=env)
    assert result.returncode == 1
    assert "example/dep" in result.stderr
    assert not (bundle / "archives/libs__dep.tar.gz").exists()


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        ("tamper", "does not match its pinned checksum"),
        ("extra", "holds files the MANIFEST does not pin"),
        ("missing", "is missing or does not match"),
        ("assembly", "ASSEMBLE does not match the MANIFEST"),
        ("symlink", "holds a link or special file"),
        ("linked archive", "holds a link or special file"),
    ],
)
def test_verify_refuses_a_damaged_bundle(tmp_path, damage, message):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    bundle = tmp_path / "bundle"
    assert _run(bash, root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
    archive = bundle / "archives/libs__dep.tar.gz"
    if damage == "tamper":
        archive.write_bytes(b"changed")
    elif damage == "extra":
        (bundle / "archives/unpinned.tar.gz").write_bytes(b"x")
    elif damage == "missing":
        archive.unlink()
    elif damage == "assembly":
        with (bundle / "ASSEMBLE").open("a") as f:
            f.write("  tar -xzf archives/elsewhere.tar.gz\n")
    elif damage == "symlink":
        (bundle / "archives/extra.tar.gz").symlink_to(archive)
    else:
        # The link points at the right bytes, so only the link check stops it.
        real = tmp_path / "dep.tar.gz"
        archive.rename(real)
        archive.symlink_to(real)
    result = _run(bash, root / SCRIPT.name, "verify", str(bundle), env=env)
    assert result.returncode == 1, result.stdout
    assert message in result.stderr


@pytest.mark.parametrize("mode", ["link", "link slash", "dotdot"])
def test_build_refuses_a_linked_or_escaping_bundle_directory(tmp_path, mode):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    link = tmp_path / "bundle"
    link.symlink_to(elsewhere)
    target = {"link": str(link), "link slash": f"{link}/", "dotdot": f"{tmp_path}/x/../bundle"}[
        mode
    ]
    result = _run(bash, root / SCRIPT.name, "build", target, env=env)
    assert result.returncode == 1
    assert list(elsewhere.iterdir()) == []
    assert "symbolic link" in result.stderr or "climbs out" in result.stderr


def test_verify_refuses_a_linked_bundle_directory(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    real = tmp_path / "real"
    assert _run(bash, root / SCRIPT.name, "build", str(real), env=env).returncode == 0
    link = tmp_path / "bundle"
    link.symlink_to(real)
    for target in (str(link), f"{link}/"):
        result = _run(bash, root / SCRIPT.name, "verify", target, env=env)
        assert result.returncode == 1
        assert "symbolic link" in result.stderr


def test_a_mirror_missing_the_last_dependency_fails_pins(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path, nested="pinned")
    ok = _run(bash, root / SCRIPT.name, "pins", env=env)
    assert ok.returncode == 0, ok.stderr
    shutil.rmtree(tmp_path / "upstream/example/nested.git")
    for args in (["pins"], ["build", str(tmp_path / "bundle")]):
        result = _run(bash, root / SCRIPT.name, *args, env=env)
        assert result.returncode == 1, args
        assert "ok opengrep-source" not in result.stdout
        assert "cannot read" in result.stderr
    assert not (tmp_path / "bundle").exists()


@pytest.mark.parametrize("command", ["build", "verify"])
def test_a_bundle_directory_under_a_linked_parent_is_refused(tmp_path, command):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "parent").symlink_to(real)
    result = _run(bash, root / SCRIPT.name, command, str(tmp_path / "parent/bundle"), env=env)
    assert result.returncode == 1
    assert "symbolic link" in result.stderr
    assert list(real.iterdir()) == []


def test_a_failing_tree_listing_is_not_read_as_a_repository_without_submodules(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path, nested="pinned")
    real_git = shutil.which("git")
    wrapper = tmp_path / "bin/git"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        'for a in "$@"; do [ "$a" = ls-tree ] && [ -n "$FAKE_LSTREE_FAIL" ] && exit 1; done\n'
        f'exec {real_git} "$@"\n'
    )
    wrapper.chmod(0o755)
    ok = _run(bash, root / SCRIPT.name, "pins", env=env | {"FAKE_LSTREE_FAIL": ""})
    assert ok.returncode == 0, ok.stderr
    for args in (["pins"], ["build", str(tmp_path / "bundle")]):
        result = _run(bash, root / SCRIPT.name, *args, env=env | {"FAKE_LSTREE_FAIL": "1"})
        assert result.returncode == 1, args
        assert "ok opengrep-source" not in result.stdout
        assert "cannot list the tree" in result.stderr
    assert not (tmp_path / "bundle").exists()


def test_verify_refuses_a_path_that_ends_in_a_newline(tmp_path):
    bash = _bash()
    root, _, env = _layout(tmp_path)
    bundle = tmp_path / "bundle"
    assert _run(bash, root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
    (bundle / "archives/libs__dep.tar.gz\n").write_bytes(
        (bundle / "archives/libs__dep.tar.gz").read_bytes()
    )
    result = _run(bash, root / SCRIPT.name, "verify", str(bundle), env=env)
    assert result.returncode == 1
    assert "newline" in result.stderr


@pytest.mark.parametrize("command", ["build", "verify"])
@pytest.mark.parametrize("name", ["bundle\n", "parent\n/bundle"])
def test_bundle_directory_argument_with_newline_is_refused(tmp_path, command, name):
    root, _, env = _layout(tmp_path)
    result = _run(_bash(), root / SCRIPT.name, command, str(tmp_path / name), env=env)
    assert result.returncode == 1
    assert "newline" in result.stderr
    assert not (tmp_path / name).exists()
    assert not (tmp_path / "bundle").exists()
