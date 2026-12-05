"""The contained sandbox image is built without Caido: nothing is installed, and the build fails if
anything of it is left."""

from __future__ import annotations

import gzip
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest


CONTAINERS = Path(__file__).resolve().parents[1] / "containers"
CHECK = CONTAINERS / "check-no-caido.sh"
DOCKERFILE = (CONTAINERS / "Dockerfile").read_text(encoding="utf-8")


def _run(root: Path) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        [shutil.which("sh") or "sh", str(CHECK), str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "usr/share/doc/gitleaks").mkdir(parents=True)
    (tmp_path / "usr/share/doc/gitleaks/LICENSE").write_text("MIT\n")
    (tmp_path / "usr/local/bin").mkdir(parents=True)
    (tmp_path / "usr/local/bin/nmap").write_text("#!/bin/sh\n")
    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").write_text(
        "Package: curl\nVersion: 8\n\nPackage: nmap\nVersion: 7\n"
    )
    return tmp_path


def test_a_clean_tree_passes(tree):
    result = _run(tree)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "path",
    [
        "usr/local/bin/caido-cli",
        "usr/share/doc/caido-cli/NOTICE",
        "app/.venv/lib/python3.13/site-packages/caido_sdk_client/__init__.py",
        "opt/recon-python/caido_api.py",
        "app/.venv/lib/python3.13/site-packages/caido_server_auth-0.1.3.dist-info/RECORD",
        "opt/Caido/readme",
    ],
)
def test_a_caido_named_file_or_directory_fails_the_check(tree, path):
    target = tree / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x\n")
    result = _run(tree)
    assert result.returncode == 1, result.stdout
    assert "still carries Caido" in result.stderr


def test_the_old_build_mount_path_is_no_longer_exempt(tree):
    """The build now mounts the checker under a neutral name; a real file at its former exempted
    path, mnt/check-no-caido.sh, must be caught like any other Caido-named path."""
    target = tree / "mnt/check-no-caido.sh"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x\n")
    result = _run(tree)
    assert result.returncode == 1, result.stdout
    assert "mnt/check-no-caido.sh" in result.stderr


def test_a_debian_package_fails_the_check(tree):
    status = tree / "var/lib/dpkg/status"
    status.write_text(status.read_text() + "\nPackage: caido-desktop\nVersion: 1\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "Debian packages: caido-desktop" in result.stderr


def test_an_unreadable_dpkg_status_fails_the_audit_rather_than_passing_silently(tree):
    status = tree / "var/lib/dpkg/status"
    status.chmod(0)
    try:
        if os.access(status, os.R_OK):
            pytest.skip("running as a user that can still read a chmod 0 file (e.g. root)")
        result = _run(tree)
        assert result.returncode == 2
        assert "could not read" in result.stderr
    finally:
        status.chmod(0o644)


def test_a_python_distribution_with_another_file_name_fails_the_check(tree):
    meta = tree / "app/lib/site-packages/renamed-1.0.dist-info/METADATA"
    meta.parent.mkdir(parents=True)
    meta.write_text("Metadata-Version: 2.1\nName: Caido-Sdk-Client\nVersion: 0.3.2\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "Python distributions" in result.stderr


def test_a_metadata_symlink_outside_the_root_fails_rather_than_reading_the_host(tree):
    """A METADATA symlink that escapes the audited root would make the result depend on bytes
    outside the image; it must fail closed the same way an escaping notice symlink does."""
    pkg = tree / "app/lib/site-packages/renamed-1.0.dist-info"
    pkg.mkdir(parents=True)
    outside = tree.parent / (tree.name + "-outside")
    outside.mkdir()
    (outside / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: caido-sdk-client\nVersion: 0.3.2\n"
    )
    (pkg / "METADATA").symlink_to(outside / "METADATA")
    result = _run(tree)
    assert result.returncode == 2
    assert "could not read" in result.stderr


def test_an_unreadable_python_metadata_file_fails_the_audit_rather_than_passing_silently(tree):
    meta = tree / "app/lib/site-packages/renamed-1.0.dist-info/METADATA"
    meta.parent.mkdir(parents=True)
    meta.write_text("Metadata-Version: 2.1\nName: caido-sdk-client\nVersion: 0.3.2\n")
    meta.chmod(0)
    try:
        if os.access(meta, os.R_OK):
            pytest.skip("running as a user that can still read a chmod 0 file (e.g. root)")
        result = _run(tree)
        assert result.returncode == 2
        assert "could not read" in result.stderr
    finally:
        meta.chmod(0o644)


def test_a_notice_that_names_caido_fails_but_this_forks_own_history_may_name_it(tree):
    own = tree / "usr/share/doc/samtek-strix/NOTICE.CHANGES"
    own.parent.mkdir(parents=True)
    own.write_text("Replaced the Caido proxy tools.\n")
    assert _run(tree).returncode == 0
    sibling = tree / "usr/share/doc/samtek-strix/NOTICE"
    sibling.write_text("Includes Caido.\n")
    assert _run(tree).returncode == 1
    sibling.unlink()
    other = tree / "usr/share/doc/trivy/LICENSE"
    other.parent.mkdir(parents=True)
    other.write_text("Bundles Caido.\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "trivy/LICENSE" in result.stderr


@pytest.mark.parametrize(
    "path", ["tmp/caido-cli.tar.gz", "mnt/stage/caido-cli", "home/pentester/caido-cli"]
)
def test_temporary_and_home_directories_are_searched_too(tree, path):
    target = tree / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x\n")
    assert _run(tree).returncode == 1


@pytest.mark.parametrize(
    "path",
    [
        "app/.venv/lib/python3.13/site-packages/pkg-1.0.dist-info/LICENSE",
        "usr/lib/node_modules/pkg/NOTICE.md",
        "opt/vendor/COPYING",
    ],
)
def test_a_notice_outside_the_docs_directory_that_names_caido_fails(tree, path):
    target = tree / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("Portions from Caido.\n")
    result = _run(tree)
    assert result.returncode == 1
    assert path in result.stderr


def test_a_gzip_compressed_notice_that_names_caido_fails(tree):
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    with (docs / "changelog.gz").open("wb") as fh:
        fh.write(gzip.compress(b"Fixed the Caido handoff.\n"))
    result = _run(tree)
    assert result.returncode == 1
    assert "usr/share/doc/trivy/changelog.gz" in result.stderr


def test_a_gzip_compressed_binary_notice_is_skipped_not_a_failure(tree):
    """trufflehog ships its own source as a gzip-wrapped tarball under the audited doc directory;
    the binary exclusion that protects a plain file must apply to decompressed bytes too, or a
    coincidental byte sequence in that archive would fail the build."""
    docs = tree / "usr/share/doc/trufflehog"
    docs.mkdir(parents=True, exist_ok=True)
    with (docs / "source.tar.gz").open("wb") as fh:
        fh.write(gzip.compress(b"\x00binary with the word caido inside\xff"))
    assert _run(tree).returncode == 0


def test_a_latin1_notice_that_names_caido_fails(tree):
    """Old copyright files are Latin-1 with accented names; the audit still reads them."""
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "LICENSE").write_bytes("Copyright © 2026 Caido Labs.\n".encode("latin-1"))
    result = _run(tree)
    assert result.returncode == 1
    assert "usr/share/doc/trivy/LICENSE" in result.stderr


def test_a_corrupt_gzip_notice_fails_the_audit(tree):
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "changelog.gz").write_bytes(b"\x1f\x8bnot really gzip")
    result = _run(tree)
    assert result.returncode == 2
    assert "could not read" in result.stderr


def test_a_binary_notice_file_is_skipped_not_a_failure(tree):
    """A binary notice (NUL byte) is skipped: the audit cannot read it as text."""
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "logo.png").write_bytes(b"\x89PNG\r\n\x00\x00caido\xff")
    assert _run(tree).returncode == 0


def test_a_notice_symlink_is_searched_through_its_target(tree, tmp_path_factory):
    root = tmp_path_factory.mktemp("linkroot")
    tree2 = root / "image"
    shutil.copytree(tree, tree2)
    legal = tree2 / "usr/share/legal"
    legal.mkdir(parents=True)
    (legal / "terms.txt").write_text("Terms include Caido marks.\n")
    docs = tree2 / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "NOTICE").symlink_to("../../legal/terms.txt")
    result = _run(tree2)
    assert result.returncode == 1
    assert "legal/terms.txt" in result.stderr


def test_a_notice_symlink_out_of_the_root_fails_the_audit(tree):
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    outside = tree.parent / "outside-terms.txt"
    outside.write_text("Terms include Caido marks.\n")
    (docs / "NOTICE").symlink_to(outside)
    result = _run(tree)
    assert result.returncode == 2
    assert "could not read" in result.stderr


def _extracted_boundary_decision() -> str:
    """The real boundary-decision block, by text, between its sentinel comments: a regression in
    check-no-caido.sh's own logic must fail these tests, not a copy that can silently drift."""
    text = CHECK.read_text(encoding="utf-8")
    start = text.index("# BOUNDARY-DECISION-START")
    end = text.index("# BOUNDARY-DECISION-END", start)
    lines = text[start:end].splitlines()[1:]  # drop the BOUNDARY-DECISION-START comment line itself
    return "\n".join(line.strip() for line in lines)


def _boundary(pwd: str, target: str) -> subprocess.CompletedProcess:
    """Run the real resolved-link boundary decision against a chosen $PWD and $t, with $PWD set
    to the value under test rather than a real cwd: both the Docker build and the smoke test run
    the check with root "/", which cd normalizes to no trailing slash, same as any other root."""
    script = 'PWD="$1"; t="$2"\n' + _extracted_boundary_decision() + '\nprintf "%s" "$rest"\n'
    return subprocess.run(  # noqa: S603
        [shutil.which("sh") or "sh", "-c", script, "boundary", pwd, target],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("pwd", "target", "rest"),
    [
        ("/", "/usr/share/doc/perl/changelog.gz", "usr/share/doc/perl/changelog.gz"),
        ("/", "/", ""),
        ("/srv/image", "/srv/image/usr/share/doc/x/NOTICE", "usr/share/doc/x/NOTICE"),
        ("/srv/image", "/srv/image", ""),
    ],
)
def test_the_resolved_link_boundary_accepts_paths_inside_the_root(pwd, target, rest):
    result = _boundary(pwd, target)
    assert result.returncode == 0, result.stderr
    assert result.stdout == rest


@pytest.mark.parametrize(
    ("pwd", "target"),
    [
        ("/srv/image", "/srv/image-extra/NOTICE"),
        ("/srv/image", "/elsewhere/NOTICE"),
        ("/srv/image", "/srv/imag"),
    ],
)
def test_the_resolved_link_boundary_rejects_paths_outside_the_root(pwd, target):
    assert _boundary(pwd, target).returncode == 9


def test_a_notice_symlink_into_a_sibling_directory_sharing_the_roots_name_fails(tree):
    """A target like /tmp/x/image-extra/NOTICE shares the literal string prefix of root
    /tmp/x/image without being inside it; the boundary check must require a following slash."""
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    sibling = tree.parent / (tree.name + "-extra")
    sibling.mkdir()
    (sibling / "NOTICE").write_text("Terms include Caido marks.\n")
    (docs / "NOTICE").symlink_to(sibling / "NOTICE")
    result = _run(tree)
    assert result.returncode == 2
    assert "could not read" in result.stderr


def test_an_unreadable_notice_fails_the_audit_rather_than_passing_silently(tree):
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    notice = docs / "LICENSE"
    notice.write_text("Terms include Caido marks.\n")
    notice.chmod(0)
    try:
        if os.access(notice, os.R_OK):
            pytest.skip("running as a user that can still read a chmod 0 file (e.g. root)")
        result = _run(tree)
        assert result.returncode == 2
        assert "could not read" in result.stderr
    finally:
        notice.chmod(0o644)


def test_a_newline_in_a_notice_path_fails_the_audit(tree):
    docs = tree / "usr/share/doc/trivy"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "LICENSE\nEXTRA").write_text("Terms include Caido marks.\n")
    result = _run(tree)
    assert result.returncode == 2
    assert "newline" in result.stderr


def test_a_dangling_notice_symlink_is_skipped_not_a_failure(tree):
    """Debian ships dangling notice links (base-files' FAQ -> README); nothing is there to read."""
    docs = tree / "usr/share/doc/base-files"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "FAQ").symlink_to("README")
    assert _run(tree).returncode == 0


def test_the_notice_exception_is_a_literal_path(tree):
    odd = tree / "usr/share/doc/samtek-strix/NOTICE-CHANGES"
    odd.parent.mkdir(parents=True, exist_ok=True)
    odd.write_text("Includes Caido.\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "NOTICE-CHANGES" in result.stderr


def test_a_package_name_past_the_first_twenty_header_lines_still_fails(tree):
    meta = tree / "app/lib/site-packages/renamed-1.0.dist-info/METADATA"
    meta.parent.mkdir(parents=True)
    filler = "".join(f"Classifier: Topic :: Example {i}\n" for i in range(30))
    meta.write_text(
        "Metadata-Version: 2.1\n" + filler + "Name: caido-sdk-client\n\nA description.\n"
    )
    assert _run(tree).returncode == 1


def test_a_description_that_mentions_caido_after_the_header_does_not_fail_by_itself(tree):
    meta = tree / "app/lib/site-packages/other-1.0.dist-info/METADATA"
    meta.parent.mkdir(parents=True)
    meta.write_text("Metadata-Version: 2.1\nName: other\n\nCompared with Caido tooling.\n")
    assert _run(tree).returncode == 0


def test_a_variant_value_other_than_zero_or_one_stops_the_build():
    assert "SANDBOX_CAIDO must be 0 or 1" in DOCKERFILE
    check = DOCKERFILE.index('case "$SANDBOX_CAIDO" in 0|1)')
    assert check < DOCKERFILE.index('[ "$SANDBOX_CAIDO" = 1 ] || exit 0')


def test_a_missing_root_is_an_error_not_a_pass(tmp_path):
    result = _run(tmp_path / "missing")
    assert result.returncode != 0


def test_every_caido_install_step_runs_only_for_the_caido_variant():
    assert re.search(r"^ARG SANDBOX_CAIDO=1$", DOCKERFILE, re.M)
    # The download, the client library and the client script are each guarded by the argument.
    download = DOCKERFILE.index("caido-cli.tar.gz")
    guard = DOCKERFILE.rindex('[ "$SANDBOX_CAIDO" = 1 ] || exit 0', 0, download)
    assert DOCKERFILE.rindex("RUN set -eux", 0, download) < guard
    pip_guard = '{ [ "$SANDBOX_CAIDO" != 1 ] || /app/.venv/bin/pip install'
    assert pip_guard in DOCKERFILE and "caido-sdk-client; }" in DOCKERFILE
    assert 'if [ "$SANDBOX_CAIDO" = 1 ]; then \\\n        tools="caido-cli $tools"' in DOCKERFILE


def test_the_static_proxy_ca_exists_only_for_the_caido_variant():
    """The entrypoint imports ca.p12 into Caido on the Docker path; the contained pod mounts the
    gateway's CA over /app/certs/ca.crt instead, so the no-caido build ships neither the key nor
    the trust entry."""
    assert DOCKERFILE.index("ARG SANDBOX_CAIDO=1") < DOCKERFILE.index("openssl ecparam")
    ca_run = DOCKERFILE.index("openssl ecparam")
    trust_run = DOCKERFILE.index("update-ca-certificates", ca_run)
    assert '[ "$SANDBOX_CAIDO" = 1 ]; then \\' in DOCKERFILE[ca_run - 200 : ca_run + 300]
    assert '$SANDBOX_CAIDO" = 1 ]; then' in DOCKERFILE[trust_run - 300 : trust_run + 100]


def test_no_layer_can_hold_a_caido_input_because_none_is_copied():
    copies = [line for line in DOCKERFILE.splitlines() if line.startswith("COPY ")]
    assert not [c for c in copies if "caido" in c.lower()], copies
    assert not [c for c in copies if "containers/notices" in c or "docker-entrypoint" in c], copies
    # Those inputs arrive through bind mounts, which leave no layer.
    for source in (
        "containers/notices",
        "strix/tools/proxy/caido_api.py",
        "source=containers,target=/mnt/containers",
    ):
        assert f"--mount=type=bind,source={source}" in DOCKERFILE or source in DOCKERFILE


def test_the_build_ends_with_the_check_for_the_caido_free_variant():
    last_run = DOCKERFILE.rindex("RUN --mount=type=bind,source=containers/check-no-caido.sh")
    assert (
        'if [ "$SANDBOX_CAIDO" != 1 ]; then sh /mnt/.recon-image-audit.sh /; fi'
        in DOCKERFILE[last_run:]
    )
    assert DOCKERFILE.index("USER pentester", last_run) > last_run
    # Nothing after the audit may add files: no RUN or COPY follows it.
    after = DOCKERFILE[last_run + len("RUN ") :]
    assert not re.search(r"^(RUN|COPY|ADD) ", after, re.M), after


def test_the_contained_entrypoint_refuses_and_names_why():
    result = subprocess.run(  # noqa: S603
        [shutil.which("sh") or "sh", str(CONTAINERS / "docker-entrypoint-nocaido.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "has no Caido" in result.stderr
