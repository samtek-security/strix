import hashlib
import io
import re
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

import pytest


CONTAINERS = Path(__file__).resolve().parents[1] / "containers"
SCRIPT = CONTAINERS / "trufflehog-source-bundle.sh"
VERSION = "1.0.0"

# Answers the codeload URL from a local archive, so build runs offline.
FAKE_CURL = r"""#!/usr/bin/env bash
out=""; url=""
[ -z "${FAKE_CURL_LOG:-}" ] || echo called >> "$FAKE_CURL_LOG"
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac
done
case "$url" in
  */trufflesecurity/trufflehog/tar.gz/refs/tags/v*) cp "$FAKE_SOURCE" "$out" ;;
  *) echo "unexpected URL $url" >&2; exit 22 ;;
esac
"""

# Stands in for `go list -deps`: fails FAKE_GO_FAILS times first, then fills the module cache from
# FAKE_MODS the way a download would and prints the modules in FAKE_LIST (FAKE_LIST_ARM64 on arm64).
FAKE_GO = r"""#!/usr/bin/env bash
case "$1" in
  env)
    case "$2" in
      GOVERSION) echo "${FAKE_GO_VERSION:-go1.27.1}" ;;
    esac
    shift
    # Platform questions must not let go pick another toolchain first.
    case " $* " in
      *" GOHOST"*) [ "${GOTOOLCHAIN:-}" = local ] || { echo "not local" >&2; exit 3; } ;;
    esac
    for v in "$@"; do
      case "$v" in
        GOHOSTOS) echo "${FAKE_GOOS:-linux}" ;;
        GOHOSTARCH) echo "${FAKE_GOARCH:-amd64}" ;;
        GOOS) echo "${GOOS:-${FAKE_GOOS:-linux}}" ;;
        GOARCH) echo "${GOARCH:-${FAKE_GOARCH:-amd64}}" ;;
      esac
    done
    exit 0 ;;
  build)
    # Writes a program that reports the version the -ldflags stamp in, like the real binary.
    [[ "$GOPROXY" == file://* ]] || { echo "build must use the bundle's file proxy" >&2; exit 3; }
    [ "${GONOPROXY:-}" = none ] || { echo "GONOPROXY must be none" >&2; exit 3; }
    [ "${GOWORK:-}" = off ] || { echo "GOWORK must be off" >&2; exit 3; }
    shift; out=""; stamped=dev
    while [ $# -gt 0 ]; do
      case "$1" in
        -o) out="$2"; shift 2 ;;
        -ldflags)
          stamped="$(printf '%s' "$2" | sed -n 's/.*BuildVersion=\([^ ]*\).*/\1/p')"
          shift 2 ;;
        *) shift ;;
      esac
    done
    [ -z "${FAKE_GO_BUILD_FAILS:-}" ] || exit 1
    [ -z "${FAKE_REPORT:-}" ] || stamped="$FAKE_REPORT"
    # A directory appears at the output path while the build runs.
    [ -z "${FAKE_MKDIR_AT:-}" ] || mkdir "$FAKE_MKDIR_AT"
    printf '#!/bin/sh\necho "trufflehog %s"\n' "${stamped:-dev}" > "$out"
    chmod +x "$out"
    exit 0 ;;
  list)
    [ "${GONOPROXY:-}" = none ] && [ "${GOWORK:-}" = off ] || { echo "bad go env" >&2; exit 3; } ;;
  *) exit 2 ;;
esac
if [ -n "${FAKE_GO_FAILS:-}" ]; then
  n="$(cat "$FAKE_GO_COUNT" 2>/dev/null || echo 0)"
  echo $((n + 1)) > "$FAKE_GO_COUNT"
  [ "$n" -ge "$FAKE_GO_FAILS" ] || { echo "go: stream error" >&2; exit 1; }
fi
[ -z "${FAKE_GO_SLEEP:-}" ] || sleep "$FAKE_GO_SLEEP"
list="$FAKE_LIST"
[ "$GOARCH" != arm64 ] || [ ! -f "$FAKE_LIST_ARM64" ] || list="$FAKE_LIST_ARM64"
echo
while read -r path ver; do
  [ -n "$path" ] || continue
  esc="$(printf '%s' "$path" | sed -E 's/[A-Z]/!\L&/g')"
  if [ -f "$FAKE_MODS/$esc/@v/$ver.zip" ]; then
    mkdir -p "$GOMODCACHE/cache/download/$esc/@v"
    dest="$GOMODCACHE/cache/download/$esc/@v/"
    cp "$FAKE_MODS/$esc/@v/$ver.zip" "$FAKE_MODS/$esc/@v/$ver.mod" "$dest"
  fi
  echo "$path $ver"
done < "$list"
"""

# Fails on demand, so a script that ignores a failed mktemp -d would carry on with empty paths.
FAKE_MKTEMP = r"""#!/usr/bin/env bash
[ -z "${FAKE_MKTEMP_FAILS:-}" ] || { echo "mktemp: cannot create" >&2; exit 1; }
exec /usr/bin/mktemp "$@"
"""

# One module with a capital letter in its path (the proxy writes it "!foo") and one with a plus.
MODULES = [("example.com/Foo", "v1.2.3"), ("example.com/bar", "v0.1.0+incompatible")]


def _bash():
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required for the bundle script")
    return bash


def _run(bash, script, *args, env=None):
    return subprocess.run(  # noqa: S603
        [bash, str(script), *args], capture_output=True, text=True, check=False, env=env
    )


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _escape(path):
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)


def _source_archive(path, gosum_modules, extra_members=()):
    gosum = "".join(f"{p} {v} h1:abc=\n{p} {v}/go.mod h1:def=\n" for p, v in gosum_modules)
    members = {
        f"trufflehog-{VERSION}/go.mod": b"module example.com/trufflehog\n",
        f"trufflehog-{VERSION}/go.sum": gosum.encode(),
        f"trufflehog-{VERSION}/main.go": b"package main\n",
        # A nested go.sum that lists every module must never stand in for the top-level one.
        f"trufflehog-{VERSION}/examples/go.sum": "".join(
            f"{p} {v} h1:abc=\n" for p, v in MODULES
        ).encode(),
        **dict(extra_members),
    }
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return _sha(path.read_bytes())


def _layout(
    tmp_path, *, gosum_modules=None, pinned=None, listed=None, listed_arm64=None, source_members=()
):
    """A minimal containers tree that pins two modules and a source archive.

    pinned and listed override the modules the MANIFEST pins and the fake `go list` reports.
    gosum_modules overrides what the archive's go.sum lists.
    """
    root = tmp_path / "containers"
    (root / "notices/trufflehog").mkdir(parents=True)
    (root / "trufflehog-source").mkdir()
    shutil.copy(SCRIPT, root / SCRIPT.name)
    (root / "notices/trufflehog/VERSION").write_text(f"{VERSION}\n")
    (root / "notices/trufflehog/LICENSE").write_text("AGPL-3.0 text\n")
    (root / "notices/trufflehog/SOURCE").write_text(f"Published as trufflehog-source-{VERSION}.\n")
    modules = MODULES if pinned is None else pinned
    source = tmp_path / "source.tar.gz"
    source_sha = _source_archive(
        source, MODULES if gosum_modules is None else gosum_modules, source_members
    )
    (root / "Dockerfile").write_text(
        f"FROM scratch\nARG TRUFFLEHOG_VERSION={VERSION}\n"
        f'RUN echo "{source_sha}  /usr/share/doc/trufflehog/source.tar.gz" | sha256sum -c\n'
    )
    mods = tmp_path / "mods"
    lines = [f"version {VERSION}", f"source {source_sha}", "toolchain go1.27.1"]
    every = list(MODULES)
    for extra in (pinned or []), (listed or []), (listed_arm64 or []):
        every += [m for m in extra if m not in every]
    for path, ver in every:
        base = mods / _escape(path) / "@v"
        base.mkdir(parents=True, exist_ok=True)
        zip_data, mod_data = f"zip {path} {ver}".encode(), f"module {path}\n".encode()
        (base / f"{ver}.zip").write_bytes(zip_data)
        (base / f"{ver}.mod").write_bytes(mod_data)
        if (path, ver) in modules:
            lines.append(f"module {path} {ver} {_sha(zip_data)} {_sha(mod_data)}")
    (root / "trufflehog-source/MANIFEST").write_text("\n".join(lines) + "\n")
    shown = MODULES if listed is None else listed
    (tmp_path / "list").write_text("".join(f"{p} {v}\n" for p, v in shown))
    if listed_arm64 is not None:
        (tmp_path / "list-arm64").write_text("".join(f"{p} {v}\n" for p, v in listed_arm64))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("curl", FAKE_CURL), ("go", FAKE_GO), ("mktemp", FAKE_MKTEMP)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp),
        "FAKE_SOURCE": str(source),
        "FAKE_MODS": str(mods),
        "FAKE_LIST": str(tmp_path / "list"),
        "FAKE_LIST_ARM64": str(tmp_path / "list-arm64"),
        "FAKE_GO_COUNT": str(tmp_path / "go-count"),
    }
    return root, env


def _build(tmp_path, **layout):
    root, env = _layout(tmp_path, **layout)
    out = tmp_path / "bundle"
    return root, env, out, _run(_bash(), root / SCRIPT.name, "build", str(out), env=env)


def test_shipped_pins_agree_with_the_image_version():
    bash = _bash()
    version = re.search(
        r"^ARG TRUFFLEHOG_VERSION=(\S+)$", (CONTAINERS / "Dockerfile").read_text(), re.M
    ).group(1)
    check = _run(bash, SCRIPT, "check")
    assert check.returncode == 0, check.stderr
    assert _run(bash, SCRIPT, "tag").stdout.strip() == f"trufflehog-source-{version}"
    pinned = [
        ln.split()[1:3]
        for ln in (CONTAINERS / "trufflehog-source/MANIFEST").read_text().splitlines()
        if ln.startswith("module ")
    ]
    # The release links hundreds of modules; a MANIFEST of a handful is a stub, not the bundle.
    assert len(pinned) > 100, len(pinned)


def test_build_then_verify(tmp_path):
    root, env, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    assert f"verified trufflehog-source-{VERSION}: 2 modules" in built.stdout
    # The modules sit in the layout of a Go module proxy, so GOPROXY=file:// can build from them.
    assert (
        out / "modules/example.com/!foo/@v/v1.2.3.zip"
    ).read_bytes() == b"zip example.com/Foo v1.2.3"
    assert (out / "modules/example.com/bar/@v/v0.1.0+incompatible.mod").is_file()
    assert (out / f"source/trufflehog-{VERSION}.tar.gz").is_file()
    again = _run(_bash(), root / SCRIPT.name, "verify", str(out), env=env)
    assert again.returncode == 0, again.stderr
    assert not list((tmp_path / "tmp").iterdir()), "the build left its work directory behind"


def test_pins_accepts_the_modules_either_architecture_links(tmp_path):
    extra = ("example.com/arm", "v0.0.1")
    root, env = _layout(
        tmp_path,
        pinned=[*MODULES, extra],
        gosum_modules=[*MODULES, extra],
        listed=MODULES,
        listed_arm64=[*MODULES, extra],
    )
    ok = _run(_bash(), root / SCRIPT.name, "pins", env=env)
    assert ok.returncode == 0, ok.stderr
    # A MANIFEST that pins only what amd64 links misses the arm64 module.
    root, env = _layout(
        tmp_path / "b",
        gosum_modules=[*MODULES, extra],
        listed=MODULES,
        listed_arm64=[*MODULES, extra],
    )
    bad = _run(_bash(), root / SCRIPT.name, "pins", env=env)
    assert bad.returncode == 1 and "example.com/arm" in bad.stderr, bad.stderr


def test_a_linked_module_the_manifest_omits_is_refused_and_nothing_is_written(tmp_path):
    extra = [("example.com/new", "v1.0.0")]
    _, _, out, built = _build(tmp_path, listed=MODULES + extra, gosum_modules=MODULES + extra)
    assert built.returncode == 1 and "example.com/new" in built.stderr, built.stderr
    assert not out.exists()


def test_a_pinned_module_the_binary_no_longer_links_is_refused(tmp_path):
    _, _, out, built = _build(tmp_path, listed=MODULES[:1])
    assert built.returncode == 1 and "example.com/bar" in built.stderr, built.stderr
    assert not out.exists()


def test_a_module_go_sum_does_not_list_is_refused(tmp_path):
    _, _, out, built = _build(tmp_path, gosum_modules=MODULES[:1])
    assert (
        built.returncode == 1
        and "go.sum does not list example.com/bar v0.1.0+incompatible" in built.stderr
    ), built.stderr
    # The nested go.sum in the fixture lists it, and does not count.
    assert not out.exists()


def test_a_local_replacement_is_refused(tmp_path):
    root, env = _layout(tmp_path)
    (tmp_path / "list").write_text("example.com/Foo v1.2.3\nexample.com/local \n")
    result = _run(_bash(), root / SCRIPT.name, "pins", env=env)
    assert result.returncode == 1 and "no version" in result.stderr, result.stderr


def test_a_version_bump_without_new_pins_is_refused(tmp_path):
    root, env = _layout(tmp_path)
    dockerfile = root / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text().replace(f"={VERSION}", "=2.0.0"))
    result = _run(_bash(), root / SCRIPT.name, "check", env=env)
    assert result.returncode == 1 and "MANIFEST pins 1.0.0" in result.stderr, result.stderr


def test_a_source_digest_the_image_does_not_ship_is_refused(tmp_path):
    root, env = _layout(tmp_path)
    manifest = root / "trufflehog-source/MANIFEST"
    manifest.write_text(
        re.sub(r"^source \w+", "source " + "0" * 64, manifest.read_text(), flags=re.M)
    )
    result = _run(_bash(), root / SCRIPT.name, "check", env=env)
    assert (
        result.returncode == 1
        and "differs from the source archive the Dockerfile ships" in result.stderr
    ), result.stderr


@pytest.mark.parametrize(
    "text",
    [
        "Published as trufflehog-source-1.0.0-old.",
        "Published as trufflehog-source-1.0.0 and trufflehog-source-0.9.0.",
        "Published as a bundle.",
    ],
)
def test_source_notice_must_name_exactly_the_tag(tmp_path, text):
    root, env = _layout(tmp_path)
    (root / "notices/trufflehog/SOURCE").write_text(text + "\n")
    result = _run(_bash(), root / SCRIPT.name, "check", env=env)
    assert (
        result.returncode == 1 and "must name exactly trufflehog-source-1.0.0" in result.stderr
    ), result.stderr


@pytest.mark.parametrize(
    "edit,message",
    [
        (lambda t: t + "module example.com/short v1.0.0 abc def\n", "malformed MANIFEST line"),
        (
            lambda t: t + "module example.com/../x v1.0.0 " + "a" * 64 + " " + "b" * 64 + "\n",
            "not a plain path",
        ),
        (
            lambda t: t + "module example.com/y 1.0.0 " + "a" * 64 + " " + "b" * 64 + "\n",
            "not a version",
        ),
        (lambda t: t + "modul example.com/y v1.0.0\n", "not version, source, module or a comment"),
        (lambda t: t + t.splitlines()[3] + "\n", "pins a module twice"),
        (lambda t: t.replace("toolchain go1.27.1\n", ""), "exactly one toolchain line"),
        (lambda t: t.replace("toolchain go1.27.1", "toolchain 1.27"), "exactly one toolchain line"),
        (lambda t: t + "toolchain go1.27.1\n", "exactly one toolchain line"),
    ],
)
def test_a_malformed_manifest_is_refused(tmp_path, edit, message):
    root, env = _layout(tmp_path)
    manifest = root / "trufflehog-source/MANIFEST"
    manifest.write_text(edit(manifest.read_text()))
    result = _run(_bash(), root / SCRIPT.name, "check", env=env)
    assert result.returncode == 1 and message in result.stderr, result.stderr


def test_build_refuses_a_module_that_does_not_match_its_pin(tmp_path):
    root, env = _layout(tmp_path)
    (tmp_path / "mods/example.com/bar/@v/v0.1.0+incompatible.zip").write_bytes(b"swapped")
    out = tmp_path / "bundle"
    result = _run(_bash(), root / SCRIPT.name, "build", str(out), env=env)
    assert result.returncode == 1 and "does not match its pinned checksum" in result.stderr, (
        result.stderr
    )
    # A bundle that failed its check is not left behind to be published, nor is its staging dir.
    assert not out.exists()
    assert not list(tmp_path.glob(".trufflehog-stage.*"))


def test_build_refuses_a_source_archive_that_does_not_match_its_pin(tmp_path):
    root, env = _layout(tmp_path)
    Path(env["FAKE_SOURCE"]).write_bytes(b"another archive")
    result = _run(_bash(), root / SCRIPT.name, "build", str(tmp_path / "bundle"), env=env)
    assert result.returncode == 1 and "does not match its pinned checksum" in result.stderr, (
        result.stderr
    )


@pytest.mark.parametrize(
    "member,message",
    [
        ("../escape", "outside its own tree"),
        (f"trufflehog-{VERSION}/vendor/modules.txt", "now carries a vendor tree"),
    ],
)
def test_an_archive_that_escapes_or_gains_a_vendor_tree_is_refused(tmp_path, member, message):
    root, env = _layout(tmp_path, source_members={member: b"x"}.items())
    result = _run(_bash(), root / SCRIPT.name, "pins", env=env)
    assert result.returncode == 1 and message in result.stderr, result.stderr


def test_a_dropped_module_server_stream_is_retried_but_not_forever(tmp_path):
    root, env = _layout(tmp_path)
    flaky = {**env, "FAKE_GO_FAILS": "2"}
    ok = _run(_bash(), root / SCRIPT.name, "pins", env=flaky)
    assert ok.returncode == 0, ok.stderr
    (tmp_path / "go-count").unlink()
    down = {**env, "FAKE_GO_FAILS": "99"}
    bad = _run(_bash(), root / SCRIPT.name, "pins", env=down)
    assert bad.returncode == 1 and "go list failed for linux/amd64" in bad.stderr, bad.stderr
    assert (tmp_path / "go-count").read_text().strip() == "3"


def _damage_delete_zip(out):
    (out / "modules/example.com/!foo/@v/v1.2.3.zip").unlink()


def _damage_swap_zip(out):
    (out / "modules/example.com/!foo/@v/v1.2.3.zip").write_bytes(b"swapped")


def _damage_swap_mod(out):
    (out / "modules/example.com/bar/@v/v0.1.0+incompatible.mod").write_bytes(b"swapped")


def _damage_extra_file(out):
    (out / "modules/example.com/!foo/@v/v9.9.9.zip").write_bytes(b"unpinned")


def _damage_assemble(out):
    (out / "ASSEMBLE").write_text("different\n")


def _damage_manifest(out):
    (out / "MANIFEST").write_text("version 1.0.0\n")


def _damage_source(out):
    (out / f"source/trufflehog-{VERSION}.tar.gz").write_bytes(b"swapped")


def _damage_link(out):
    (out / "modules/link").symlink_to(out / "MANIFEST")


def _damage_newline(out):
    (out / "modules/odd\n").write_bytes(b"x")


@pytest.mark.parametrize(
    "damage,message",
    [
        (_damage_delete_zip, "!foo/@v/v1.2.3.zip is missing or does not match"),
        (_damage_swap_zip, "!foo/@v/v1.2.3.zip is missing or does not match"),
        (_damage_swap_mod, "v0.1.0+incompatible.mod is missing or does not match"),
        (_damage_extra_file, "files the MANIFEST does not pin"),
        (_damage_assemble, "ASSEMBLE does not match"),
        (_damage_manifest, "MANIFEST differs"),
        (_damage_source, "source/trufflehog-1.0.0.tar.gz is missing or does not match"),
        (_damage_link, "link or special file"),
        (_damage_newline, "newline in its name"),
    ],
)
def test_verify_refuses_a_damaged_bundle(tmp_path, damage, message):
    root, env, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    damage(out)
    result = _run(_bash(), root / SCRIPT.name, "verify", str(out), env=env)
    assert result.returncode == 1 and message in result.stderr, result.stderr


def test_verify_checks_go_sum_in_the_archive_it_holds(tmp_path):
    root, env, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    # An archive whose go.sum drops a module, with its digest re-pinned everywhere it is pinned.
    swapped = tmp_path / "swapped.tar.gz"
    digest = _source_archive(swapped, MODULES[:1])
    shutil.copy(swapped, out / f"source/trufflehog-{VERSION}.tar.gz")
    for path in (out / "MANIFEST", root / "trufflehog-source/MANIFEST"):
        path.write_text(re.sub(r"^source \w+", f"source {digest}", path.read_text(), flags=re.M))
    dockerfile = root / "Dockerfile"
    dockerfile.write_text(re.sub(r'echo "\w{64}  ', f'echo "{digest}  ', dockerfile.read_text()))
    result = _run(_bash(), root / SCRIPT.name, "verify", str(out), env=env)
    assert (
        result.returncode == 1
        and "go.sum in the source archive does not list example.com/bar" in result.stderr
    ), result.stderr


@pytest.mark.parametrize("mode", ["symlink", "escape", "linked-parent"])
def test_build_refuses_a_linked_or_escaping_bundle_directory(tmp_path, mode):
    root, env = _layout(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    if mode == "symlink":
        target = tmp_path / "link"
        target.symlink_to(real)
    elif mode == "linked-parent":
        (tmp_path / "parent").symlink_to(real)
        target = tmp_path / "parent" / "bundle"
    else:
        target = tmp_path / "x" / ".." / "bundle"
    result = _run(_bash(), root / SCRIPT.name, "build", str(target), env=env)
    assert result.returncode == 1 and (
        "symbolic link" in result.stderr or "climbs out" in result.stderr
    ), result.stderr
    assert not list(real.iterdir())


@pytest.mark.parametrize("existing", ["empty", "full"])
def test_build_refuses_a_destination_that_already_exists(tmp_path, existing):
    root, env = _layout(tmp_path)
    out = tmp_path / "bundle"
    out.mkdir()
    if existing == "full":
        (out / "old").write_text("x")
    result = _run(_bash(), root / SCRIPT.name, "build", str(out), env=env)
    assert result.returncode == 1 and "already exists" in result.stderr, result.stderr
    # Nothing that was there is touched.
    assert [p.name for p in out.iterdir()] == (["old"] if existing == "full" else [])


def test_two_builds_to_one_path_never_delete_each_others_output(tmp_path):
    root, env = _layout(tmp_path)
    out = tmp_path / "bundle"
    slow = {**env, "FAKE_GO_SLEEP": "1.5"}
    first = subprocess.Popen(  # noqa: S603
        [_bash(), str(root / SCRIPT.name), "build", str(out)],
        env=slow,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    for _ in range(100):
        if out.is_dir():
            break
        time.sleep(0.05)
    assert out.is_dir(), "the first build never claimed the path"
    # The second build would fail anyway (its module server is down); it must not reach the path.
    second = _run(
        _bash(), root / SCRIPT.name, "build", str(out), env={**env, "FAKE_GO_FAILS": "99"}
    )
    assert second.returncode == 1 and "already exists" in second.stderr, second.stderr
    _, stderr = first.communicate(timeout=60)
    assert first.returncode == 0, stderr
    assert _run(_bash(), root / SCRIPT.name, "verify", str(out), env=env).returncode == 0
    assert oct(out.stat().st_mode & 0o777) == "0o755"
    assert not list(tmp_path.glob(".trufflehog-stage.*"))


def test_the_path_holds_nothing_until_the_bundle_is_complete(tmp_path):
    root, env = _layout(tmp_path)
    out = tmp_path / "bundle"
    first = subprocess.Popen(  # noqa: S603
        [_bash(), str(root / SCRIPT.name), "build", str(out)],
        env={**env, "FAKE_GO_SLEEP": "1.5"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        if out.is_dir():
            break
        time.sleep(0.05)
    assert out.is_dir() and not list(out.iterdir()), "a half-built bundle is visible at the path"
    assert first.wait(timeout=60) == 0
    assert (out / "MANIFEST").is_file()


@pytest.mark.parametrize("mode", ["build", "verify"])
def test_a_directory_name_with_a_newline_is_refused_up_front(tmp_path, mode):
    root, env = _layout(tmp_path)
    result = _run(_bash(), root / SCRIPT.name, mode, str(tmp_path / "bun\ndle"), env=env)
    assert result.returncode == 1 and "holds a newline" in result.stderr, result.stderr
    assert not list(tmp_path.glob("bun*"))


def test_repin_reads_the_version_and_digest_from_the_dockerfile(tmp_path):
    root, env = _layout(tmp_path)
    manifest = root / "trufflehog-source/MANIFEST"
    expected = manifest.read_text()
    # A stale MANIFEST, as after a bump: the old version and a digest the image no longer ships.
    manifest.write_text("version 0.9.0\nsource " + "0" * 64 + "\n")
    printed = _run(_bash(), root / SCRIPT.name, "repin", "go1.27.1", env=env)
    assert printed.returncode == 0, printed.stderr
    pins = [ln for ln in printed.stdout.splitlines() if not ln.startswith("#")]
    assert pins == [ln for ln in expected.splitlines() if not ln.startswith("#")]
    manifest.write_text(printed.stdout)
    assert _run(_bash(), root / SCRIPT.name, "check", env=env).returncode == 0
    # It needs no MANIFEST at all.
    manifest.unlink()
    assert _run(_bash(), root / SCRIPT.name, "repin", "go1.27.1", env=env).stdout == printed.stdout


def test_repin_prints_nothing_when_the_manifest_it_made_fails_check(tmp_path):
    root, env = _layout(tmp_path)
    # The image moves to 2.0.0 but the notices still say 1.0.0.
    dockerfile = root / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text().replace(f"={VERSION}", "=2.0.0"))
    result = _run(_bash(), root / SCRIPT.name, "repin", "go1.27.1", env=env)
    assert result.returncode == 1 and result.stdout == "", result.stdout
    assert "does not pass check" in result.stderr and "notices/trufflehog/VERSION" in result.stderr


def test_repin_refuses_a_dockerfile_without_a_digest(tmp_path):
    root, env = _layout(tmp_path)
    dockerfile = root / "Dockerfile"
    dockerfile.write_text(re.sub(r"RUN echo .*\n", "", dockerfile.read_text()))
    result = _run(_bash(), root / SCRIPT.name, "repin", "go1.27.1", env=env)
    assert result.returncode == 1 and "no SHA-256" in result.stderr and result.stdout == ""


def test_the_assembly_steps_name_the_platform(tmp_path):
    _, _, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    steps = (out / "ASSEMBLE").read_text()
    assert "GOOS=linux GOARCH=amd64 " in steps and "GOARCH=arm64" in steps


@pytest.mark.parametrize("mode", ["pins", "build", "rebuild"])
def test_a_go_other_than_the_release_toolchain_is_refused(tmp_path, mode):
    root, env = _layout(tmp_path)
    out = tmp_path / "out"
    wrong = {**env, "FAKE_GO_VERSION": "go1.26.11"}
    if mode == "rebuild":
        built = _run(_bash(), root / SCRIPT.name, "build", str(tmp_path / "bundle"), env=env)
        assert built.returncode == 0, built.stderr
        args = ("rebuild", str(tmp_path / "bundle"), str(out))
    else:
        args = (mode, str(out)) if mode == "build" else (mode,)
    result = _run(_bash(), root / SCRIPT.name, *args, env=wrong)
    assert result.returncode == 1, result.stdout
    assert "built with go1.27.1 and this host has go1.26.11" in result.stderr, result.stderr
    assert not out.exists()


def test_repin_names_the_toolchain_and_refuses_a_different_go(tmp_path):
    root, env = _layout(tmp_path)
    printed = _run(_bash(), root / SCRIPT.name, "repin", "go1.27.1", env=env)
    assert printed.returncode == 0 and "\ntoolchain go1.27.1\n" in printed.stdout, printed.stderr
    # The argument must match the go that derives the modules.
    other = _run(_bash(), root / SCRIPT.name, "repin", "go1.27.2", env=env)
    assert other.returncode == 1 and "has go1.27.1" in other.stderr and other.stdout == ""
    for bad in ("1.27", "go1.27", "latest"):
        result = _run(_bash(), root / SCRIPT.name, "repin", bad, env=env)
        assert result.returncode == 1 and "such as go1.27.1" in result.stderr, (bad, result.stderr)
    assert _run(_bash(), root / SCRIPT.name, "repin", env=env).returncode != 0


def test_assemble_stamps_the_release_version_and_names_the_toolchain(tmp_path):
    _, _, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    steps = (out / "ASSEMBLE").read_text()
    stamp = f"-X github.com/trufflesecurity/trufflehog/v3/pkg/version.BuildVersion={VERSION}"
    assert stamp in steps and "-s -w" in steps and "Go 1.27.1" in steps, steps
    assert "reports 'trufflehog 1.0.0'" in steps


def _bundle(tmp_path):
    root, env, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    return root, env, out


def test_rebuild_builds_offline_and_checks_the_reported_version(tmp_path):
    root, env, bundle = _bundle(tmp_path)
    binary = tmp_path / "trufflehog"
    result = _run(_bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary), env=env)
    assert result.returncode == 0, result.stderr
    assert "reports 'trufflehog 1.0.0'" in result.stdout
    assert subprocess.run([str(binary)], capture_output=True, text=True, check=True).stdout == (  # noqa: S603
        "trufflehog 1.0.0\n"
    )
    assert not list((tmp_path / "tmp").iterdir()), "the rebuild left its work directory behind"


def test_rebuild_refuses_a_binary_that_does_not_report_the_release_version(tmp_path):
    root, env, bundle = _bundle(tmp_path)
    binary = tmp_path / "trufflehog"
    result = _run(
        _bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary),
        env={**env, "FAKE_REPORT": "dev"},
    )  # fmt: skip
    assert (
        result.returncode == 1
        and "reports 'trufflehog dev', not 'trufflehog 1.0.0'" in result.stderr
    )
    assert not binary.exists()


@pytest.mark.parametrize("extra,message", [
    ({"FAKE_GO_BUILD_FAILS": "1"}, "the offline build failed"),
    ({"FAKE_GOOS": "darwin"}, "needs a linux host"),
    ({"FAKE_GOARCH": "riscv64"}, "not riscv64"),
])  # fmt: skip
def test_rebuild_refuses_a_host_or_build_it_cannot_trust(tmp_path, extra, message):
    root, env, bundle = _bundle(tmp_path)
    binary = tmp_path / "trufflehog"
    result = _run(
        _bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary), env={**env, **extra}
    )
    assert result.returncode == 1 and message in result.stderr, result.stderr
    assert not binary.exists()


def test_rebuild_refuses_a_damaged_bundle_and_an_existing_output(tmp_path):
    root, env, bundle = _bundle(tmp_path)
    binary = tmp_path / "trufflehog"
    binary.write_text("keep me")
    refused = _run(_bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary), env=env)
    assert refused.returncode == 1 and "already exists" in refused.stderr
    assert binary.read_text() == "keep me"
    binary.unlink()
    (bundle / "modules/example.com/!foo/@v/v1.2.3.zip").write_bytes(b"swapped")
    damaged = _run(_bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary), env=env)
    assert damaged.returncode == 1 and "does not match its pinned checksum" in damaged.stderr
    assert not binary.exists()


@pytest.mark.parametrize("mode", ["pins", "build", "rebuild"])
def test_a_goprivate_setting_cannot_send_a_module_to_the_network(tmp_path, mode):
    root, env = _layout(tmp_path)
    # GOPRIVATE makes go fetch matching modules directly unless GONOPROXY says otherwise; the fake
    # go refuses any run that does not pin GONOPROXY=none, as a go with no network would.
    private = {**env, "GOPRIVATE": "*", "GONOPROXY": "", "GOFLAGS": "-mod=mod"}
    bundle = tmp_path / "bundle"
    if mode == "rebuild":
        assert _run(_bash(), root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
        args = ("rebuild", str(bundle), str(tmp_path / "trufflehog"))
    else:
        args = (mode, str(bundle)) if mode == "build" else (mode,)
    result = _run(_bash(), root / SCRIPT.name, *args, env=private)
    assert result.returncode == 0, result.stderr


def test_the_assembly_steps_keep_goprivate_off_the_network(tmp_path):
    _, _, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    steps = (out / "ASSEMBLE").read_text()
    assert "GONOPROXY=none GOPROXY=file://" in steps and "GOPRIVATE" in steps, steps


@pytest.mark.parametrize("mode", ["pins", "build", "repin", "rebuild"])
def test_a_failed_mktemp_stops_the_script_before_it_does_anything(tmp_path, mode):
    root, env = _layout(tmp_path)
    log = tmp_path / "curl.log"
    bundle, binary = tmp_path / "bundle", tmp_path / "trufflehog"
    if mode == "rebuild":
        assert _run(_bash(), root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
        args = ("rebuild", str(bundle), str(binary))
    else:
        args = {"pins": ("pins",), "build": ("build", str(bundle)), "repin": ("repin", "go1.27.1")}[
            mode
        ]
    broken = {**env, "FAKE_MKTEMP_FAILS": "1", "FAKE_CURL_LOG": str(log)}
    result = _run(_bash(), root / SCRIPT.name, *args, env=broken)
    assert result.returncode != 0, result.stdout
    assert "ok " not in result.stdout and "verified" not in result.stdout
    assert not log.exists(), "the script went on to download after mktemp failed"
    assert not binary.exists()
    if mode == "build":
        assert not bundle.exists() and not list(tmp_path.glob(".trufflehog-stage.*"))


@pytest.mark.parametrize("skipping_fails", [False, True])
def test_rebuild_never_writes_into_a_directory_that_appears_at_the_output_path(
    tmp_path, skipping_fails
):
    root, env = _layout(tmp_path)
    if skipping_fails:  # as mv of coreutils 9.4: exit 1 when -n keeps what is there
        fake = tmp_path / "bin/mv"
        fake.write_text(f'#!/bin/sh\n{shutil.which("mv")} "$@" && [ ! -e "$2" ]\n')
        fake.chmod(0o755)
    bundle, binary = tmp_path / "bundle", tmp_path / "trufflehog"
    assert _run(_bash(), root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
    racing = {**env, "FAKE_MKDIR_AT": str(binary)}
    result = _run(_bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary), env=racing)
    assert result.returncode == 1 and "appeared during the build" in result.stderr, result.stderr
    assert binary.is_dir() and not list(binary.iterdir()), "the binary was moved into the directory"


@pytest.mark.parametrize("mode", ["pins", "build", "rebuild"])
def test_a_workspace_in_the_environment_cannot_change_the_module_set(tmp_path, mode):
    root, env = _layout(tmp_path)
    work = tmp_path / "unrelated"
    work.mkdir()
    (work / "go.work").write_text("go 1.27\n")
    # The fake go refuses any run that does not pin GOWORK=off, as a go that would load this file.
    workspace = {**env, "GOWORK": str(work / "go.work")}
    bundle = tmp_path / "bundle"
    if mode == "rebuild":
        assert _run(_bash(), root / SCRIPT.name, "build", str(bundle), env=env).returncode == 0
        args = ("rebuild", str(bundle), str(tmp_path / "trufflehog"))
    else:
        args = (mode, str(bundle)) if mode == "build" else (mode,)
    result = _run(_bash(), root / SCRIPT.name, *args, env=workspace)
    assert result.returncode == 0, result.stderr


def test_the_assembly_steps_turn_the_workspace_off(tmp_path):
    _, _, out, built = _build(tmp_path)
    assert built.returncode == 0, built.stderr
    assert "GOARCH=amd64 GOWORK=off GONOPROXY=none" in (out / "ASSEMBLE").read_text()


def test_rebuild_reads_the_host_platform_not_a_goarch_in_the_environment(tmp_path):
    root, env, bundle = _bundle(tmp_path)
    binary = tmp_path / "trufflehog"
    # An exported GOARCH=riscv64 or GOOS=darwin makes `go env GOARCH` lie about the machine
    # that runs the binary; GOHOSTARCH does not.
    result = _run(
        _bash(), root / SCRIPT.name, "rebuild", str(bundle), str(binary),
        env={**env, "GOARCH": "riscv64", "GOOS": "darwin"},
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert binary.exists()
