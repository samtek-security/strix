# Sandbox image notices and source bundles

`notices/` holds the licence and notice files the image installs under `/usr/share/doc`, with
`SHA256SUMS` pinning each file. `tool-smoke.sh` checks them in the built image.

## Caido-free image (contained path)

`docker build --build-arg SANDBOX_CAIDO=0 -f containers/Dockerfile .` builds the image the contained
Kubernetes path runs, which never starts Caido. The argument defaults to `1`, which is the Docker and
local image. With `0`, the Caido CLI is not downloaded, `caido-sdk-client` is not installed, `caido_api.py`
and the `caido-cli` notice are not installed, and the Docker entrypoint is replaced by one that refuses to
start. Every step is skipped inside its own `RUN`, and the notice and script inputs arrive through bind
mounts, so no layer holds any of it. The last build step runs `check-no-caido.sh` over the finished
filesystem and fails the build on a file or directory named for Caido, a Debian or pip package, or a
notice that mentions it (this fork's own `NOTICE.CHANGES` may). `tool-smoke.sh --no-caido <image>` checks
the built image the same way and that its entrypoint refuses.

## Opengrep source bundle

The image redistributes the Opengrep binary under LGPL-2.1. `opengrep-source-bundle.sh` builds and
verifies its complete corresponding source: the release tag archive plus an archive of every
submodule at the commit the tag pins, nested submodules included. `opengrep-source/MANIFEST` lists
each archive's repository, commit and SHA-256. The release publishes the bundle as an OCI artifact in
the image's own repository, tagged `opengrep-source-<version>`.

```
opengrep-source-bundle.sh check           pins agree with the image's Opengrep version
opengrep-source-bundle.sh pins            pins equal the tag's own submodule commits (reads upstream)
opengrep-source-bundle.sh build <dir>     download every pinned archive into a new <dir>
opengrep-source-bundle.sh verify <dir>    recheck a built bundle
```

`pins`, `build` and `verify` read the tag's trees from github.com. Set `OPENGREP_SOURCE_GIT_BASE` to
read from a mirror.

### Bundle directory rules

`build` and `verify` refuse a bundle directory that contains `..` or is a symbolic link. They also
refuse one whose path passes through a symbolic link at any level, because the archives would land
somewhere other than the path you named.

This includes a symlinked home directory. On a host where `/home` links to `/var/home`, a path such
as `/home/you/bundle` is refused. Pass the real path (`/var/home/you/bundle`) instead.

## TruffleHog source bundle

The image redistributes the TruffleHog binary under AGPL-3.0 and ships the release tag archive at
`/usr/share/doc/trufflehog/source.tar.gz`. That archive holds `go.mod` and `go.sum` but no vendor tree,
so the Go modules compiled into the binary, including a maintainer-owned fork of overseer, are not in
it. `trufflehog-source-bundle.sh` builds and verifies the rest of the corresponding source: the same
archive plus the zip and `go.mod` of every module the binary links. `trufflehog-source/MANIFEST` lists
each module's version and SHA-256. The release publishes the bundle as an OCI artifact in the image's
own repository, tagged `trufflehog-source-<version>`.

```
trufflehog-source-bundle.sh check           pins agree with the image's TruffleHog version and source digest
trufflehog-source-bundle.sh pins            pins equal the modules the binary links (needs go and network)
trufflehog-source-bundle.sh build <dir>     download the source and every pinned module into a new <dir>
trufflehog-source-bundle.sh verify <dir>    recheck a built bundle against the pins, offline
trufflehog-source-bundle.sh rebuild <dir> <out>   build the binary from a verified bundle, offline, and check its version
trufflehog-source-bundle.sh repin <go version>    print a MANIFEST for the version and digest in the Dockerfile
```

The linked modules are the packages `go list -deps` reports for the main package on linux/amd64 and
linux/arm64 with CGO off, as the release builds it. The package set depends on the compiler's version
(`x/net/http2` has go1.27 build constraints), so the MANIFEST's `toolchain` line names the Go version
the upstream release binary reports in `go version -m`, and `pins`, `build`, `rebuild` and `repin`
refuse any other. `repin` takes that version as its argument. Go checks each download against the archive's own
`go.sum`, and the script refuses a module `go.sum` does not list. A module that is linked but missing
from the MANIFEST, pinned but no longer linked, or different from its pinned digest fails the build.
`modules/` in the bundle is laid out as a Go module proxy, so `ASSEMBLE` rebuilds the binary offline
with `GOPROXY=file://`, naming `GOOS=linux` and `GOARCH=amd64` or `arm64` and the release's version
`-ldflags`. `rebuild <dir> <out>` runs those steps for the host's architecture from a bundle that passes
`verify`, and refuses a binary that does not report `trufflehog <version>`. `TRUFFLEHOG_SOURCE_PROXY` points the downloads at a mirror. Set `TMPDIR` to a
disk with 2 GiB free: Go unpacks every module while the script works.

`build` refuses a destination that already exists, so two builds to one path cannot both run. It
stages the files in a private directory beside the destination and renames them into place only after
`verify` passes; a failed build leaves nothing at the path. The destination's parent must exist and
its name must not hold a newline.

Bumping `TRUFFLEHOG_VERSION` in the Dockerfile, or the source archive digest beside it, fails `check`
until `repin` output replaces the MANIFEST and `notices/trufflehog/` is updated. `repin` reads the
version and digest from the Dockerfile, not from the MANIFEST it replaces, and prints a MANIFEST only
after it passes `check`.
