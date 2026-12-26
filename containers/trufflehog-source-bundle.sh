#!/usr/bin/env bash
# Build and verify the complete corresponding source for the sandbox image's TruffleHog binary
# (AGPL-3.0): the release tag archive plus the source zip of every Go module linked into the binary,
# each checked against containers/trufflehog-source/MANIFEST. The tag archive holds go.mod and go.sum
# but no vendor tree, so without the module sources a recipient would depend on module servers for
# part of the source. The release publishes the bundle next to the image, in the same registry
# repository, under the tag this script prints.
#
#   trufflehog-source-bundle.sh check           the pins agree with the image's TruffleHog version
#   trufflehog-source-bundle.sh tag             print the bundle's registry tag
#   trufflehog-source-bundle.sh pins            the pins are exactly the modules the binary links
#   trufflehog-source-bundle.sh build <dir>     download the source and every pinned module into a new <dir>
#   trufflehog-source-bundle.sh verify <dir>    recheck a built bundle against the pins, offline
#   trufflehog-source-bundle.sh rebuild <dir> <out>   build the binary from a verified bundle, offline, and check its version
#   trufflehog-source-bundle.sh compare-headers <rebuilt> <assembled>   compare the two ELF file headers
#   trufflehog-source-bundle.sh repin <go version>    print a MANIFEST for the version and digest in the Dockerfile
#
# Every mode runs check first, so a version bump that misses any pin fails before anything ships.
# pins, build, rebuild and repin need the Go toolchain: the linked modules are the packages `go list
# -deps` reports for the main package on linux/amd64 and linux/arm64 with CGO off, as the release builds
# it. The package set depends on the compiler's version (build constraints such as go1.27), so the
# MANIFEST names the toolchain the upstream release binary was built with, and these modes refuse any
# other. `go version -m` on the unpacked release binary reports it; repin takes it as its argument.
# Go checks each download against the archive's own go.sum, and this script refuses a module go.sum
# does not list. TRUFFLEHOG_SOURCE_PROXY points the module downloads at a mirror (default
# https://proxy.golang.org); the source archive comes from https://codeload.github.com.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest="$here/trufflehog-source/MANIFEST"
notices="$here/notices/trufflehog"
proxy="${TRUFFLEHOG_SOURCE_PROXY:-https://proxy.golang.org}"

die() { echo "trufflehog-source-bundle: $*" >&2; exit 1; }

# The proxy and the bundle name a module path with each capital letter as "!" and its lower case.
escape() { printf '%s' "$1" | sed -E 's/[A-Z]/!\L&/g'; }

# One module per line: path version zip-sha256 mod-sha256.
modules() { awk '$1 == "module" { print $2, $3, $4, $5 }' "$manifest"; }

check() {
    [ -r "$manifest" ] || die "missing $manifest"
    version="$(awk '$1 == "version" { print $2 }' "$manifest")"
    [ -n "$version" ] && [ "$(grep -c '^version ' "$manifest")" = 1 ] || die "MANIFEST needs exactly one version line"
    image_version="$(sed -n 's/^ARG TRUFFLEHOG_VERSION=//p' "$here/Dockerfile")"
    [ "$image_version" = "$version" ] \
        || die "Dockerfile TRUFFLEHOG_VERSION is ${image_version:-missing}, MANIFEST pins $version"
    [ "$(cat "$notices/VERSION" 2>/dev/null)" = "$version" ] \
        || die "notices/trufflehog/VERSION does not say $version"
    tag="trufflehog-source-$version"
    # Every bundle tag SOURCE names must be exactly this one, so a longer or stale tag never passes.
    named="$(grep -oE 'trufflehog-source-[A-Za-z0-9_.-]*[A-Za-z0-9_]' "$notices/SOURCE" 2>/dev/null | sort -u || true)"
    [ "$named" = "$tag" ] || die "notices/trufflehog/SOURCE must name exactly $tag, not '${named//$'\n'/ }'"
    [ -s "$notices/LICENSE" ] || die "notices/trufflehog/LICENSE is missing"
    toolchain="$(awk '$1 == "toolchain" { print $2 }' "$manifest")"
    [ "$(grep -c '^toolchain ' "$manifest")" = 1 ] && [[ "$toolchain" =~ ^go1\.[0-9]+\.[0-9]+$ ]] \
        || die "MANIFEST needs exactly one toolchain line naming a Go release, such as go1.27.1"
    # The archive is the one the image already ships, so the bundle cannot drift from it.
    image_sha="$(sed -n 's#^.*echo "\([0-9a-f]\{64\}\)  /usr/share/doc/trufflehog/source.tar.gz".*$#\1#p' "$here/Dockerfile")"
    source_sha="$(awk '$1 == "source" { print $2 }' "$manifest")"
    [ "$(grep -c '^source ' "$manifest")" = 1 ] && [[ "$source_sha" =~ ^[0-9a-f]{64}$ ]] \
        || die "MANIFEST needs exactly one source line with a SHA-256"
    [ -n "$image_sha" ] && [ "$image_sha" = "$source_sha" ] \
        || die "MANIFEST source digest differs from the source archive the Dockerfile ships"
    while read -r kind path ver zip mod extra; do
        [ "$kind" = module ] || continue
        [[ -z "$extra" && "$zip" =~ ^[0-9a-f]{64}$ && "$mod" =~ ^[0-9a-f]{64}$ ]] || die "malformed MANIFEST line for $path"
        [[ "$path" =~ ^[A-Za-z0-9_.~/-]+$ && "$path" != /* && "$path" != */ && "$path" != *..* && "$path" != *//* ]] \
            || die "MANIFEST names a module path '$path' that is not a plain path"
        [[ "$ver" =~ ^v[0-9][A-Za-z0-9_.+-]*$ ]] || die "MANIFEST pins $path to '$ver', not a version"
    done < "$manifest"
    [ -z "$(modules | awk '{ print $1 }' | sort | uniq -d)" ] || die "MANIFEST pins a module twice"
    count="$(modules | wc -l)"
    [ "$count" -ge 1 ] || die "MANIFEST lists no modules"
    # Anything in MANIFEST that is not a comment or one of the three line kinds is a typo that would
    # otherwise be ignored.
    [ -z "$(awk '$1 != "version" && $1 != "source" && $1 != "toolchain" && $1 != "module" && $1 !~ /^#/ && NF' "$manifest")" ] \
        || die "MANIFEST has a line that is not version, source, module or a comment"
}

fetch_source() {
    curl -fsSL --retry 3 -o "$1" "https://codeload.github.com/trufflesecurity/trufflehog/tar.gz/refs/tags/v$version" \
        || die "download failed for trufflehog v$version"
    echo "$source_sha  $1" | sha256sum -c --quiet - >/dev/null 2>&1 \
        || die "trufflehog v$version does not match its pinned checksum"
}

# Unpack the pinned archive into <dir>, refusing anything that would write outside it.
unpack_source() {
    local archive="$1" dir="$2" bad
    bad="$(tar -tzf "$archive" | awk '$0 ~ /^\// || $0 ~ /(^|\/)\.\.(\/|$)/' | head -1)" || die "cannot list $archive"
    [ -z "$bad" ] || die "$archive holds the path $bad outside its own tree"
    tar -xzf "$archive" -C "$dir" --strip-components=1 || die "cannot unpack $archive"
    [ -r "$dir/go.mod" ] && [ -r "$dir/go.sum" ] || die "$archive holds no go.mod and go.sum"
    [ ! -e "$dir/vendor" ] || die "$archive now carries a vendor tree; this bundle exists because it did not"
}

# The modules the binary links, one "path version" per line. A replaced module is named by what
# replaces it, since that is the source that gets compiled; a replacement that is a local path has
# no version and is refused.
linked() {
    local src="$1" cache="$2" want="$3" arch out try have
    have="$(GOTOOLCHAIN=local go env GOVERSION)" || die "cannot run go"
    [ "$have" = "$want" ] \
        || die "the upstream release was built with $want and this host has $have; install $want and rerun"
    : > "$cache.all"
    for arch in amd64 arm64; do
        # A module server that drops a stream is retried; go keeps what it already downloaded and
        # verified, so each attempt starts further along. Three failures in a row stop the build.
        try=1
        until out="$(cd "$src" && GOMODCACHE="$cache" GOPROXY="$proxy" GONOPROXY=none GOSUMDB=off GOTOOLCHAIN=local GOWORK=off \
            GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 \
            go list -deps -f '{{with .Module}}{{if not .Main}}{{if .Replace}}{{.Replace.Path}} {{.Replace.Version}}{{else}}{{.Path}} {{.Version}}{{end}}{{end}}{{end}}' .)"; do
            [ "$try" -lt 3 ] || die "go list failed for linux/$arch"
            try=$((try + 1))
        done
        printf '%s\n' "$out" >> "$cache.all" || die "cannot record the linux/$arch modules"
    done
    awk 'NF' "$cache.all" | sort -u > "$cache.linked" || die "cannot sort the linked modules"
    [ -s "$cache.linked" ] || die "go list reported no modules"
    [ -z "$(awk 'NF != 2' "$cache.linked")" ] || die "a linked module has no version (a local replacement?)"
    # go.sum is the only authority: a linked module it does not list was never checked by anyone.
    gosum="$(cat "$src/go.sum")"
    while read -r path ver; do
        gosum_has "$gosum" "$path" "$ver" || die "go.sum does not list $path $ver"
    done < "$cache.linked"
}

# Whole-field match: module paths hold dots and plus signs that grep would read as patterns.
gosum_has() { awk -v p="$2" -v v="$3" '$1 == p && $2 == v && $3 ~ /^h1:/ { found = 1 } END { exit !found }' <<<"$1"; }

samelist() {
    local label="$1" want="$2" have="$3"
    [ "$have" = "$want" ] || die "$label: $(diff <(echo "$want") <(echo "$have") | grep '^[<>]' | head -3 | tr '\n' ' ')"
}

pins() (
    work="$(mktemp -d)"
    trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
    mkdir "$work/src"
    fetch_source "$work/source.tar.gz"
    unpack_source "$work/source.tar.gz" "$work/src"
    linked "$work/src" "$work/mod" "$toolchain"
    samelist "MANIFEST modules differ from the modules v$version links (< linked, > pinned)" \
        "$(cat "$work/mod.linked")" "$(modules | awk '{ print $1, $2 }' | sort)"
)

# The version the release stamps into the binary, as .goreleaser.yml passes it.
ldflags() { printf '%s' "-s -w -X github.com/trufflesecurity/trufflehog/v3/pkg/version.BuildVersion=$version"; }

assembly() {
    echo "TruffleHog $version complete corresponding source. To assemble and build it offline with Go ${toolchain#go},"
    echo "the toolchain the upstream release was built with:"
    echo
    echo "  mkdir trufflehog && tar -xzf source/trufflehog-$version.tar.gz -C trufflehog --strip-components=1"
    echo "  cd trufflehog"
    echo "  GOAMD64=v1 GOOS=linux GOARCH=amd64 GOWORK=off GONOPROXY=none GOPROXY=file://\$PWD/../modules GOSUMDB=off GOFLAGS=-mod=readonly CGO_ENABLED=0 \\"
    echo "    go build -ldflags \"$(ldflags)\" ."
    echo
    echo "GOWORK=off keeps a go.work file in a parent directory from changing the module set."
    echo "GONOPROXY=none keeps a GOPRIVATE setting in your environment from sending any module to the network."
    echo "Use GOARCH=arm64 for the arm64 binary. These are the two platforms the MANIFEST pins the modules for."
    echo "The binary then reports 'trufflehog $version'; without the -ldflags it reports 'trufflehog dev'."
    echo "MANIFEST lists the SHA-256 of the source archive and of each module's zip and go.mod."
    echo "modules/ is laid out as a Go module proxy; go.sum in the archive checks every module."
}

# A bundle directory is named without "..", and neither it nor any part of its path that exists is a
# symbolic link: a link would put the files somewhere other than where the caller looked.
bundle_dir() {
    local d="$1" cur="" part
    # A newline would split the name when callers read paths line by line.
    [[ "$d" != *$'\n'* ]] || die "the bundle directory name holds a newline"
    while [ "${#d}" -gt 1 ] && [ "${d%/}" != "$d" ]; do d="${d%/}"; done
    [ -n "$d" ] || die "no bundle directory given"
    [[ "/$d/" != */../* ]] || die "$1 climbs out with .."
    [[ "$d" != /* ]] || cur="/"
    while IFS= read -r -d / part || [ -n "$part" ]; do
        [ -n "$part" ] || continue
        cur="${cur}${part}"
        [ ! -L "$cur" ] || die "$1 passes through the symbolic link $cur"
        cur="$cur/"
    done < <(printf '%s' "$d")
    printf '%s\n' "$d"
}

filecheck() { echo "$1  $2" | sha256sum -c --quiet - >/dev/null 2>&1; }

verify() {
    # Local: build calls this with its staging directory and still needs its own $dir afterwards.
    local dir archive list gosum actual want base path ver zip mod
    dir="$(bundle_dir "$1")"
    [ -d "$dir" ] || die "no bundle at $dir"
    [ -z "$(find "$dir" -mindepth 1 ! -type f ! -type d -print -quit)" ] || die "$dir holds a link or special file"
    # Command substitution drops trailing newlines, so a name that ends in one would be checked as a
    # different path from the one on disk. No pinned name has a newline, so refuse any.
    [ -z "$(find "$dir" -mindepth 1 -name "*"$'\n'"*" -print -quit)" ] || die "$dir holds a path with a newline in its name"
    cmp -s "$manifest" "$dir/MANIFEST" || die "$dir/MANIFEST differs from the pinned MANIFEST"
    cmp -s "$notices/LICENSE" "$dir/LICENSE" || die "$dir/LICENSE differs from the shipped notice"
    cmp -s "$notices/SOURCE" "$dir/SOURCE" || die "$dir/SOURCE differs from the shipped notice"
    if ! cmp -s <(assembly) "$dir/ASSEMBLE"; then
        # The first 3.99.2 bundles shipped before the amd64 baseline was explicit.
        [ "$version" = 3.99.2 ] && cmp -s <(assembly | sed 's/^  GOAMD64=v1 GOOS=/  GOOS=/') "$dir/ASSEMBLE" \
            || die "$dir/ASSEMBLE does not match the MANIFEST"
    fi
    archive="$dir/source/trufflehog-$version.tar.gz"
    filecheck "$source_sha" "$archive" || die "source/trufflehog-$version.tar.gz is missing or does not match its pinned checksum"
    list=""
    gosum="$(tar -xzOf "$archive" --wildcards --no-wildcards-match-slash '*/go.sum')" || die "cannot read go.sum from the source archive"
    while read -r path ver zip mod; do
        base="modules/$(escape "$path")/@v/$ver"
        filecheck "$zip" "$dir/$base.zip" || die "$base.zip is missing or does not match its pinned checksum"
        filecheck "$mod" "$dir/$base.mod" || die "$base.mod is missing or does not match its pinned checksum"
        gosum_has "$gosum" "$path" "$ver" || die "go.sum in the source archive does not list $path $ver"
        list+="$base.zip"$'\n'"$base.mod"$'\n'
    done < <(modules)
    # Nothing unpinned rides along with the source: every file is the archive, a notice or a pinned module file.
    actual="$(cd "$dir" && find . -mindepth 1 -type f | sed 's#^\./##' | sort)"
    want="$({ printf '%s\n' ASSEMBLE LICENSE MANIFEST SOURCE "source/trufflehog-$version.tar.gz"; printf '%s' "$list"; } | sort)"
    [ "$actual" = "$want" ] || die "$dir holds files the MANIFEST does not pin: $(diff <(echo "$want") <(echo "$actual") | grep '^[<>]' | head -3 | tr '\n' ' ')"
    echo "verified $tag: $count modules in $dir"
}

build() (
    dest="$(bundle_dir "$1")"
    # Not "dir": verify, called below, has a local of that name that an exit trap would see.
    parent="$(dirname "$dest")"
    [ -d "$parent" ] || die "$parent does not exist"
    # mkdir claims the destination atomically: of two builds to one path only one gets past it, and a
    # build that never claimed the path never removes anything from it. Files are staged in a private
    # directory beside it and renamed into the claimed one, so the path never holds a half-built bundle.
    mkdir "$dest" 2>/dev/null || die "$dest already exists; build into a new directory"
    work="" stage="" done_ok=0
    cleanup() {
        [ -z "$work" ] || { chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"; }
        [ -z "$stage" ] || { chmod -R u+w "$stage" 2>/dev/null || true; rm -rf "$stage"; }
        # Only the empty directory this build claimed is removed, never one holding another build's files.
        [ "$done_ok" = 1 ] || rmdir "$dest" 2>/dev/null || true
    }
    trap cleanup EXIT
    work="$(mktemp -d)"
    stage="$(mktemp -d "$parent/.trufflehog-stage.XXXXXX")"
    chmod 0755 "$stage"
    mkdir "$work/src"
    fetch_source "$work/source.tar.gz"
    unpack_source "$work/source.tar.gz" "$work/src"
    linked "$work/src" "$work/mod" "$toolchain"
    samelist "MANIFEST modules differ from the modules v$version links (< linked, > pinned)" \
        "$(cat "$work/mod.linked")" "$(modules | awk '{ print $1, $2 }' | sort)"
    mkdir "$stage/source"
    cp "$manifest" "$stage/MANIFEST"
    cp "$notices/LICENSE" "$stage/LICENSE"
    cp "$notices/SOURCE" "$stage/SOURCE"
    assembly > "$stage/ASSEMBLE"
    cp "$work/source.tar.gz" "$stage/source/trufflehog-$version.tar.gz"
    while read -r path ver zip mod; do
        base="modules/$(escape "$path")/@v/$ver"
        mkdir -p "$stage/$(dirname "$base")"
        for kind in zip mod; do
            from="$work/mod/cache/download/$(escape "$path")/@v/$ver.$kind"
            [ -f "$from" ] || die "go did not download $path $ver.$kind"
            cp "$from" "$stage/$base.$kind"
        done
    done < <(modules)
    verify "$stage" >/dev/null
    # Renaming a directory onto the empty one this build claimed is a single step.
    mv -T "$stage" "$dest" || die "cannot move the bundle into $dest"
    done_ok=1
    echo "verified $tag: $count modules in $dest"
)

# Build the binary the way ASSEMBLE says, from a bundle that passes verify and with no module server,
# and refuse a binary that does not report the release version.
rebuild() (
    bundle="$(bundle_dir "$1")"
    out="$(bundle_dir "$2")"
    [ ! -e "$out" ] || die "$out already exists"
    [ -d "$(dirname "$out")" ] || die "$(dirname "$out") does not exist"
    verify "$bundle" >/dev/null
    bundle="$(cd "$bundle" && pwd)"
    # The module proxy is named by a file:// URL, so the path must not need escaping in one.
    [[ "$bundle" =~ ^[A-Za-z0-9_./+-]+$ ]] || die "rebuild needs a bundle path of letters, digits and _./+- only"
    # GOHOSTOS and GOHOSTARCH ignore a GOOS or GOARCH in the environment, and GOTOOLCHAIN=local keeps
    # go from switching toolchains before the platform is known.
    host="$(GOTOOLCHAIN=local go env GOHOSTOS GOHOSTARCH)" || die "cannot run go"
    [ "${host%%$'\n'*}" = linux ] || die "rebuild runs the binary it builds, so it needs a linux host"
    arch="${host#*$'\n'}"
    [ "$arch" = amd64 ] || [ "$arch" = arm64 ] || die "the MANIFEST pins modules for amd64 and arm64, not $arch"
    have="$(GOTOOLCHAIN=local go env GOVERSION)" || die "cannot run go"
    [ "$have" = "$toolchain" ] || die "the upstream release was built with $toolchain and this host has $have; install $toolchain and rerun"
    work="$(mktemp -d)"
    trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
    mkdir "$work/src"
    unpack_source "$bundle/source/trufflehog-$version.tar.gz" "$work/src"
    (cd "$work/src" && GOMODCACHE="$work/mod" GOPROXY="file://$bundle/modules" GONOPROXY=none GOSUMDB=off GOTOOLCHAIN=local GOWORK=off \
        GOFLAGS=-mod=readonly CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOAMD64=v1 \
        go build -ldflags "$(ldflags)" -o "$work/trufflehog" .) || die "the offline build failed"
    reported="$("$work/trufflehog" --version 2>&1)" || die "the rebuilt binary does not run"
    [ "$reported" = "trufflehog $version" ] || die "the rebuilt binary reports '$reported', not 'trufflehog $version'"
    # Some versions of mv exit 1 when -n keeps an existing file, others exit 0.
    mv -nT "$work/trufflehog" "$out" || die "cannot write $out: the move failed, or it appeared during the build"
    [ ! -e "$work/trufflehog" ] || die "$out appeared during the build; nothing was written"
    echo "rebuilt $tag: $out reports '$reported'"
)

# ELF headers describe the target and layout; GOAMD64 itself is a Go build setting.
compare_headers() {
    local rebuilt assembled
    # readelf treats @paths as a response file even after --. Pass literal pathnames.
    set -- "${1/#@/.\/@}" "${2/#@/.\/@}"
    rebuilt="$(LC_ALL=C readelf -hW -- "$1")" || die "cannot read the ELF header of $1"
    assembled="$(LC_ALL=C readelf -hW -- "$2")" || die "cannot read the ELF header of $2"
    [[ "$rebuilt" == "ELF Header:"* ]] || die "expected a single ELF file: $1"
    [[ "$assembled" == "ELF Header:"* ]] || die "expected a single ELF file: $2"
    [ "$rebuilt" = "$assembled" ] || die "ELF headers differ: $1 and $2"
}

repin() (
    toolchain="$1"
    [[ "$toolchain" =~ ^go1\.[0-9]+\.[0-9]+$ ]] || die "repin needs the Go version the release binary was built with, such as go1.27.1"
    work="$(mktemp -d)"
    trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
    # The Dockerfile is what the image ships, so it is where a bump starts: the version and the
    # digest come from it, not from the MANIFEST being replaced.
    version="$(sed -n 's/^ARG TRUFFLEHOG_VERSION=//p' "$here/Dockerfile")"
    source_sha="$(sed -n 's#^.*echo "\([0-9a-f]\{64\}\)  /usr/share/doc/trufflehog/source.tar.gz".*$#\1#p' "$here/Dockerfile")"
    [[ "$version" =~ ^[0-9][A-Za-z0-9._+-]*$ ]] || die "Dockerfile TRUFFLEHOG_VERSION is '${version:-missing}', not a version"
    [[ "$source_sha" =~ ^[0-9a-f]{64}$ ]] || die "Dockerfile has no SHA-256 for the TruffleHog source archive"
    mkdir "$work/src"
    fetch_source "$work/source.tar.gz"
    unpack_source "$work/source.tar.gz" "$work/src"
    linked "$work/src" "$work/mod" "$toolchain"
    {
        echo "# Complete corresponding source for the TruffleHog binary in the sandbox image (AGPL-3.0)."
        echo "# containers/trufflehog-source-bundle.sh builds and verifies the bundle from these pins."
        echo "# Fields: module path, version, SHA-256 of its zip, SHA-256 of its go.mod, as the module proxy serves them."
        echo "# toolchain is the Go version the upstream release binary reports ('go version -m' on the unpacked binary)."
        echo "# Regenerate with 'trufflehog-source-bundle.sh repin <toolchain>' when TRUFFLEHOG_VERSION in containers/Dockerfile changes."
        echo "version $version"
        echo "source $source_sha"
        echo "toolchain $toolchain"
        while read -r path ver; do
            base="$work/mod/cache/download/$(escape "$path")/@v/$ver"
            [ -f "$base.zip" ] && [ -f "$base.mod" ] || die "go did not download $path $ver"
            echo "module $path $ver $(sha256sum < "$base.zip" | cut -d' ' -f1) $(sha256sum < "$base.mod" | cut -d' ' -f1)"
        done < "$work/mod.linked"
    } > "$work/MANIFEST" || die "cannot write the MANIFEST"
    # Print it only once it passes the same check every other mode starts with.
    manifest="$work/MANIFEST"
    ( check ) || die "the generated MANIFEST does not pass check; update notices/trufflehog first"
    cat "$manifest"
)

[ "${1:-}" = repin ] || check
case "${1:-}" in
    check) echo "ok $tag: $count modules pinned" ;;
    tag) echo "$tag" ;;
    # A standalone call: inside `pins && ...` errexit is off, and a failed mktemp would not stop it.
    pins) pins; echo "ok $tag: every pin is a module v$version links" ;;
    build) build "${2:?usage: $0 build <dir>}" ;;
    verify) verify "${2:?usage: $0 verify <dir>}" ;;
    rebuild) rebuild "${2:?usage: $0 rebuild <bundle dir> <output binary>}" "${3:?usage: $0 rebuild <bundle dir> <output binary>}" ;;
    compare-headers) compare_headers "${2:?usage: $0 compare-headers <rebuilt> <assembled>}" "${3:?usage: $0 compare-headers <rebuilt> <assembled>}" ;;
    repin) repin "${2:?usage: $0 repin <go version, such as go1.27.1>}" ;;
    *) die "usage: $0 check|tag|pins|build <dir>|verify <dir>|rebuild <dir> <out>|compare-headers <rebuilt> <assembled>|repin <go version>" ;;
esac
