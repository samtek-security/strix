#!/usr/bin/env bash
# Build and verify the complete corresponding source for the sandbox image's Opengrep binary
# (LGPL-2.1): the release tag archive plus every submodule archive at the commit that tag pins, each
# checked against containers/opengrep-source/MANIFEST. The release publishes the bundle next to the
# image, in the same registry repository, under the tag this script prints.
#
#   opengrep-source-bundle.sh check           the pins agree with the image's Opengrep version
#   opengrep-source-bundle.sh tag             print the bundle's registry tag
#   opengrep-source-bundle.sh pins            the pins are exactly the tag's own submodule commits
#   opengrep-source-bundle.sh build <dir>     download every pinned archive into a new <dir>
#   opengrep-source-bundle.sh verify <dir>    recheck a built bundle against the pins
#
# Every mode runs check first, so a version bump that misses any pin fails before anything ships.
# pins, build and verify also read the tag's tree upstream, so a MANIFEST that names the wrong
# commit for a submodule, or misses or adds one, is refused even when its checksums match.
# OPENGREP_SOURCE_GIT_BASE points that read at a mirror (default https://github.com).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
manifest="$here/opengrep-source/MANIFEST"
notices="$here/notices/opengrep"
git_base="${OPENGREP_SOURCE_GIT_BASE:-https://github.com}"

die() { echo "opengrep-source-bundle: $*" >&2; exit 1; }

# One archive per line: name path repo ref sha256. The name flattens the path for the bundle.
archives() {
    awk '$1 == "archive" { name = ($2 == ".") ? "opengrep" : $2; gsub("/", "__", name); print name, $2, $3, $4, $5 }' "$manifest"
}

check() {
    [ -r "$manifest" ] || die "missing $manifest"
    version="$(awk '$1 == "version" { print $2 }' "$manifest")"
    [ -n "$version" ] && [ "$(grep -c '^version ' "$manifest")" = 1 ] || die "MANIFEST needs exactly one version line"
    image_version="$(sed -n 's/^ARG OPENGREP_VERSION=//p' "$here/Dockerfile")"
    [ "$image_version" = "$version" ] \
        || die "Dockerfile OPENGREP_VERSION is ${image_version:-missing}, MANIFEST pins $version"
    [ "$(cat "$notices/VERSION" 2>/dev/null)" = "$version" ] \
        || die "notices/opengrep/VERSION does not say $version"
    tag="opengrep-source-$version"
    # Every bundle tag SOURCE names must be exactly this one, so a longer or stale tag never passes.
    named="$(grep -oE 'opengrep-source-[A-Za-z0-9_.-]*[A-Za-z0-9_]' "$notices/SOURCE" 2>/dev/null | sort -u || true)"
    [ "$named" = "$tag" ] || die "notices/opengrep/SOURCE must name exactly $tag, not '${named//$'\n'/ }'"
    [ -s "$notices/LICENSE" ] || die "notices/opengrep/LICENSE is missing"
    top="$(awk '$1 == "archive" && $2 == "." { print $3, $4 }' "$manifest")"
    [ "$top" = "opengrep/opengrep v$version" ] || die "MANIFEST top archive is '$top', not opengrep/opengrep v$version"
    while read -r _ path repo ref sha extra; do
        [[ -z "$extra" && "$sha" =~ ^[0-9a-f]{64}$ && "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] \
            || die "malformed MANIFEST line for $path"
        [[ "$path" == "." || "$ref" =~ ^[0-9a-f]{40}$ ]] || die "MANIFEST pins $path to '$ref', not a commit"
    done < <(awk '$1 == "archive"' "$manifest")
    [ -z "$(archives | awk '{ print $1 }' | sort | uniq -d)" ] || die "two MANIFEST paths flatten to one name"
    count="$(archives | wc -l)"
    [ "$count" -ge 2 ] || die "MANIFEST lists no submodule archives"
}

# The tag's own submodules, as "path repo commit" lines, read from its tree upstream. Only the tree
# is fetched, and the host's git configuration is ignored so a URL rewrite cannot redirect it.
upstream_pins() (
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
    cd "$work"
    git init -q
    git fetch -q --depth 1 --filter=blob:none "$git_base/opengrep/opengrep.git" "refs/tags/v$version" \
        || die "cannot read the v$version tree from $git_base"
    git cat-file -p FETCH_HEAD:.gitmodules > gitmodules || die "v$version has no .gitmodules"
    git config -f gitmodules --get-regexp '^submodule\..*\.path$' | while read -r key path; do
        url="$(git config -f gitmodules --get "${key%.path}.url")"
        repo="${url#"$git_base"/}"
        repo="${repo#https://github.com/}"
        echo "$path ${repo%.git}"
    done | sort > paths
    git ls-tree -r FETCH_HEAD | awk '$2 == "commit" { print $4, $3 }' | sort > links
    [ "$(cut -d' ' -f1 paths)" = "$(cut -d' ' -f1 links)" ] || die "v$version's .gitmodules and its submodule commits disagree"
    join paths links
)

pins() {
    want="$(upstream_pins | sort)"
    have="$(awk '$1 == "archive" && $2 != "." { print $2, $3, $4 }' "$manifest" | sort)"
    [ "$have" = "$want" ] || die "MANIFEST submodules differ from the v$version tree: $(diff <(echo "$want") <(echo "$have") | grep '^[<>]' | head -3 | tr '\n' ' ')"
}

assembly() {
    echo "Opengrep $version complete corresponding source. To assemble the source tree:"
    echo
    echo "  mkdir opengrep && tar -xzf archives/opengrep.tar.gz -C opengrep --strip-components=1"
    archives | awk '$2 != "." { printf "  mkdir -p opengrep/%s && tar -xzf archives/%s.tar.gz -C opengrep/%s --strip-components=1\n", $2, $1, $2 }'
    echo
    echo "MANIFEST lists each archive's repository, commit and SHA-256."
}

verify() {
    dir="$1"
    [ -d "$dir" ] && [ ! -L "$dir" ] || die "no bundle at $dir"
    [ -z "$(find "$dir" -mindepth 1 ! -type f ! -type d -print -quit)" ] || die "$dir holds a link or special file"
    cmp -s "$manifest" "$dir/MANIFEST" || die "$dir/MANIFEST differs from the pinned MANIFEST"
    cmp -s "$notices/LICENSE" "$dir/LICENSE" || die "$dir/LICENSE differs from the shipped notice"
    cmp -s "$notices/SOURCE" "$dir/SOURCE" || die "$dir/SOURCE differs from the shipped notice"
    cmp -s <(assembly) "$dir/ASSEMBLE" || die "$dir/ASSEMBLE does not match the MANIFEST"
    while read -r name _ _ _ sha; do
        echo "$sha  $dir/archives/$name.tar.gz" | sha256sum -c --quiet - >/dev/null 2>&1 \
            || die "archives/$name.tar.gz is missing or does not match its pinned checksum"
    done < <(archives)
    # Nothing unpinned rides along with the source.
    expected="$(printf '%s\n' ASSEMBLE LICENSE MANIFEST SOURCE archives; archives | awk '{ print "archives/" $1 ".tar.gz" }')"
    actual="$(cd "$dir" && find . -mindepth 1 | sed 's#^\./##')"
    [ "$(sort <<<"$actual")" = "$(sort <<<"$expected")" ] || die "$dir holds files the MANIFEST does not pin"
    pins
    echo "verified $tag: $count archives in $dir"
}

build() {
    dir="$1"
    [ ! -e "$dir" ] || [ -z "$(ls -A "$dir")" ] || die "$dir is not empty"
    pins
    mkdir -p "$dir/archives"
    cp "$manifest" "$dir/MANIFEST"
    cp "$notices/LICENSE" "$dir/LICENSE"
    cp "$notices/SOURCE" "$dir/SOURCE"
    assembly > "$dir/ASSEMBLE"
    while read -r name _ repo ref sha; do
        case "$ref" in v*) url_ref="refs/tags/$ref" ;; *) url_ref="$ref" ;; esac
        out="$dir/archives/$name.tar.gz"
        curl -fsSL --retry 3 -o "$out.part" "https://codeload.github.com/$repo/tar.gz/$url_ref" \
            || die "download failed for $repo $ref"
        echo "$sha  $out.part" | sha256sum -c --quiet - >/dev/null 2>&1 \
            || die "$repo $ref does not match its pinned checksum"
        mv "$out.part" "$out"
    done < <(archives)
    verify "$dir"
}

check
case "${1:-}" in
    check) echo "ok $tag: $count archives pinned" ;;
    tag) echo "$tag" ;;
    pins) pins && echo "ok $tag: every submodule pin matches the v$version tree" ;;
    build) build "${2:?usage: $0 build <dir>}" ;;
    verify) verify "${2:?usage: $0 verify <dir>}" ;;
    *) die "usage: $0 check|tag|pins|build <dir>|verify <dir>" ;;
esac
