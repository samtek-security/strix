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

# Every submodule under the tag, nested ones included, as "path repo commit" lines with the path
# taken from the repository root. Each repository is read at its pinned commit: only its tree is
# fetched, and the host's git configuration is ignored so a URL rewrite cannot redirect the read.
upstream_pins() (
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
    reads=0
    # walk <repo> <ref> <path prefix> <depth>
    walk() {
        local repo="$1" ref="$2" prefix="$3" depth="$4" dir key path url sub found names have_paths have_links
        [ "$depth" -le 6 ] || die "submodules nest deeper than 6 levels under ${prefix:-the tag}"
        reads=$((reads + 1))
        [ "$reads" -le 300 ] || die "more than 300 repositories under the v$version tree"
        dir="$work/$reads"
        # This function runs on the left of an `||`, where errexit is off, so each step states its own
        # status: a failed git command must never read as a repository with no submodules.
        mkdir "$dir" || die "cannot create $dir"
        git -C "$dir" init -q || die "cannot start reading $repo"
        git -C "$dir" fetch -q --depth 1 --filter=blob:none "$git_base/$repo.git" "$ref" \
            || die "cannot read $repo $ref from $git_base"
        git -C "$dir" ls-tree -r FETCH_HEAD > "$dir/tree" || die "cannot list the tree of $repo $ref"
        awk '$2 == "commit" { print $4, $3 }' "$dir/tree" | sort > "$dir/links" || die "cannot read the submodule commits of $repo $ref"
        [ -s "$dir/links" ] || return 0
        git -C "$dir" cat-file -p FETCH_HEAD:.gitmodules > "$dir/gitmodules" || die "$repo $ref has submodules but no .gitmodules"
        names="$(git config -f "$dir/gitmodules" --get-regexp '^submodule\..*\.path$')" || die "$repo $ref: .gitmodules names no submodule path"
        : > "$dir/paths"
        while read -r key path; do
            url="$(git config -f "$dir/gitmodules" --get "${key%.path}.url")" || die "$repo $ref: no url for submodule $path"
            sub="${url#"$git_base"/}"
            sub="${sub#https://github.com/}"
            sub="${sub%.git}"
            [[ "$sub" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "$repo $ref names submodule $path by '$url', not a GitHub repository"
            echo "$path $sub" >> "$dir/paths"
        done <<<"$names"
        sort -o "$dir/paths" "$dir/paths" || die "cannot sort the submodule paths of $repo"
        have_paths="$(cut -d' ' -f1 "$dir/paths")" && have_links="$(cut -d' ' -f1 "$dir/links")" || die "cannot compare the submodules of $repo"
        [ "$have_paths" = "$have_links" ] || die "$repo $ref: .gitmodules and its submodule commits disagree"
        found="$(join "$dir/paths" "$dir/links")" || die "cannot join the submodules of $repo"
        while read -r path sub ref2; do
            echo "$prefix$path $sub $ref2"
            walk "$sub" "$ref2" "$prefix$path/" $((depth + 1))
        done <<<"$found"
    }
    walk opengrep/opengrep "refs/tags/v$version" "" 0
)

# Keep one upstream snapshot per invocation. Build checks the manifest against it again after download.
upstream_snapshot=
pins() {
    local have
    # The status is read here, not left to errexit: a caller such as `pins && echo` runs this function
    # with errexit off, and a failed read of the last repository would otherwise leave a list that
    # only looks whole.
    if [ -z "$upstream_snapshot" ]; then
        upstream_snapshot="$(upstream_pins)" || die "cannot read the v$version submodule tree upstream"
        upstream_snapshot="$(sort <<<"$upstream_snapshot")"
    fi
    have="$(awk '$1 == "archive" && $2 != "." { print $2, $3, $4 }' "$manifest" | sort)"
    [ "$have" = "$upstream_snapshot" ] || die "MANIFEST submodules differ from the v$version tree: $(diff <(echo "$upstream_snapshot") <(echo "$have") | grep '^[<>]' | head -3 | tr '\n' ' ')"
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
    dir="$(bundle_dir "$1")"
    [ -d "$dir" ] || die "no bundle at $dir"
    [ -z "$(find "$dir" -mindepth 1 ! -type f ! -type d -print -quit)" ] || die "$dir holds a link or special file"
    # Command substitution drops trailing newlines, so a name that ends in one would be checked as a
    # different path from the one on disk. No pinned name has a newline, so refuse any.
    [ -z "$(find "$dir" -mindepth 1 -name "*"$'\n'"*" -print -quit)" ] || die "$dir holds a path with a newline in its name"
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

# A bundle directory is named without "..", and neither it nor any part of its path that exists is a
# symbolic link: a link would put the archives somewhere other than where the caller looked.
bundle_dir() {
    local d="$1" cur="" part
    [[ "$d" != *$'\n'* ]] || die "bundle directory contains a newline"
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

build() {
    dir="$(bundle_dir "$1")"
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
