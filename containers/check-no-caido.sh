#!/bin/sh
# Fails when anything of Caido is in the tree: a file or directory named for it (the CLI, a Python
# package or its metadata, a notice), a package the Debian or pip metadata lists, or a mention in the
# installed documentation. Only this fork's NOTICE.CHANGES, which describes its history, may name it.
# Usage: check-no-caido.sh <root directory>
set -eu

root="${1:?usage: check-no-caido.sh <root directory>}"
cd "$root"

found=""
add() { found="${found}${found:+
}$1"; }

# Names, anywhere in the tree: the build's temporary directories too, where the CLI archive is unpacked.
# Only the virtual file systems are skipped; the build mounts this script under a neutral name so
# its own path is never exempted and a real file at the old exempted path would still be caught.
hits="$(find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev \) -prune \
    -o -iname '*caido*' -print 2>/dev/null)" || { echo "check-no-caido: could not search $root" >&2; exit 2; }
[ -z "$hits" ] || add "paths named for Caido:
$hits"

# A newline in a path name would split one entry into two in every loop below, so neither half
# identifies the real file; reject it up front, as check-notices.sh does.
bad="$(find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev \) -prune \
    -o -name "*
*" -print -quit 2>/dev/null)"
[ -z "$bad" ] || { echo "check-no-caido: a path has a newline in its name" >&2; exit 2; }

# Debian packages and pip distributions, by their own metadata. -r is unreadable both when the
# file is absent and when it exists but permission denies it; only the first is fine to skip.
if [ -f var/lib/dpkg/status ]; then
    [ -r var/lib/dpkg/status ] || { echo "check-no-caido: could not read var/lib/dpkg/status" >&2; exit 2; }
    pkgs="$(awk 'tolower($1) == "package:" && tolower($2) ~ /caido/ { print $2 }' var/lib/dpkg/status)"
    [ -z "$pkgs" ] || add "Debian packages: $pkgs"
fi
meta="$(find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev \) -prune \
    -o \( -type f -o -type l \) \( -name METADATA -o -name PKG-INFO \) -print 2>/dev/null | while read -r f; do
        p="${f#./}"
        # A symlinked METADATA must stay inside the audited root, the same as a notice link: an
        # absolute link elsewhere would make the result depend on bytes outside the image.
        if [ -L "$p" ]; then
            t=$(readlink -f "$p" 2>/dev/null) || { printf '%s\n' ""; continue; }
            case "$PWD" in
                /) case "$t" in
                       /*) rest=${t#/} ;;
                       *) exit 9 ;;
                   esac ;;
                *) case "$t" in
                       "$PWD") rest="" ;;
                       "$PWD"/*) rest=${t#"$PWD"/} ;;
                       *) exit 9 ;;
                   esac ;;
            esac
            p="$rest"
            [ -f "$p" ] || { printf '%s\n' ""; continue; }
        fi
        # The header runs to the first blank line; the description after it is not a name. A
        # read error must fail the audit, not be treated as a clean, unrelated distribution.
        if awk '/^\r?$/ { exit } tolower($0) ~ /^name:.*caido/ { found = 1 } END { exit !found }' "$p" 2>/dev/null; then
            echo "$f"
        elif [ $? -ne 1 ]; then
            exit 9
        fi
    done)" || status=$?
status="${status:-0}"
[ "$status" -eq 0 ] || { echo "check-no-caido: could not read Python package metadata (status $status)" >&2; exit 2; }
[ -z "$meta" ] || add "Python distributions: $meta"

# Notices and documentation, wherever they sit: every file and symlink under the installed docs,
# including the gzip-compressed ones Debian ships, and a licence or notice file a Python or Node
# package ships. A notice symlink is resolved inside the audited root and its target is searched.
# Only this fork's NOTICE.CHANGES may name Caido. A file that cannot be read or decompressed fails
# the audit; a binary file (one with a NUL byte) is skipped, as are clean text files.
docs="$( { [ ! -d usr/share/doc ] || find usr/share/doc \( -type f -o -type l \) -print
    find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev \) -prune \
        -o \( -type f -o -type l \) \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) \
        -print
    } | while IFS= read -r f; do
        p="${f#./}"
        # Resolve the link before branching on the name: perl ships Changes.gz -> changelog.gz,
        # and the gzip branch below must test the target's bytes, not the link's.
        if [ -L "$p" ]; then
            t=$(readlink -f "$p" 2>/dev/null) || { printf '%s\n' ""; continue; }
            # BOUNDARY-DECISION-START: test_the_resolved_link_boundary_* extracts and runs this
            # block directly against a chosen $PWD and $t, so it exercises this text, not a copy.
            # Inside the root means equal to it, or sharing it as a directory prefix: a glob
            # case against "$PWD"* would also accept a same-prefix sibling (/tmp/image-backup
            # for root /tmp/image). Root "/" needs its own branch: "$PWD/" would be "//", which
            # no real absolute path starts with, and stripping "/" itself leaves no leading
            # slash to require.
            case "$PWD" in
                /) case "$t" in
                       /*) rest=${t#/} ;;
                       *) exit 9 ;;
                   esac ;;
                *) case "$t" in
                       "$PWD") rest="" ;;
                       "$PWD"/*) rest=${t#"$PWD"/} ;;
                       *) exit 9 ;;
                   esac ;;
            esac
            # BOUNDARY-DECISION-END
            p="$rest"
            [ -f "$p" ] || { printf '%s\n' ""; continue; }
        fi
        case "$p" in
            *.gz)
                # The same binary exclusion as a plain file applies to the decompressed bytes:
                # the image ships trufflehog's own source as a gzipped archive under the audited
                # doc directory, and a coincidental byte sequence inside it must not fail the build.
                gzip -t "$p" 2>/dev/null || exit 9
                if gzip -cd "$p" 2>/dev/null | awk '{ if (index($0, "\000") > 0) bad = 1 } END { exit bad ? 9 : 0 }'; then
                    if gzip -cd "$p" 2>/dev/null | grep -aiq caido; then printf '%s\n' "$p"
                    elif [ $? -eq 1 ]; then printf '%s\n' ""
                    else exit 9; fi
                else
                    dask=$?
                    if [ "$dask" -eq 9 ]; then printf '%s\n' ""
                    else exit 9
                    fi
                fi
                ;;
            *)
                # Text whatever its encoding: UTF-8, or Latin-1, which old copyright files use.
                # grep -a reads bytes, so an accented Latin-1 notice naming Caido is found. A file
                # with a NUL byte is binary and skipped. A read error is an audit failure.
                # dash keeps set -e inside $( ), so a plain awk that exits 9 would end the search.
                ask=0
                awk '{ if (index($0, "\000") > 0) bad = 1 } END { exit bad ? 9 : 0 }' "$p" 2>/dev/null || ask=$?
                if [ "$ask" -eq 0 ]; then
                    if grep -aiq caido "$p" 2>/dev/null; then printf '%s\n' "$p"
                    elif [ $? -eq 1 ]; then printf '%s\n' ""
                    else exit 9; fi
                elif [ "$ask" -eq 9 ]; then
                    printf '%s\n' ""
                else
                    exit 9
                fi
                ;;
        esac
    done)" || status=$?
status="${status:-0}"
[ "$status" -eq 0 ] || { echo "check-no-caido: could not read a notice file (status $status)" >&2; exit 2; }
docs="$(printf '%s\n' "$docs" | grep -v '^$' | sort -u | grep -Fvx 'usr/share/doc/samtek-strix/NOTICE.CHANGES' || true)"
[ -z "$docs" ] || add "notices or documentation mentioning Caido:
$docs"

if [ -n "$found" ]; then
    echo "check-no-caido: the image still carries Caido:" >&2
    printf '%s\n' "$found" >&2
    exit 1
fi
echo "check-no-caido: no Caido in $root"
