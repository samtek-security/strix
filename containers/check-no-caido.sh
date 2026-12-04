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
# Only the virtual file systems and this script's own mount are skipped.
hits="$(find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./mnt/check-no-caido.sh \) -prune \
    -o -iname '*caido*' -print 2>/dev/null)" || { echo "check-no-caido: could not search $root" >&2; exit 2; }
[ -z "$hits" ] || add "paths named for Caido:
$hits"

# Debian packages and pip distributions, by their own metadata.
if [ -r var/lib/dpkg/status ]; then
    pkgs="$(awk 'tolower($1) == "package:" && tolower($2) ~ /caido/ { print $2 }' var/lib/dpkg/status)"
    [ -z "$pkgs" ] || add "Debian packages: $pkgs"
fi
meta="$(find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./mnt/check-no-caido.sh \) -prune \
    -o \( -name METADATA -o -name PKG-INFO \) -print 2>/dev/null | while read -r f; do
        # The header runs to the first blank line; the description after it is not a name.
        if awk '/^\r?$/ { exit } tolower($0) ~ /^name:.*caido/ { found = 1 } END { exit !found }' "$f"; then echo "$f"; fi
    done)"
[ -z "$meta" ] || add "Python distributions: $meta"

# Notices and documentation, wherever they sit: every file under the installed docs, including the
# gzip-compressed ones Debian ships, and a licence or notice file a Python or Node package ships.
# Only this fork's NOTICE.CHANGES may name Caido. A file that cannot be read or decompressed fails
# the audit; a binary file is skipped, as are clean text files.
docs="$( { [ ! -d usr/share/doc ] || find usr/share/doc -type f -print
    find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./mnt/check-no-caido.sh \) -prune \
        -o -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) \
        -print
    } | while IFS= read -r f; do
        p="${f#./}"
        case "$p" in
            *.gz)
                gzip -t "$p" 2>/dev/null || exit 9
                if gzip -cd "$p" 2>/dev/null | grep -Iiq caido; then printf '%s\n' "$p"
                else [ $? -eq 1 ] || exit 9; fi
                ;;
            *)
                # A binary file is skipped: grep -I's verdict differs between grep builds, so test
                # the bytes ourselves - an invalid UTF-8 file is binary, whatever it contains.
                if iconv -f UTF-8 -t UTF-8 "$p" >/dev/null 2>&1; then
                    if grep -Iiq caido "$p" 2>/dev/null; then printf '%s\n' "$p"
                    elif [ $? -eq 1 ]; then :
                    else exit 9; fi
                    printf '%s\n' ""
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
