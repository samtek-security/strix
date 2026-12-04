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
        if sed -n '1,20p' "$f" | grep -iq '^Name:.*caido'; then echo "$f"; fi
    done)"
[ -z "$meta" ] || add "Python distributions: $meta"

# Notices and documentation, except this fork's own.
if [ -d usr/share/doc ]; then
    docs="$(grep -rIil caido usr/share/doc 2>/dev/null | grep -vx 'usr/share/doc/samtek-strix/NOTICE.CHANGES' || true)"
    [ -z "$docs" ] || add "documentation mentioning Caido:
$docs"
fi

if [ -n "$found" ]; then
    echo "check-no-caido: the image still carries Caido:" >&2
    printf '%s\n' "$found" >&2
    exit 1
fi
echo "check-no-caido: no Caido in $root"
