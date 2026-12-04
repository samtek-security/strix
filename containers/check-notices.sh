#!/bin/sh
# Checks the notice files the image is about to install: every file is listed in SHA256SUMS with its
# digest, and nothing else is there. sha256sum -c alone ignores a file the list does not name, and the
# image copies whole directories, so an unlisted file would ship unchecked.
set -eu

dir="${1:?usage: check-notices.sh <notices dir>}"
cd "$dir"

bad="$(find . -mindepth 1 ! -type f ! -type d -print -quit)"
[ -z "$bad" ] || { echo "check-notices: $bad is a link or special file" >&2; exit 1; }
bad="$(find . -mindepth 1 -name "*
*" -print -quit)"
[ -z "$bad" ] || { echo "check-notices: a path has a newline in its name" >&2; exit 1; }

sha256sum -c --quiet SHA256SUMS >/dev/null || { echo "check-notices: a notice file does not match SHA256SUMS" >&2; exit 1; }

listed="$(awk '{ print $2 }' SHA256SUMS | sort)"
present="$(find . -type f ! -path ./SHA256SUMS | sed 's#^\./##' | sort)"
if [ "$listed" != "$present" ]; then
    extra="$(printf '%s\n%s\n' "$listed" "$present" | sort | uniq -u | tr '\n' ' ')"
    echo "check-notices: files and SHA256SUMS disagree: $extra" >&2
    exit 1
fi
echo "check-notices: $(wc -l < SHA256SUMS) files match SHA256SUMS"
