#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
name=wisp-1.0.0-beta.2
mkdir -p "$tmp/$name" "$here/dist"
cd "$here"
cp -a README.md LICENSE wisp install.sh src scripts packaging "$tmp/$name/"
find "$tmp/$name" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$tmp/$name" -type f -name '*.pyc' -delete
tar -C "$tmp" --owner=0 --group=0 --numeric-owner -czf "$here/dist/$name-portable.tar.gz" "$name"
