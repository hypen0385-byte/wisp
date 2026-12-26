#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
test -f "$here/dist/wisp-1.0.0-beta.2-portable.tar.gz" || "$here/scripts/build-portable.sh"
archive=wisp-1.0.0-beta.2-portable.tar.gz
cp "$here/dist/$archive" "$tmp/"
cp "$here/packaging/arch/PKGBUILD" "$tmp/"
cd "$tmp"
sum=$(sha256sum "$archive" | cut -d' ' -f1)
sed -i "s/'SKIP'/'$sum'/" PKGBUILD
PKGDEST="$here/dist" PKGEXT='.pkg.tar.zst' makepkg "$@" --noconfirm
