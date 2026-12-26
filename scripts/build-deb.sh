#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir -p "$here/dist" "$tmp/tree/usr/share/wisp-launcher"
cp -a "$here/packaging/deb/." "$tmp/tree/"
install -m644 "$here/src/core.py" "$here/src/wisp.py" "$here/src/formats.py" "$here/src/pecheck.py" "$here/src/instance_ipc.py" "$here/README.md" "$tmp/tree/usr/share/wisp-launcher/"
mkdir -p "$tmp/tree/usr/share/doc/wisp-launcher"
install -m644 "$here/LICENSE" "$tmp/tree/usr/share/doc/wisp-launcher/copyright"
version=$(sed -n 's/^Version: //p' "$here/packaging/deb/DEBIAN/control")
dpkg-deb --build --root-owner-group "$tmp/tree" "$here/dist/wisp-launcher_${version}_all.deb"
(cd "$here/dist"; sha256sum "wisp-launcher_${version}_all.deb" > SHA256SUMS)
