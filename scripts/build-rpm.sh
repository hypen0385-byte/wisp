#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
"$here/scripts/build-portable.sh"
mkdir -p "$tmp/SOURCES"
cp "$here/dist/wisp-1.0.0-beta.2-portable.tar.gz" "$tmp/SOURCES/"
# Empty post-processing is intentional: Python source and a POSIX launcher; no binaries.
rpmbuild -bb --define "_topdir $tmp" --define '__os_install_post %{nil}' --define '_build_id_links none' --define '_buildhost wisp-project' "$here/packaging/rpm/wisp-launcher.spec"
cp "$tmp/RPMS/noarch/"*.rpm "$here/dist/"
