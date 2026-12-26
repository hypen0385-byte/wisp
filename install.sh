#!/bin/sh
# Per-user installation; no sudo or automatic system package installation.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/scripts/install.sh" "$@"
