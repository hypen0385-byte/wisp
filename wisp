#!/bin/sh
# Run directly from an extracted archive or Git checkout.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python=${WISP_PYTHON:-python3}
if ! command -v "$python" >/dev/null 2>&1; then
    echo 'Wisp requires Python 3.10+ and Tkinter.' >&2; exit 1
fi
if ! "$python" -c 'import sys, tkinter; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
    echo 'Install Python 3.10+ and Tkinter: python3-tk (Debian/Ubuntu), python3-tkinter (Fedora), tk (Arch).' >&2; exit 1
fi
exec "$python" "$here/src/wisp.py" "$@"
