#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if ! python3 -c 'import sys, tkinter; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
    echo 'Install Python 3.10+ and Tkinter first (see README).' >&2
    exit 1
fi
dest="${XDG_DATA_HOME:-$HOME/.local/share}/wisp5-app"
mkdir -p "$dest" "$HOME/.local/bin" "${XDG_DATA_HOME:-$HOME/.local/share}/applications"
install -m 644 "$here/src/core.py" "$here/src/formats.py" "$here/src/pecheck.py" "$here/src/instance_ipc.py" "$here/src/wisp.py" "$here/README.md" "$here/LICENSE" "$here/src/wisp.svg" "$dest/"
cat > "$HOME/.local/bin/wisp5" <<EOF
#!/bin/sh
exec python3 "$dest/wisp.py" "\$@"
EOF
chmod 755 "$HOME/.local/bin/wisp5"
cat > "${XDG_DATA_HOME:-$HOME/.local/share}/applications/wisp5.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Wisp 1.0.0-beta.2
Comment=Windows compatibility launcher
Exec="$HOME/.local/bin/wisp5" -- %F
Icon=$dest/wisp.svg
Terminal=false
Categories=Utility;
MimeType=application/x-msdownload;application/vnd.microsoft.portable-executable;application/x-msi;application/vnd.debian.binary-package;application/vnd.appimage;application/x-iso9660-appimage;
EOF
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${XDG_DATA_HOME:-$HOME/.local/share}/applications" || true
fi
printf 'Installed Wisp 1.0.0-beta.2: %s\n' "$HOME/.local/bin/wisp5"
