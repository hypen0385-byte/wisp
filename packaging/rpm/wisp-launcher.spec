Name:           wisp-launcher
Version:        1.0.0
Release:        0.2.beta
Summary:        Lightweight Windows compatibility launcher for Linux
License:        MIT
URL:            https://github.com/hypen0385-byte/wisp
Source0:        wisp-1.0.0-beta.2-portable.tar.gz
BuildArch:      noarch
AutoReqProv:    no
Requires:       python3 >= 3.10
Requires:       python3-tkinter
Requires:       xdg-utils
Recommends:     wine

%description
Wisp manages installed Wine engines, Windows installers and compatibility
environments. Wine and Windows applications are not bundled.

%prep
%setup -q -n wisp-1.0.0-beta.2

%build

%install
install -d %{buildroot}/usr/share/wisp-launcher
install -m644 src/*.py README.md %{buildroot}/usr/share/wisp-launcher/
install -Dm755 packaging/deb/usr/bin/wisp-launcher %{buildroot}/usr/bin/wisp-launcher
install -Dm644 packaging/deb/usr/share/applications/wisp-launcher.desktop %{buildroot}/usr/share/applications/wisp-launcher.desktop
install -Dm644 src/wisp.svg %{buildroot}/usr/share/icons/hicolor/scalable/apps/wisp-launcher.svg
install -Dm644 LICENSE %{buildroot}/usr/share/licenses/wisp-launcher/LICENSE

%files
/usr/bin/wisp-launcher
/usr/share/wisp-launcher/
/usr/share/applications/wisp-launcher.desktop
/usr/share/icons/hicolor/scalable/apps/wisp-launcher.svg
%license /usr/share/licenses/wisp-launcher/LICENSE
