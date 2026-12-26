# Wisp

**Run Windows applications on Linux with a lightweight, local launcher.**

Wisp is a Python/Tk GUI for managing existing Wine engines, EXE/MSI installers,
and separate compatibility environments. Whisper is its local PE analysis,
engine comparison, and diagnostic layer. It is not a native Windows-to-Linux
binary converter or a replacement for Wine.

**First public beta: v1.0.0-beta.1**, based on development build 5.7.3.

## Install

Target tested environment: Linux Mint 22.3 x86-64, system Wine 9, with optional
locally installed compatible runners. Other distributions and systems are
not yet verified. Python 3.10+, Python Tk and xdg-utils are required. Wine
and optional Winetricks are separate dependencies; they are not bundled.

1. Download the Debian package and SHA256SUMS from Releases.
2. Verify the package in the download directory with
   `sha256sum -c SHA256SUMS --ignore-missing`.
3. Install via your package manager (e.g. `sudo apt install ./wisp-launcher_1.0.0.beta.1_all.deb`).
4. Open Wisp Launcher from the applications menu or run `wisp-launcher`.
5. Register an EXE, select an installed Wine runner, and explicitly approve execution.

Alternatively, after installing the required dependencies, run
`python3 wisp.py` from the source directory or `./install.sh` for a per-user
installation (no sudo). Wisp does not automatically install system packages.
Local app metadata remains in `~/.local/share/wisp5`; a public beta and an
older development build share that default location, so do not run both simultaneously.

## Features

- EXE/MSI registration, installation, installed-app discovery and execution.
- Per-app Wine environment, selectable installed runners, optional child-process tracking.
- Whisper PE architecture, dependency/API analysis and evidence-based engine recommendations.
- Live logs, error diagnosis, optional confirmed runtime/registry repair, and memory alerts.
- Existing Bottles/Lutris/Steam connections (external launchers manage their environments).
- Native DEB/AppImage and other local launcher support; no APK support.

## Verified compatibility samples

| App | Verified function |
| --- | --- |
| 7-Zip x86/x64 | Installation, compress/extract and byte equality |
| Notepad++ x64 | Install, edit and save |
| PuTTY EXE/MSI | Launch or installation, Plink version |
| SumatraPDF x64 | Open a local PDF |
| Windows Python x64 | Code execution and exact output |
| Teeworlds x86 | SDL/OpenGL window (offline only) |
| WinSCP x86 | Installation and local FTP transfer |

156 automated tests passed on the development system. Local HTTP downloads,
validating TLS in an isolated test environment, child process tracking,
Windows argument handling, and shared Wine environment protection were also
verified. This is a sample, not a compatibility guarantee for all Windows software.
Public HTTPS installer success, external account sign-in, multiplayer, and
third-party launcher runtime compatibility have not been fully verified.

## Limitations and safety

Wisp is a compatibility launcher, not an independent Win32 implementation.
Windows drivers, kernel anti-cheat, DRM-dependent programs and many games
may not work. It does not bypass security checks. Wine prefixes are **not
security sandboxes**; only execute files from trusted sources. Runtime
installation and changes to an existing prefix require confirmation.
Close programs using that prefix before repairing it; registry backups are
not full environment backups.

## Development

`python3 -m unittest -q` runs the automated tests.
`python3 wisp.py --ui-smoke` runs a GUI smoke check.
Repository layout:
- `tests/`: automated unit and regression tests.
- `qa/`: GUI, IPC and optional Wine integration checks (run from the repository root,
  for example `python3 -m qa.ui_qa`).
- `docs/`: development history and verification notes.
- `deb-build/`: Debian package metadata and desktop integration.

Additional QA scripts use disposable fixtures; real Wine integration tests
need an installed runner and sufficient available memory. Build a Debian
package with `./build-deb.sh`. See [development history](docs/DEVELOPMENT.md)
for the detailed verification and limitations.

Report beta bugs using GitHub Issues. Include the Linux distribution, Wisp
version, Wine runner, reproduction steps, and relevant log excerpts (remove
credentials, personal paths, and account information before posting).

## 한국어

Wisp는 Wine 기반 경량 리눅스 Windows 앱 런처야. EXE/MSI 등록,
설치 후 실행 파일 연결, 엔진 선택, 오류 로그와 안전한 복구 등을 지원해.
모든 Windows 프로그램을 실행하는 변환기는 아니며 아직 공개 베타야.
Releases의 DEB 파일을 받아 설치하고 신뢰할 수 있는 EXE만 실행해 줘.
오류는 개인정보를 제거한 뒤 Issues로 알려줘.

## License

Wisp source is released under the [MIT License](LICENSE). Wine, Python,
Tcl/Tk, Winetricks, Bottles, Steam, Lutris and the Windows programs used
in tests are separate third-party software and retain their own licenses.
No Wine runtime or third-party Windows program is bundled in the release.
