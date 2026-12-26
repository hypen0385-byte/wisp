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
`python3 src/wisp.py` from the source directory or `./scripts/install.sh` for a per-user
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
`python3 src/wisp.py --ui-smoke` runs a GUI smoke check.
Repository layout:
- `src/`: launcher source code and application icon.
- `scripts/`: installation and package build scripts.
- `packaging/deb/`: Debian package configuration and desktop integration.
- `tests/`: automated unit and regression tests.
- `tests/qa/`: GUI, IPC and optional Wine integration checks (run from the
  repository root, for example `python3 -m tests.qa.ui_qa`).
- `docs/`: development history and verification notes.

Additional QA scripts use disposable fixtures; real Wine integration tests
need an installed runner and sufficient available memory. Build a Debian
package with `./scripts/build-deb.sh`. See [development history](docs/DEVELOPMENT.md)
for the detailed verification and limitations.

Report beta bugs using GitHub Issues. Include the Linux distribution, Wisp
version, Wine runner, reproduction steps, and relevant log excerpts (remove
credentials, personal paths, and account information before posting).

## 한국어 안내

Wisp는 Linux에서 Windows 애플리케이션을 보다 편리하게 실행할 수 있도록
개발된 경량 Wine 기반 런처입니다. EXE/MSI 파일 등록 및 설치, 설치된
프로그램 검색, 실행 엔진 선택, 실시간 로그 확인과 오류 진단을 지원합니다.
Whisper는 실행 파일의 구조와 호환성 정보를 분석하여 적합한 환경 선택을
지원하는 기능입니다.

현재 버전은 **1.0.0-beta.1 공개 베타**입니다. Linux Mint 22.3 x86-64
환경에서 실제 프로그램을 대상으로 검증하였으나, 모든 Windows 프로그램의
호환성을 보장하지는 않습니다.

### 설치 방법

1. [Releases](https://github.com/hypen0385-byte/wisp/releases/tag/v1.0.0-beta.1)에서
   DEB 설치 파일과 SHA256SUMS를 다운로드해 주십시오.
2. 체크섬을 확인한 후 Linux 패키지 관리자를 통해 DEB 파일을 설치해 주십시오.
3. Wine이 설치된 환경에서 Wisp를 실행하고, 신뢰할 수 있는 EXE/MSI 파일을
   등록한 뒤 실행 여부를 확인해 주십시오.

Wisp는 보안 샌드박스나 독립적인 Windows 실행 시스템이 아닙니다.
출처를 확인할 수 없는 파일은 실행하지 않는 것을 권장합니다.

### 문의 및 기여

사용 중 문제가 발생하거나 개선 의견이 있으신 경우
[Issues](https://github.com/hypen0385-byte/wisp/issues)에 재현 방법,
Linux 배포판, Wine 버전 및 관련 오류 로그를 남겨 주시면 감사하겠습니다.
로그를 공유하기 전 개인정보 및 인증 정보는 반드시 제거해 주십시오.

Wisp는 MIT 라이선스로 공개되며, 코드 개선 및 기여를 환영합니다.
프로젝트를 이용해 주셔서 감사합니다.

## License

Wisp source is released under the [MIT License](LICENSE). Wine, Python,
Tcl/Tk, Winetricks, Bottles, Steam, Lutris and the Windows programs used
in tests are separate third-party software and retain their own licenses.
No Wine runtime or third-party Windows program is bundled in the release.
