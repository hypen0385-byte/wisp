# Wisp 5.7.3
Independent Python/Tkinter reconstruction using the historical Wisp 4 requirements and legacy Wisp app metadata. The uploaded archive contained only the original binary, not Wisp 4 source. It is not a source-level patch.

Run `python3 src/wisp.py`, or `./scripts/install.sh` for a per-user app menu entry. No sudo or background service. Software is registered without executing it. Launch with explicit confirmation. Wine and Winetricks are separately required; use System / Engine tab to diagnose.

- PE header validation; EXE, MSI dispatch; x86/x64 detection; per-app default Wine prefix; custom installed Wine runner; old Wisp entries linked on opt-in (original untouched until you launch in its prefix).
- GUI search, favorites, arguments, installed EXE selection, process monitoring, logs, diagnostic hints, confirmed Winetricks actions, WineD3D graphics switch, non-destructive removal, settings export and non-destructive restore of available executables. Restore creates new app entries, not a Wine prefix restore.
- New prefixes and runtime installs blocked when less than 2 GiB free. No automatic sudo/network downloads. Winetricks may download after explicit confirmation. Wine prefixes do not sandbox untrusted executables.
- Steam (including its configured Proton), Bottles, and Lutris: register an already-configured game/program ID and launch using the installed native/Flatpak runner. No automatic third-party game installation; external process lifecycle belongs to that launcher. Commands are tested; actual third-party game launching is not verified. Custom Wine runtimes must already be installed. No DXVK/VKD3D automatic installation, full prefix backup/rollback, or broad game compatibility guarantee.
- Log writes are capped at 2 MiB per invocation; older oversized logs rotate. Logs report launcher child process exit, which may differ from the lifecycle of a game launched by an installer. Stop terminates that child only; it does not kill unrelated Wine processes.
- The library is separate at ~/.local/share/wisp5. Existing ~/.local/share/wisp files are not deleted or overwritten by import.


## 5.1 update
- Refined interface with search, favorite/running filters, status, direct file registration + confirmed launch.
- Find installed PE executables in a selected prefix's Program Files. No arbitrary disk crawl; user picks executable. Excludes common installer/uninstaller candidates.
- Read-only Steam installed manifests and Lutris installed game records; select and register found titles. Does not sign in, launch or download automatically.
- Read direct PE import DLL table with bounds; these are potential dependencies, not proof a runtime is missing.
- Smart repair considers recent launch log and specific missing DLL/graphics failure evidence; user selects an action and confirms before runtime install or graphics change. Optional one retry after successful repair. No repeated automatic fallback. The runtime install may need network and sufficient disk; no automatic sudo.
- Existing Wisp 5 library stays at the same path. The old initial Wisp binary and its prefixes remain untouched except if the user explicitly launches or repairs their existing app.
- Verification: 27 core tests, GUI small-window bounds (850x580 and 1040x650), register/deduplicate/filter, process output and persistent history, actual Wine 9.0 built-in cmd.exe via GUI in a temporary prefix. No external game launch or actual runtime download was tested.


## 5.2 web installers and Wine recovery
- For EXE setup/installer/bootstrap/downloader names (or explicit installer mode in app settings), use Wine start /wait /unix. MSI uses msiexec. Track the selected Wine prefix's wineserver until exit or 30-minute wait timeout after child exit; exiting with code zero doesn't prove installation success. Stop in installer mode asks before terminating all processes in that selected prefix only. Do not close Wisp during installation unless you understand jobs may continue.
- System check reports Wine packages, i386, CA certificate presence, free disk. HTTPS test sends a HEAD request only to a user-entered HTTPS URL with normal TLS verification. This host check cannot establish Wine compatibility.
- Detect known network/DNS/TLS/WinHTTP/WinINet/URLMon/MSXML/Mono/Gecko/architecture/runner mismatch/prefix errors. For explicit missing DLLs, approved Winetricks verbs can be installed, then one retry if chosen. Do not turn off TLS validation or inject certificates.
- Wine environment repair copies system.reg, user.reg, userdef.reg (when present and bounded) to the Wisp registry-backups directory, then invokes the same Wine runner's wineboot --update after consent. This is a registry backup, not a complete prefix rollback. Close apps in the selected prefix first.
- New prefixes and runtime downloads retain 2 GiB guard; installer mode in an already-existing prefix warns below 2 GiB and blocks below 512 MiB. Do not reinstall or change system Wine without approval.
- Actual verification on Mint/Wine 9: 34 automated tests; GUI bounds; a self-generated PE web installer used WinHTTP to GET a fixed 8-byte payload from a localhost-only HTTP server, through the GUI launch route; exit 0, persisted run history; fresh RAM prefix backup + wineboot update exit 0. No public internet installer, game, TLS site, or third-party runtime download verified.
- Optional local test: python3 -m tests.qa.qa_web_installer (requires GNU as/objcopy; creates a disposable RAM prefix and binds localhost only; sufficient RAM needed). No external download.


## 5.4 Windows and game focus
- APK/Android features removed. Historical APK library records remain on disk but are hidden and cannot run. No Waydroid installation or data is removed. Linux DEB metadata and native package-installer handoff remain.
- Game settings: select a locally installed Wine runner (system Wine or discovered installations); optional windowed Wine virtual desktop at fixed resolutions (not a guaranteed render resolution); optional installed GameMode request for ordinary EXE launches only. No system tweaks, downloads or security workarounds performed automatically.
- Direct3D 8–11 use WineD3D default for old GPUs. Auto uses Wine/prefix defaults; no forced DXVK. Diagnose OpenGL renderer, Vulkan hardware, installed runners, direct graphics imports, 64-bit app versus 32-bit prefix. Direct imports are hints, not compatibility evidence.
- Steam/Lutris/Bottles remain external native integrations for already configured games. Roblox Player officially does not support Linux; this release does not bypass anti-cheat or promise Roblox compatibility. https://en.help.roblox.com/hc/en-us/articles/203312800-Computer-Hardware-Operating-System-Requirements
- No APK, game, Wine engine, or runtime download is automatically initiated. Existing user libraries/data preserved. Use official supported platforms for incompatible games.

- Game profiles wait for tracked Wine-prefix child processes after the runner exits; stopping explicitly warns and targets that prefix only. Wait is bounded to 12 hours after launcher exit. GameMode settings are optional and not a guarantee of higher FPS.

### Verification on the target Linux Mint computer
- 45 automated tests pass; GUI workflow and window bounds at 850x580 and 1040x650, archived APK hidden and preserved.
- Local test EXE through GUI -> Wine installer WinHTTP local GET (8 bytes) -> exit 0; prefix repair exit 0.
- Actual GUI -> WineD3D Direct3DCreate9 and GetAdapterCount >= 1 -> exit 0; GUI Wine virtual desktop opened and selected test prefix stopped. No commercial game or Roblox tested; GameMode wrapper command is unit-tested, actual daemon performance not measured.

## 5.5 Dynamic web installers
- Wine already supports Windows user-mode APIs; no full Windows OS is downloaded or launched by Wisp. Installer traffic remains subject to Wine/OS/network compatibility; no spoofing platform checks, bypassing DRM or disabling TLS. Windows kernel drivers, OS upgrades and unsupported services are not fixed by this feature.
- Installed custom Wine builds pin their own WINELOADER and WINESERVER for spawned processes. System Wine ignores stale inherited loader/server variables and uses the local system server. Separate prefixes are retained.
- After approved installer launch and confirmed child-process wait, compare bounded read-only snapshots of Program Files, ProgramData, supported developer-tool folders and non-linked AppData locations. Excluded caches, temp directories, known installer/uninstaller names and symlink paths. A partial scan is labeled as candidates rather than proof of changes.
- The launcher offers candidate EXEs for explicit connection to the same prefix. It never runs the discovered files automatically. Original installer path/args remain available through the installed-app dialog, and switching to the app clears installer-only arguments.
- Explicit missing Visual C++ 2010/2012/2013 runtimes get separate Winetricks choices. Runtime installs require approval and enough disk. No automatic download or system package change.

### 5.5 verification
52 automated tests pass. GUI workflow and both window sizes pass. Real Wisp GUI launched an original benign web installer in a disposable RAM Wine prefix. Its Windows URLMon API downloaded a second PE from an isolated localhost HTTP server; WinExec launched that PE, whose marker confirmed execution in the same Wine C drive. Wisp detected the new installed EXE, preserved original installer metadata, and the linked EXE ran again after explicit selection. This is a real dynamic download/child-process test, not a guarantee that third-party public HTTPS installers or proprietary software work. No external download or existing user app modification was performed.

## 5.5 로컬 실행

- Linux 실행 파일, AppImage, 실행 가능한 Java JAR, Python 스크립트를 파일 등록으로 추가합니다. 확장자가 없는 Linux 실행 파일은 파일 선택기의 전체 파일 항목에서 선택하세요.
- Flatpak 버튼에서 이미 설치된 앱을 등록합니다. 앱 설정에서 실행 인자를 지정할 수 있습니다. FUSE 문제가 있는 AppImage는 압축을 풀어 실행하는 옵션을 사용하세요.
- 실행 로그와 종료 코드는 기존 라이브러리에 기록됩니다.

## 5.5.3 stability
- Keep the installed 5.5.2 game/graphics profiles and native Linux, AppImage, Java, Python and Flatpak integration.
- Single instance per data library prevents two GUI processes overwriting each other's registered apps or histories. Duplicate or malformed record IDs are rejected without rewriting the original file.
- Flatpak app IDs are not misreported as missing filesystem paths; installation status is checked at launch.
- The installer remains busy through the bounded post-install scan; one completion event delivers the same job's candidates, preventing a stale scan from a previous run.
- No new compatibility guarantees for proprietary programs. Existing user data remains untouched by the upgrade.

### 5.5.3 verification
57 automated tests pass on Linux Mint; GUI smoke and visible controls at 850x580 / 1040x650 pass, advanced menu and Flatpak ID row checked. A harmless Python fixture ran via the GUI with exit/history/log recorded. The same GUI ran the self-authored Wine URLMon localhost HTTP fixture, downloaded and launched its child EXE, identified the installed candidate and reran after explicit linking. Proprietary applications and public downloads remain unverified; Wine and any third-party runtime are not bundled.

## 5.5.4 file registration
- Register up to 100 files in a batch, deduplicate paths, and display invalid files separately. Library is updated in one atomic write. Nothing runs until explicitly approved.
- When Wisp is not already open, supported EXE/MSI/DEB/AppImage files can be selected using the file manager’s Open With Wisp option (application association availability depends on the desktop). Wisp does not change default handlers. If Wisp is already open, use its multi-file registration button.
- Terminal: `wisp5 --import-only -- "/path/with spaces/app.exe"` (or `wisp-launcher` for DEB install) registers without starting GUI; returns JSON counts and nonzero status on partial failure. APK remains rejected.

### 5.5.4 verification
60 automated tests pass. The CLI and actual GUI batch registration tests selected a harmless script, a duplicate and an invalid file, confirming accurate counts, one record and no execution. GUI smoke and visible controls at both sizes pass. No default application associations were explicitly changed.

## 5.5.5 Engine comparison (Wisp compatibility layer)
- Discover installed, paired wine/wineserver builds and external launchers. Under Advanced → Other engine test, create a new app entry with a separate empty prefix, keeping the original entry, Wine registry and app files unchanged. No program is executed during registration. Use the original installer for an already-installed app rather than accidentally reusing the existing installation. Initialized prefixes cannot be switched in-place in app settings.
- The Bottles option appears only if Bottles is installed; link an EXE to an existing user-selected Bottle using the documented bottles-cli run -b NAME -e PATH command. No Bottle is created or altered during registration. Flatpak file visibility and Bottle configuration can prevent launch; no permission override. Existing named-program connections still use -p. https://docs.usebottles.com/advanced/cli
- Steam remains a separate Proton-managed backend. UMU presence is reported only; direct UMU execution is not yet supported and Proton binaries are not mixed with Wine. https://github.com/ValveSoftware/Proton
- These are integrations and a Wisp-side compatibility decision layer, not a reimplementation of the Windows ABI. Compatibility with arbitrary commercial apps is not guaranteed.

### 5.5.5 verification
62 automated tests pass. Actual GUI engine comparison created a fresh RAM prefix and ran the self-built minimal x64 PE with Wine 12.0-rc2 and the installed Lutris GE Wine 8.0 staging build (GE-Proton8-26), both exit 0, original record/prefix unchanged. Fixed a missing-prefix-directory startup failure on Wine 12. System Wine 9.0 localhost HTTP installer/child/discovery/relaunch regression, UI smoke, local app and batch tests passed. Bottles executable dispatch was command-tested only because Bottles was not installed on this device. No proprietary application compatibility promise.


## 5.5.6 Wisp 자체 PE 호환성 분석
- 고급 작업 → 호환성 검사에서 실행하지 않고 EXE 구조를 읽습니다. 일반/지연 로딩 DLL, PE32/PE32+, CPU 아키텍처, 서브시스템, 헤더 버전, CLR 헤더, VC++/Direct3D/네트워크 및 드라이버 단서를 표시합니다. 긴 결과는 스크롤하여 읽을 수 있습니다.
- 터미널에서도 `wisp5 --inspect -- "/path/app.exe"` (DEB 설치본은 `wisp-launcher`)로 JSON 보고서를 얻습니다. 등록·실행·다운로드하지 않습니다. 손상된 헤더는 실패, 일부 데이터만 읽을 수 있으면 partial로 표시합니다.
- Microsoft PE/COFF 명세: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- 실행 전 확인을 돕는 Wisp 자체 모듈이며 Win32 ABI, DLL 로더, EXE→ELF 변환기 또는 악성코드 검사기가 아닙니다. 헤더상의 버전은 실제 요구 OS를 보장하지 않으며 임포트는 DLL 누락을 증명하지 않습니다. 동적 DLL 로딩·설치기 페이로드·실제 API 지원은 실행 검증이 필요합니다. 공급사 프로그램을 자동 다운로드하거나 권한/보안 설정을 변경하지 않습니다.

### 5.5.6 verification
72 automated tests passed, including synthetic 32/64-bit PE, CLR, ordinary and legacy delayed imports, corrupt/truncated headers, bounded random corruption, special-file rejection, and CLI no-registration checks. Read-only inspection of installed Wine x86/x64 cmd and x64 notepad validated real PE headers/import tables. GUI smoke, window bounds, local Python launch and batch registration, and the actual scrollable PE report dialog passed. No changes to Wine execution paths or new proprietary app compatibility claims.


## 5.5.7 결과 기반 호환 엔진 선택
- 고급 작업 → 다른 엔진으로 시험: 자체 PE 검사와 최근 로그에 나타난 의존성을 확인하고, 같은 파일 경로/크기/수정 시간 및 실행 설정의 실제 기록을 표시합니다. 최근 동일 설정의 종료 코드 0 기록을 우선 표시하며 미검증/실패와 구분합니다. 종료 0은 실제 설치 완료나 정상 기능의 보장이 아닙니다. 파일 메타데이터는 해시 또는 바이너리 자체/엔진 버전의 동일성을 인증하지 않습니다.
- 같은 설정의 별도 시험 앱이 있으면 다시 만들지 않고 기존 항목을 선택합니다. 실행은 별도의 사용자 승인 필요. 엔진 변경은 기존 prefix에 적용하지 않습니다.
- 재시도도 원래 라이브러리 항목에 실행 횟수를 기록하고, 실행 시점과 종료 시점의 파일 메타데이터가 같을 때만 실제 종료 결과를 저장합니다. 취소된 실행은 추천 기록으로 사용하지 않습니다. 이전 버전에서 생성된 종료 코드는 새 근거 기록으로 소급 추정하지 않습니다.
- 최신 로그 경계에 로컬/DEB 작업을 포함하여 오래된 Wine 로그가 새 작업의 오류인 것처럼 표시되는 문제를 수정했습니다. 실제 EXE 헤더의 아키텍처를 사용하여 32비트 전용 환경에서 64비트 EXE 실행을 차단합니다. Wine API/엔진 불일치 오류가 있으면 스마트 복구에서 다른 엔진 검토를 열 수 있습니다.
- 80개 자동 테스트, GUI 화면/파일 배치/PE 검사/로컬 실행, Wine 12 RC2 및 GE Wine 8.0 별도 RAM prefix 테스트 통과. GE 테스트에서 종료 0 기록과 기존 시험 환경 재선택을 실제 GUI로 확인했습니다. Wine 9 URLMon localhost 다운로드/자식 EXE/자동 설치 후보 검색/재실행 회귀 테스트 통과. 기존 prefix와 사용자 자료를 변경하지 않았습니다. 일반 상용 프로그램 호환 보장은 아닙니다.


## 5.5.8 동적 웹 설치 결과 및 네트워크 진단
- PE 자체 분석 결과가 Windows 콘솔 프로그램인 EXE 설치기에는 `wine start /b /wait /unix`를 사용해 별도 콘솔에서 사라지던 출력도 로그에 포착합니다. GUI 설치기는 기존 /wait /unix로 유지합니다. Wine start 소스의 /b 옵션 참고: https://github.com/wine-mirror/wine/blob/master/programs/start/start.c
- 설치기 종료 코드, 동일 prefix의 하위 작업 종료 확인, 설치 EXE 후보 수/검색 완료 여부를 분리 저장합니다. 하위 작업 종료나 EXE 변경 여부가 확인되지 않은 종료 0을 성공으로 간주하지 않습니다. 호환성 검사에서도 마지막 설치 관찰 결과를 볼 수 있습니다.
- 명시적 HTTP 401/403/407(권한), 404/410(원본), 408/429/5xx(서버), WinHTTP TLS 채널/인증서 오류를 구분합니다. TLS 채널 오류 시 다른 엔진을 검토할 수 있고 인증서 검증을 끄지 않습니다. https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages
- 88개 테스트 통과. 실제 WinHTTP 로컬 HTTP 요청과 URLMon을 통한 EXE 다운로드/자식 실행/설치 후보/재실행, Wine 환경 백업/복구, GUI 화면과 PE 검사, 로컬 실행 및 배치 파일 등록 회귀 테스트 통과.
- 별도 RAM 환경의 자체 제작 TLS 1.2 WinHTTP 요청 시험에서 Wine 9와 Wine 12 RC2 모두 보안 채널 오류 12157을 실제 포착했습니다. 루프백 서버는 GET을 받지 않았습니다. 시험 전용 CA를 그 RAM prefix에 등록한 뒤에도 HTTPS 성공은 확인되지 않았습니다. 사용자/호스트 인증서 저장소나 TLS 정책은 변경하지 않았습니다. HTTPS 일반 호환은 아직 미검증이며 해당 오류를 안전하게 진단할 수 있다는 결과입니다. `qa_https.py`는 외부 인터넷에 접속하지 않습니다.


## 5.5.9 디자인 업데이트
- 사용자 요청에 따라 호환 실행 엔진과 설치 로직은 그대로 유지하며 창 디자인만 개선했습니다. 단순한 상단 내비게이션, 새 로고 배지, 깔끔한 앱 카드와 빠른 작업, 검색과 상태 표시, 메뉴와 색상을 정돈했습니다.
- EXE 파일 등록 및 EXE 바로 실행의 파일 선택기는 매번 Windows EXE 필터로 열립니다. 대소문자 혼합 확장자도 표시됩니다. MSI, DEB, AppImage, 스크립트/Java 및 모든 파일은 필터에서 직접 고를 수 있습니다. 파일 선택 자체는 기존과 같이 실행이 아닙니다.
- 88개 자동 테스트 및 850×580/1040×650 GUI 확인. 실제 파일 선택 창에서 EXE만 표시, MSI 필터 전환, 다음 창에서 EXE 기본값 복원 확인. 내비게이션 각 탭, PE 보고서, 로컬 실행과 배치 등록 회귀 테스트 통과. Wine 실행 및 HTTPS 호환성 자체에는 변경이 없습니다.


## 5.5.10 라이브러리 관리
- 사용자 요청에 따라 이번 업데이트는 EXE 호환/변환 엔진이 아니라 앱 관리 기능을 개선합니다. Windows, Linux/로컬, 외부 런처, 파일 없음 필터와 즐겨찾기 우선/이름/최근 실행/실행 횟수 정렬을 추가했습니다. 이름·파일·형식·러너 등 여러 검색어로 찾고 초기화할 수 있습니다.
- Ctrl+O 파일 등록, Ctrl+F 앱 검색, 목록의 Enter로 실행 확인, 앱 행 우클릭 메뉴로 설정·로그·파일 위치·복구 등에 접근합니다. 실제 행에서만 더블클릭 실행을 요청하며 빈 공간/헤더를 클릭해 이전 앱이 실행되는 문제를 막습니다. 기존의 실행 전 승인 절차 유지.
- 93개 단위 테스트 및 두 창 크기 GUI, 새 라이브러리 기능·실제 파일 선택기·로컬 실행·배치 등록 테스트 통과. 엔진 및 기존 등록 데이터는 변경하지 않았습니다.


## 5.6.0 경량 런처와 자원 관리
- 상단 RAM 여유 배지와 시스템/엔진 탭에 가용 RAM(MemAvailable), 총 RAM, 스왑 사용량, Wisp 자체 RSS 및 디스크 여유를 표시합니다. Wisp가 열린 동안 12초마다 읽기 전용으로 확인합니다. 일반적인 8 GiB PC에서 가용 RAM이 약 0.8 GiB 이하로 두 번 연속 관측되거나 매우 부족한 경우 알림을 표시합니다. 정상으로 회복될 때까지 반복 알림을 억제하고 실행 승인 창에도 부족 경고를 추가했습니다. 지원되는 데스크톱에서는 notify-send로 알립니다. 백그라운드 상주 서비스나 다른 앱을 강제 종료하지 않습니다.
- 시스템/엔진 → Wisp RAM 정리. 화면에 보이지 않는 로그 뷰 캐시, 닫힌 메뉴 자원, 사용되지 않는 Python 객체만 정리합니다. 낮은 가용 RAM에서 자동으로 최대 2분에 한 번 시도합니다. 로그 파일과 실행 데이터, 운영체제 캐시, 스왑·시스템 설정은 그대로 유지합니다. Python GC/할당자 특성상 RSS가 줄지 않을 수도 있습니다. 전체 시스템 RAM을 강제로 비우는 기능은 아닙니다.
- 라이브러리 → 정리: 사라진 파일의 등록 항목을 선택하고 확인하여 목록에서만 제거합니다. 직전 라이브러리는 자동 백업되며 Wine prefix·사용자 EXE·설치 프로그램·다른 앱은 삭제하지 않습니다. 실행 중인 항목과 다시 발견된 파일은 제외합니다.
- 시작 시 부담이 큰 Wine/GPU/외부 런처 진단을 자동 호출하지 않고 시스템 탭을 처음 열 때만 검사합니다. 중복 검사를 방지합니다. 변경되지 않은 목록의 행을 삭제·삽입하지 않고 필요한 부분만 갱신하며, 유휴 이벤트 확인 주기를 늘렸습니다.
- 100개 자동 테스트, 850×580/1040×650 GUI, 실제 파일 선택/정렬/메뉴/PE 검사/로컬 실행/다중 등록/Wine 9 HTTP 동적 설치 회귀 확인. 낮은 RAM 상태는 모의 샘플로 검증했고 사용자의 실제 메모리에 인위적인 부하를 주지 않았습니다. 실제 간단한 빈 시험 라이브러리 창의 Wisp RSS는 46.9 MiB였고, 같은 500개 합성 레코드에서 변경 없는 목록 갱신 중앙값 67.6→49.5 ms (약 27% 단축)를 관측했습니다. 측정 환경/앱 수에 따라 달라집니다. 기존 호환 엔진, 사용자 파일과 라이브러리 유지.


## 5.6.1 Wisp 실행 엔진 선택 시스템
- 앱 카드에서 Wisp가 선택한 실제 Wine 엔진을 바로 확인하고, 빠른 작업 → 실행 엔진 선택에서 현재/설치된 엔진, 같은 설정의 과거 종료 기록, PE 및 로그 분석 단서를 비교합니다. 첫 실행 전의 prefix 없는 앱만 같은 등록 항목의 엔진을 바로 바꿀 수 있습니다. 기존/부분 생성/레거시 환경은 건드리지 않고 별도 시험 앱을 사용하며 이미 등록된 같은 환경은 재사용합니다. 선택 후 실행도 기존의 명시적 실행 승인 후에만 진행됩니다.
- 설치된 Bottles가 있는 경우 기존 Bottle 목록을 Bottles 공식 JSON CLI로 요청하여 직접 선택합니다. 별도 앱 연결을 등록하고, 선택한 기존 Bottle 내부의 실행은 Bottles가 관리합니다. 실행 인자가 있는 EXE는 설치된 CLI 도움말을 검증해 지원되는 인자 방식을 사용하며 알 수 없는 버전에서는 조용히 인자를 버리지 않습니다. Bottles 미설치 시 명확히 표시하고 자동 다운로드·환경 생성은 하지 않습니다. https://docs.usebottles.com/advanced/cli
- Steam은 자체 설정된 게임/Proton, Lutris는 설치된 게임을 별도 외부 연결로 유지합니다. 임의 Proton 실행 파일이나 서로 다른 Wine의 wineserver/prefix를 혼합하지 않습니다. 자체 PE 분석 및 실행 엔진 선택 계층이며 완전한 Windows API 구현체나 임의 EXE 변환기는 아닙니다.
- 107개 자동 테스트, 파일 선택/라이브러리/자원 관리/PE 검사/로컬 실행 GUI 회귀 통과. 실제 Wine 12 RC2로 첫 실행 전의 같은 앱 ID에 엔진을 적용해 자체 x64 EXE 종료 0 확인. GE Wine 8.0 staging에서 독립 시험 환경 실행과 기존 환경 재사용 회귀 통과. Bottles는 해당 컴퓨터에 설치되어 있지 않아 목록·명령·GUI 선택을 모의 검사했으며 실제 Bottles 실행은 미검증입니다. 기존 5.6.0 메모리 관리와 디자인 유지.


## 5.6.2 자체 Windows API 정적 비교
- 자체 PE 분석에서 요청 DLL의 일반/지연 함수 이름과 ordinal을 읽습니다. 실행 파일을 로드하거나 실행하지 않습니다. PE32·PE32+와 오래된 VA 방식 지연 테이블을 제한적으로 처리하며 손상·bound 테이블·읽기 한계는 부분 분석으로 표시합니다.
- 고급 작업 → 호환성 검사 → 설치된 Wine API 함수 비교 또는 빠른 작업 → 실행 엔진 선택 → API 함수 비교. 선택된 EXE가 요청하는 함수가 실제로 설치된 각 Wine 빌드의 해당 아키텍처 DLL export에 선언되어 있는지 표시합니다. 함수 이름은 대소문자를 구분하고 ordinal 및 전달 export를 구별합니다. 앱 자체 DLL·API set·찾지 못한 DLL·부분 파싱은 미확인으로 표시합니다. 선언되어 있더라도 스텁 또는 전달 함수일 수 있고 실제 동작을 증명하지 않습니다. 미선언도 네이티브 DLL이나 override 때문에 실패를 단정할 수 없습니다. 최대 2048 import 함수, 엔진당 16 DLL과 최대 6개 엔진을 제한하여 읽습니다.
- 개발자 CLI: `wisp5 --compare-engines -- "/path/app.exe"` (DEB: `wisp-launcher`). 기존 `--inspect`에도 함수 정보를 추가했습니다. 인터넷 다운로드, prefix 생성/변경, 사용자 EXE 실행, 라이브러리 등록은 하지 않습니다.
- Microsoft PE/COFF 명세: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- 115개 자동 테스트 및 실제 스크롤 GUI/엔진 선택 창, 자원 관리, 라이브러리, PE 검사, 화면 크기 회귀 검증. 실제 설치된 3개 Wine DLL에서 ExitProcess 선언 확인. 자체 제작 PE 요청 CopyFile2는 시스템 Wine 9의 kernel32에 선언되어 있지 않았고 Wine 12 RC2에는 선언 확인 (실제 API 기능 검증은 아님). 해당 비교 PE는 실행하지 않았습니다. 별도의 자체 제작 실행 시험에서 Wine 12 엔진 선택/실행도 정상 확인. 기존 런처 기능과 사용자 데이터 유지.


## 5.6.3 이미 열린 창으로 파일 등록 전달
- 파일 관리자의 'Wisp로 열기' 또는 `wisp5 -- "/path/app.exe"`를 실행하면 새 창 대신 기존 Wisp 창으로 파일 등록 요청을 전달합니다. 여러 파일, 중복, 잘못된 파일도 기존 등록 로직으로 처리합니다. 실행/설치는 별도의 명시적 승인 후에만 합니다. 인자 없는 Wisp 재실행은 기존 창을 표시합니다.
- `wisp5 --import-only -- "/path/app.exe"`도 기존 GUI가 열려 있으면 그 창에서 실제 등록 결과를 반환합니다. GUI가 꺼져 있으면 이전 방식대로 등록만 하고 종료합니다. 파일 선택 또는 편집 대화창이 열려 있으면 기존 작업을 보호하기 위해 요청을 거절합니다. 만료된 요청은 처리하지 않습니다.
- Linux 로컬 Unix 소켓, 동일 사용자 UID의 양방향 확인, JSON 전용, 최대 100개 절대 경로 및 메시지 크기/시간 제한, 단일 GUI 라이브러리 잠금. 네트워크 서비스, 백그라운드 상주 데몬, EXE 자동 실행, 원본 파일 변경 없음. 잠금 파일은 해당 사용자 소유의 쓰기 보호된 일반 파일만 허용합니다.
- 123개 자동 테스트 및 실제 두 GUI/CLI 프로세스 파일 관리자 방식 등록, 중복/잘못된 파일 결과, 추가 실행 요청 거부, 종료 후 소켓 및 잠금 해제 확인. 대화창 사용 및 만료 요청 보호, RAM·PE/API 비교·기존 검색/선택 GUI 회귀 테스트 통과.

## 5.6.4 Whisper: real Windows software compatibility QA
- Whisper is Wisp's independent, bounded PE compatibility analyzer. It is not a general native EXE-to-ELF transpiler or a replacement implementation of Win32. Installed Wine engines still execute Windows code.
- Read structured version resources and manifest descriptions (RT_VERSION / RT_MANIFEST), including NSIS hints. Auto mode recognizes official installers even without an "installer" filename. A manually selected normal/installer mode wins. Metadata is not a signature or safety certificate. No PE is executed by inspection.
- Installer discovery omits exact known Wine-created Internet Explorer, Windows Media Player and WordPad paths, not arbitrary third-party files with those names. Existing prefix and user data are preserved.
- Whisper compares identical sets of known API declarations (names and ordinals) for installed Wine engines. Only a strict declaration superset with no reverse loss becomes an inspection recommendation. Unknown or incomparable coverage is not scored; availability and a successful execution are separate claims. The user selects a runner and confirms launches.
- Show guidance when an installer auto-opens an application and waits for child processes; do not terminate those programs automatically. Audio endpoint and NTLM warnings are diagnosis only, not automatic runtime downloads or an assertion of system failure.
- Re-arm GUI job polling immediately (100 ms while jobs exist; idle 1100 ms; log refresh at most every 350 ms). Real quick local process notification benchmark (three runs each): previous median 969.6 ms, updated 148.2 ms, approximately 85% less UI completion latency. This does not accelerate Windows application computation.
- Verification: 131 unit/regression tests, real Tkinter GUI inspection, API comparison, local IPC, resource view and small-window workflows.
- Actual Windows vendor binaries tested on Linux Mint, system Wine 9, disposable bwrap RAM-backed prefixes with no access to the user's home. Internet blocked for offline cases; explicitly enabled for Firefox's official web installer. Removed only temporary test data, not the user's existing prefixes. Test applications are not included in Wisp packages.

| Windows test | Verified |
| --- | --- |
| [7-Zip 26.06 x64](https://www.7-zip.org/download.html) | Official installer automatically detected by Whisper; installed, linked, archive compressed and extracted, byte match; no Wine builtin candidates |
| [Notepad++ 8.9.9.1](https://github.com/notepad-plus-plus/notepad-plus-plus/releases/tag/v8.9.9.1) | Installer, editor opened text, edited and saved, exit 0 |
| [PuTTY 0.85 x64 portable](https://www.chiark.greenend.org.uk/~sgtatham/putty/releases/0.85.html) | Configuration opened and closed normally (no SSH connection) |
| [PuTTY 0.85 x64 MSI](https://www.chiark.greenend.org.uk/~sgtatham/putty/releases/0.85.html) | MSI installed, Plink version output verified (no SSH connection) |
| [SumatraPDF 3.6.1 x64](https://www.sumatrapdfreader.org/download-free-pdf-viewer) | Local generated PDF opened, normal exit |
| [Windows Python 3.14.11 x64](https://www.python.org/downloads/release/python-31411/) | Executed Python code, win32 / 64-bit, exact arithmetic result |
| [Teeworlds 0.7.5 x86](https://www.teeworlds.com/?page=downloads) | Actual Windows game graphics window, SDL/OpenGL initialization, exit 0. Offline; multiplayer and audio not verified. Sandbox log showed unavailable WASAPI output endpoint |
| [Firefox official web installer](https://support.mozilla.org/en-US/kb/how-install-firefox-windows) | Public internet download produced installed firefox.exe; additional program processes did not finish in the test window. Complete normal installation, browsing and rendering not verified. No security bypass |

The test matrix is representative, not a Windows compatibility percentage. Bottles was not installed or benchmarked. Kernel-driver, anti-cheat, arbitrary commercial software, and all gaming workloads are not guaranteed.

### Direct Wine vs Wisp, controlled local workload
Same official Windows Python 3.14.11 x64, same per-engine prefix and environment, same calculation, same idle GUI; initial prefix warmup excluded. Three interleaved direct and three GUI-driven launches per engine. Values are median milliseconds to an observed correct-result file and to completion; the older shared laptop has variable load, so this is not a universal speed ranking.

| Engine | Result file direct / Wisp (ms) | Completion direct / Wisp (ms) | CopyFile2 actual API probe |
| --- | --- | --- | --- |
| System Wine | 3676.3 / 3540.7 | 3715.4 / 4264.5 | Unavailable in runtime |
| wine-12.0-rc2-amd64-wow64 | 1840.3 / 1641.9 | 1868.8 / 1717.2 | Declared and copied exact bytes, HRESULT 0 |

The same Windows Python workload also executed successfully under the installed GE Wine 8 runner. The [CopyFile2 API](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-copyfile2) runtime probe was successful in Wine 12 RC2 and unavailable in system Wine 9; this verifies one actual functional difference, not broad compatibility. Wisp helps select the engine, not replace its execution speed. Bottles was not benchmarked.

## 5.6.5 Live output and repair beside Run
- A read-only live output pane is visible below the Run button on the library screen. The selected app's captured stdout/stderr refreshes at most every 350 ms with bounded log reads and no redraw when unchanged. App logs stay separate; a new run hides the previous run's output until new output arrives. The full log tab remains available.
- Show current execution, exit code, user stop, pre-launch failure, and specific detected warning/error clues. A successful exit with warnings is not treated as a failed execution. A red status means non-zero exit or launch preparation failure; amber indicates diagnostic clues, not proof of failure.
- The repair button enables only after a Windows application has stopped and the latest log yields recognized diagnostic evidence. Repair options use the existing confirmation flow, with optional one-time rerun. Unrecognized errors do not trigger arbitrary runtime downloads, system changes, or automatic retries. Graphics repair now regenerates the launch command using the chosen graphics configuration before a confirmed retry.
- The main app list remains large; compact settings/engine/stop/advanced actions and the full-log link stay available. Closing a job does not unexpectedly switch the library into the log tab.
- Verified: 131 unit tests, real Tk GUI live subprocess output before exit, selected-app isolation, exit code/error color, confirmed graphics settings repair and retry command, no stale run output, preflight error, 850x580 and 1040x650 bounds, local/IPC and resource regressions. In addition, the official Windows Python 3.14.11 x64 binary under system Wine in a disposable bwrap RAM prefix printed a marker which was visible in the inline GUI while still running, then returned win32/64-bit with exact sum 5050 and exit code 0. No user prefix or user files were modified during verification.

## 5.6.6 Whisper engine selection with evidence
- The engine chooser now asynchronously reads the original PE's requested API names/ordinals and the installed Wine builds' PE export declarations. It shows matching recorded exit results separately from declared, undeclared and unknown APIs. The GUI remains responsive; the detailed API dialog reuses the same bounded report instead of repeating the analysis.
- For engines checking an identical set of known functions, show a static inspection lead only when an alternative declares a strict superset compared with the currently selected engine. A matching observed failure suppresses the recommendation; a matching current-engine success stays a priority. Partial scans are labeled; no API declaration proves implementation, general compatibility or speed.
- No automatic engine change, launch, download, or prefix modification. User selection does not jump when recommendations arrive. Source modification after analysis prevents stale application; stale matching run records are not displayed as current evidence. Existing environments remain separate.
- Real GUI validation with installed system Wine 9, GE Wine and Wine 12 RC2: a harmless PE targeting ExitProcess and CopyFile2 shows one extra known declaration for Wine 12 vs system Wine. The current selection remains unchanged, cached report displays the difference, and explicit confirmation applies the engine without creating a prefix.
- End-to-end actual execution validation in a disposable RAM-backed bwrap test (offline, user home hidden): Whisper identified Wine 12, a test-confirmed selection applied it, then the safe Windows PE directly imported CopyFile2 and copied exact known bytes with exit 0. System Wine 9's unavailable CopyFile2 was previously independently verified with the actual Windows Python ctypes probe in 5.6.4. This is one runtime difference, not a general claim of compatibility or performance.
- 133 automated tests plus GUI actual API comparison, stale file protection, live log and repair regression, and existing library UI validation. Engine chooser reserves a fixed action row to retain visible buttons at its minimum size.

## 5.6.7 Whisper failed-run API evidence

For a matching failed run, the GUI separately compares named Wine unimplemented-function crash clues with installed engine exports. The original executable architecture is used; child process bitness, forwarders, overrides and runtime implementation remain unverified. The existing prefix is preserved, no engine is automatically changed, and the original EXE is never modified.

## 5.6.8 Installer recovery and read-only preview

While an installer is active, its installed EXE candidates may be inspected read-only. Linking and execution remain disabled until all tracked child work completes. If the installer exits nonzero but Wine child work completed and a complete baseline identifies new/changed valid EXEs, Wisp explicitly warns of the failed installation and offers opt-in candidate linking. This is not proof of successful installation.

## 5.6.9 Installed entry-point ranking

Read-only, bounded local Windows Start Menu shortcut LinkInfo parsing ranks already-discovered EXE candidates ahead of auxiliary programs. No shortcut invocation, argument extraction, path execution, UNC or other drive target handling. Never auto-selects or launches. The documented link format is MS-SHLLINK, LinkInfo and ShellLinkHeader.

Verified on the target Linux Mint notebook: publisher SHA-256 verified 7-Zip 26.06 x86 on system Wine 9 and Wine 12 RC2 (install, archive compression and byte-identical extraction), and WinSCP 6.7.2 x86 Inno Setup on Wine 9 (per-user installation and real FTP transfer from an isolated loopback test server, 260 bytes verified). Start Menu links prioritize 7zFM.exe and WinSCP.exe over auxiliary executables. Tests used disposable Wine prefixes, not the user's real data. External server compatibility, accounts, and all Windows programs are not claimed. Official sources: https://github.com/ip7z/7zip/releases/tag/26.06 and https://winscp.net/download/WinSCP-6.7.2-Setup.exe/download .

## 5.7.0 WinHTTP TLS diagnostics

Collect only WinHTTP warning messages (no verbose request traces). A generic 12157 can follow successful TLS negotiation but failed certificate validation; explicit Wine certificate validation codes take precedence in the diagnosis. No trust policy or certificate store is modified in normal Wisp operation.

Actual 5.7.0 Wine 9 test in an isolated RAM prefix: untrusted loopback TLS certificate rejected (Wine warning 12045), the test-only CA added with documented CryptoAPI rather than Wine's stub certutil, authenticated TLS 1.2 download verified byte-for-byte, wrong hostname rejected (12038). No host or normal Wisp prefix trust changes. A separate direct public HTTPS HEAD attempt did not complete successfully; general external HTTPS remains unverified.

## 5.7.1 Opt-in child-process lifetime tracking

In app settings, enable child tracking for a normal Windows launcher that exits before its child application. Wisp remains busy until the paired wineserver confirms the environment has ended; the displayed exit status belongs to the initial EXE only, not individual children. An explicit Stop confirmation applies to that same prefix, never other prefixes. Regular launches remain unchanged.

Actual isolated Wine 9 test: a launcher created a detached child then exited 0. Wisp remained busy, blocked duplicate launch, displayed child waiting, recorded separate confirmed completion when the child created its marker, and did not claim the child's exit code. Declining Stop left the job active; accepting stopped the same disposable prefix before the second marker and recorded cancellation.

## 5.7.2 Windows argument compatibility
In app settings, use "Windows 인자 형식" for Microsoft CRT-style argument text.
For example, `C:\Tools\file.txt "C:\My Files\한국어.txt"` preserves Windows backslashes
and spaces. Empty arguments, literal quotes, and escaped trailing backslashes
are handled; an unmatched quote is rejected before launch. Existing entries
keep their original POSIX argument interpretation unless explicitly switched.
Installer argument format is saved separately and restored on reconnect or
engine variant creation. Wine commands use a structured argument list, never
a shell script. This option is not cmd.exe or PowerShell command parsing.
The Bottle CLI receives the equivalent parsed arguments only where its help
confirms a supported option; actual Bottles execution remains unverified.

Reference: https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments
Verified in an isolated Wine 9 environment with Windows Python 3.14.11:
normal launch and installer-mode launch both received all seven expected
arguments exactly, including Korean text, an empty string, trailing backslash,
embedded quote, apostrophe, and literal shell metacharacters.

## 5.7.3 Shared Wine environment coordination
While Wisp tracks an active job, another record resolving to the same Wine
prefix is temporarily blocked from launching, changing settings or starting
repair. Directory aliases via symlinks are recognized; each dispatch retains
its resolved prefix identity. Other independent prefixes can run concurrently.
The UI shows the blocking app or a pending stop request. After an approved
same-prefix stop, a delayed wineserver stop command keeps the prefix reserved
until the command completes. No extra process is killed or Wine data removed
by this protection. It applies only to jobs tracked by this Wisp instance,
not separate Wine/Bottles sessions or detached children after normal mode
has returned. Use child tracking if the launcher's children must be tracked.
Before repair, close all other applications in that environment.

Verified with actual Tk GUI and controlled benign local processes:
shared alias blocked, repair not invoked, independent prefix concurrent,
unlock on completion, and delayed stop-command reservation. The delayed stop helper was simulated to avoid killing real Wine processes.
In a separate isolated Wine 9 test using a benign PE launcher and detached
child, an aliased record was blocked from launching and registry repair
while the child was active, re-enabled after the real child exited, and
explicitly approved scoped stop prevented the second child marker.
