"""Non-Windows app package inspection and bounded backend commands."""
from __future__ import annotations
import pathlib,re,shutil,subprocess
P=pathlib.Path
def deb_metadata(path):
    p=P(path).resolve()
    if p.suffix.lower()!=".deb" or not p.is_file():raise ValueError("DEB 파일을 찾을 수 없습니다.")
    if not shutil.which("dpkg-deb"):raise ValueError("dpkg-deb가 필요합니다.")
    with p.open("rb") as f:
        if f.read(8)!=b"!<arch>\n":raise ValueError("유효한 Debian 패키지 아카이브가 아닙니다.")
    r=subprocess.run(["dpkg-deb","--show","--showformat=${Package}\\n${Version}\\n${Architecture}\\n${Installed-Size}\\n",str(p)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=12)
    lines=r.stdout.splitlines()
    if r.returncode or len(lines)<3 or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*",lines[0]):raise ValueError("DEB 메타데이터 검사에 실패했습니다.")
    return {"package":lines[0],"version":lines[1],"arch":lines[2],"size_kib":int(lines[3]) if len(lines)>3 and lines[3].isdigit() else None}
def deb_compatible(meta):
    try:arch=subprocess.check_output(["dpkg","--print-architecture"],text=True,timeout=5).strip()
    except (OSError,subprocess.SubprocessError):arch=""
    try:foreign=subprocess.check_output(["dpkg","--print-foreign-architectures"],text=True,timeout=5).split()
    except (OSError,subprocess.SubprocessError):foreign=[]
    return meta["arch"] in ["all",arch]+foreign
def deb_status(meta):
    r=subprocess.run(["dpkg-query","-W","-f=${db:Status-Abbrev} ${Version}",meta["package"]],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=6)
    return r.stdout.strip() if r.returncode==0 else "미설치 / 확인 불가"
def deb_command(path):
    meta=deb_metadata(path)
    if not deb_compatible(meta):raise ValueError(f"현재 리눅스의 패키지 아키텍처와 맞지 않습니다: {meta['arch']}")
    if not shutil.which("xdg-open"):raise ValueError("리눅스 패키지 설치 관리자를 열 수 없습니다.")
    return ["xdg-open",str(P(path).resolve())]


LOCAL_KINDS = ("Linux", "AppImage", "Java JAR", "Python", "Flatpak")


def local_kind(path):
    path = P(path)
    if not path.is_file():
        return None
    with path.open("rb") as f:
        header = f.read(16)
    if header.startswith(b"\x7fELF"):
        return "AppImage" if header[8:10] == b"AI" else "Linux"
    if path.suffix.lower() == ".jar" and header.startswith(b"PK\x03\x04"):
        return "Java JAR"
    if path.suffix.lower() in (".py", ".pyw") and not header.startswith(b"MZ"):
        return "Python"
    if header.startswith(b"#!") and path.suffix.lower() not in (".exe", ".msi", ".deb"):
        return "Linux"
    return None


def local_tool(name):
    path = shutil.which(name)
    if not path:
        raise ValueError(f"설치된 실행 도구가 필요합니다: {name}")
    return path


def installed_flatpaks():
    result = subprocess.check_output(
        [local_tool("flatpak"), "list", "--app", "--columns=application,name"],
        text=True, timeout=8,
    )
    return {
        app_id: name or app_id
        for line in result.splitlines()
        for app_id, sep, name in [line.partition("\t")]
        if sep and re.fullmatch(r"[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*){2,}", app_id, re.ASCII)
    }


def local_command(app):
    import os
    import shlex

    kind = app["kind"]
    target = app["file"]
    args = shlex.split(app.get("args", ""))
    if kind == "Flatpak":
        if target not in installed_flatpaks():
            raise ValueError("설치된 Flatpak 앱을 찾을 수 없습니다.")
        return [local_tool("flatpak"), "run", target, *args]
    if not P(target).is_absolute() or local_kind(target) != kind:
        raise ValueError("등록한 파일의 위치나 형식이 바뀌었습니다.")
    if kind == "Java JAR":
        return [local_tool("java"), "-jar", target, *args]
    if kind == "Python":
        return [local_tool("python3"), target, *args]
    if not os.access(target, os.X_OK):
        raise ValueError("파일에 실행 권한이 필요합니다.")
    return [target, *args]
