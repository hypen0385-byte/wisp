"""Wisp 5 - local, standard-library core. Never runs imported files automatically."""
from __future__ import annotations
import json, os, pathlib, re, shlex, shutil, struct, subprocess, tempfile, time, uuid
P=pathlib.Path
VERSION="1.0.0-beta.2"
DATA=P(os.environ.get("WISP5_DATA",str(P.home()/".local/share/wisp5")))
LEGACY=P.home()/".local/share/wisp"
MIN_FREE=2*1024**3
RUNTIMES={"Visual C++ 2022":"vcrun2022","Visual C++ 2010":"vcrun2010","Visual C++ 2012":"vcrun2012","Visual C++ 2013":"vcrun2013","DirectX 9":"d3dx9","DirectX 11 compiler":"d3dcompiler_47",".NET 4.8":"dotnet48","Core fonts":"corefonts"}
def inspect_file(path):
    p=P(path)
    if not p.is_file(): raise ValueError("파일을 찾을 수 없습니다.")
    with p.open("rb") as f:
        beginning=f.read(64)
        if p.suffix.lower()==".msi":
            if not beginning.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
                raise ValueError("올바른 MSI 복합 문서 형식이 아닙니다.")
            return ("MSI installer","MSI (container)")
        if p.suffix.lower()!=".exe" or len(beginning)<64 or beginning[:2]!=b"MZ": raise ValueError("유효한 Windows EXE/MSI 파일이 아닙니다.")
        offset=struct.unpack_from("<I",beginning,60)[0]
        if offset<64 or offset+24>p.stat().st_size: raise ValueError("PE 헤더가 손상됐습니다.")
        f.seek(offset); header=f.read(24)
        if header[:4]!=b"PE\0\0": raise ValueError("PE 서명이 없습니다.")
        machine=struct.unpack_from("<H",header,4)[0]
        arch={0x14c:"x86 (32-bit)",0x8664:"x64 (64-bit)",0xaa64:"ARM64"}.get(machine,f"Unknown 0x{machine:04x}")
        return ("EXE",arch)
class LibraryBusyError(RuntimeError):
    """A second GUI cannot safely write the same app library."""

def acquire_library_lock(data=DATA):
    """Lock this library for the entire GUI lifetime; kernel releases on exit/crash."""
    import fcntl, stat
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    path=data/".wisp-instance.lock"
    fd=os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        lock_stat=os.fstat(fd)
        if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid!=os.geteuid() or lock_stat.st_nlink!=1 or lock_stat.st_mode&0o022:
            raise ValueError("라이브러리 잠금 파일 형식이 잘못됐습니다.")
        try:fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:raise LibraryBusyError("Wisp가 이미 실행 중입니다. 기존 창을 사용하세요.") from None
        return fd
    except BaseException:
        os.close(fd)
        raise

def read_json(p,default):
    if not p.exists():return default
    return json.loads(p.read_text(encoding="utf-8"))
def atomic_json(p,value):
    p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix=".wisp-")
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(value,f,ensure_ascii=False,indent=2);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def new_app(path,name=None):
    suffix=P(path).suffix.lower()
    if suffix==".apk":
        raise ValueError("이 버전은 Windows EXE/MSI와 Linux DEB에 집중합니다. APK는 지원하지 않습니다.")
    if suffix==".deb":
        import formats
        meta=formats.deb_metadata(path)
        return dict(id=uuid.uuid4().hex,name=name or P(path).stem,file=str(P(path).resolve()),kind="deb",arch=meta["arch"],package=meta["package"],meta=meta,args="",favorite=False,source="package",runs=0,last_run="",last_exit=None)
    import formats
    kind = formats.local_kind(path)
    if kind:
        return new_local(kind, str(P(path).absolute()), name or P(path).name)
    kind,arch=inspect_file(path)
    if arch.startswith(("ARM","Unknown")):raise ValueError("현재 이 컴퓨터에서는 이 PE 아키텍처를 지원하지 않습니다.")
    app=dict(id=uuid.uuid4().hex,name=name or P(path).stem,file=str(P(path).resolve()),kind=kind,arch=arch,args="",favorite=False,profile="자동",graphics="OpenGL / WineD3D",prefix="",runner="wine",source="new",last_run="",runs=0,last_exit=None)
    if profile_for(app) in PROFILES[2:4]:
        engine=P.home()/".local/share/wine/runners/wine-12.0-rc2-amd64-wow64/bin/wine"
        if str(engine) in installed_runners():
            app["runner"]=str(engine)
    return app

def new_local(kind, target, name):
    return dict(id=uuid.uuid4().hex, name=name, file=target, kind=kind,
                arch="Linux", args="", favorite=False, source="local",
                runs=0, last_run="", last_exit=None)


def prefix_for(app,data=DATA):
    p=app.get("prefix")
    if p:
        if app.get("source")!="legacy":raise ValueError("외부 prefix는 기존 Wisp 레코드에만 허용됩니다.")
        return P(p)
    uid=app["id"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}",uid):raise ValueError("잘못된 앱 ID")
    return data/"prefixes"/uid
def prefix_key(path):
    """Canonical Wine directory identity, including aliases through symlinks."""
    return str(P(path).resolve())

def shared_prefix_owner(path,active,uid):
    """Active keys are frozen at dispatch, not recomputed from mutable records."""
    key=prefix_key(path)
    return next((owner for owner,current in active.items() if owner!=uid and current==key),None)

def migrate_legacy(legacy=LEGACY):
    result=[]
    if not legacy.is_dir():return result
    for p in sorted(legacy.glob("*/app.json")):
        try:
            if p.is_symlink() or p.parent.is_symlink():continue
            old=read_json(p,{})
            if not isinstance(old,dict) or not isinstance(old.get("file"),str) or not isinstance(old.get("name"),str):continue
            source=p.parent/"prefix"
            if source.is_symlink():continue
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,60}",p.parent.name):continue
            f=P(old["file"])
            if f.suffix.lower()==".apk":continue
            try:kind,arch=inspect_file(f)
            except (ValueError,OSError):kind,arch="EXE","미확인"
            result.append(dict(id="legacy-"+p.parent.name,name=old["name"][:180],file=str(f),kind=kind,arch=arch,args=old.get("args","") if isinstance(old.get("args"),str) else "",favorite=bool(old.get("star")),graphics="Auto (Wine default)",prefix=str(source.resolve()),runner="wine",source="legacy",last_run="",runs=0,last_exit=None))
        except (OSError,ValueError,TypeError):continue
    return result
def load_apps(data=DATA):
    a=read_json(data/"library.json",[])
    valid=isinstance(a,list) and all(isinstance(x,dict) and
        all(isinstance(x.get(k),str) for k in ("id","name","file")) and
        re.fullmatch(r"[A-Za-z0-9_-]{1,80}",x["id"]) for x in a)
    if not valid or len({x["id"] for x in a})!=len(a):
        raise ValueError("Wisp 5 라이브러리 형식이 올바르지 않습니다. 파일을 보존합니다.")
    return a
def merge_legacy(apps,legacy):
    ids={x["id"] for x in apps}
    return apps+[x for x in legacy if x["id"] not in ids]
def visible_app(app):
    """Keep historical APK records in the DB without displaying or executing them."""
    file=app.get("file")
    return isinstance(file,str) and app.get("kind")!="apk" and not (app.get("kind")!="external" and P(file).suffix.lower()==".apk")

LIBRARY_SORTS=("즐겨찾기 우선","이름순","최근 실행순","실행 횟수순")
LIBRARY_KINDS=("모든 형식","Windows","Linux / 로컬","외부 런처","파일 없음")
def library_category(app):
    if app.get("kind")=="external":return "Windows" if app.get("bottles_target")=="file" else "외부 런처"
    if app.get("kind") in ("EXE","MSI installer"):return "Windows"
    return "Linux / 로컬"
def library_missing(app):
    return (app.get("kind") not in ("external","Flatpak") or app.get("bottles_target")=="file") and not P(app["file"]).is_file()
def library_rows(apps,search="",scope="전체",category="모든 형식",order="즐겨찾기 우선",running=()):
    """Filter and order existing records without altering them or launching apps."""
    running=set(running);terms=search.casefold().split()
    rows=[]
    for a in apps:
        if not visible_app(a):continue
        if scope=="즐겨찾기" and not a.get("favorite"):continue
        if scope=="실행 중" and a["id"] not in running:continue
        if category=="파일 없음":
            if not library_missing(a):continue
        elif category!="모든 형식" and category!=library_category(a):continue
        haystack=" ".join(str(a.get(k,"")) for k in ("name","file","kind","arch","backend","runner")).casefold()
        if not all(t in haystack for t in terms):continue
        rows.append(a)
    def name(a):return (a["name"].casefold(),a["id"])
    def runs(a):
        n=a.get("runs",0)
        return n if type(n) is int and n>=0 else 0
    if order=="최근 실행순":
        # The recorded timestamps are fixed ISO-like local time strings.
        rows.sort(key=name)
        rows.sort(key=lambda a: str(a.get("last_run","")) if re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d",str(a.get("last_run",""))) else "",reverse=True)
    elif order=="실행 횟수순":rows.sort(key=lambda a:(-runs(a),*name(a)))
    elif order=="이름순":rows.sort(key=name)
    else:rows.sort(key=lambda a:(not a.get("favorite"),*name(a)))
    return rows

MIB=1024**2
def _proc_kib(path):
    try:
        with P(path).open("r",encoding="ascii",errors="replace") as stream:
            text=stream.read(65536)
        return {k:int(n)*1024 for k,n in re.findall(r"^([A-Za-z_()]+):\s+(\d+)\s+kB\s*$",text,re.M)}
    except (OSError,ValueError):return {}
def resource_snapshot(data=DATA,meminfo="/proc/meminfo",status="/proc/self/status"):
    """Low-overhead, read-only Linux resource observations, in bytes."""
    mem=_proc_kib(meminfo);own=_proc_kib(status)
    total=mem.get("MemTotal")
    available=mem.get("MemAvailable")
    if not total or available is None or available>total:available=None
    disk=None
    try:
        parent=P(data)
        while not parent.exists() and parent.parent!=parent:parent=parent.parent
        disk=shutil.disk_usage(parent).free
    except OSError:pass
    return {"total":total,"available":available,"swap_total":mem.get("SwapTotal"),
            "swap_free":mem.get("SwapFree"),"self_rss":own.get("VmRSS"),"disk_free":disk}
def memory_pressure(sample):
    total,available=sample.get("total"),sample.get("available")
    if not total or available is None:return "unknown"
    low=min(total//2,max(256*MIB,min(1024*MIB,total//10)))
    critical=min(low//2,256*MIB)
    return "critical" if available<=critical else ("low" if available<=low else "normal")
class MemoryAlert:
    """Warn once per sustained low-memory episode, with recovery hysteresis."""
    def __init__(self):self.state="unknown";self.streak=0;self.notified=0
    def observe(self,sample):
        state=memory_pressure(sample)
        if state=="normal" and self.state in ("low","critical"):
            total=sample["total"];low=min(total//2,max(256*MIB,min(1024*MIB,total//10)))
            if sample["available"]<min(total,low+max(128*MIB,low//4)):state="low"
        if state=="unknown":return state,False
        if state=="normal":self.state=state;self.streak=0;self.notified=0;return state,False
        self.streak+=1;self.state=state
        rank=2 if state=="critical" else 1
        notify=(state=="critical" or self.streak>=2) and rank>self.notified
        if notify:self.notified=rank
        return state,notify
def cleanup_missing_records(apps,ids,running,data=DATA):
    """Only selected, still-missing registrations; no original/prefix deletion."""
    ids=set(ids);running=set(running)
    removed=[a for a in apps if a["id"] in ids and a["id"] not in running and visible_app(a) and library_missing(a)]
    if not removed:return apps,[],None
    remove_ids={a["id"] for a in removed}
    updated=[a for a in apps if a["id"] not in remove_ids]
    backup=P(data)/"library-backups"/("cleanup-"+time.strftime("%Y%m%d-%H%M%S")+"-"+uuid.uuid4().hex[:8]+".json")
    atomic_json(backup,apps)
    atomic_json(P(data)/"library.json",updated)
    return updated,removed,backup

DESKTOP_SIZES=("끔","800x600","1024x768","1280x720","1366x768","1600x900","1920x1080")

def installed_runners():
    """Only discover actual installed Wine binaries with matching wineservers, no downloads."""
    result=["wine"] if shutil.which("wine") else []
    paths=(P("/opt"),P.home()/".local/share/lutris/runners/wine",P.home()/".local/share/wine/runners",P.home()/".local/share/bottles/runners",P.home()/".var/app/com.usebottles.bottles/data/bottles/runners")
    for base in paths:
        try:
            for folder in sorted(base.iterdir())[:100]:
                if base==P("/opt") and "wine" not in folder.name.lower():continue
                binary=folder/"bin/wine";server=folder/"bin/wineserver"
                if binary.is_file() and server.is_file() and os.access(binary,os.X_OK) and os.access(server,os.X_OK):
                    value=str(binary)
                    if value not in result:result.append(value)
        except OSError:pass
    return result or ["wine"]

def engine_label(value):
    return "System Wine" if value=="wine" else P(value).parent.parent.name

def engine_inventory():
    """Availability only, never installs or invokes Wine/Proton applications."""
    rows=[]
    for value in installed_runners():
        try:
            runner({"runner":value});wineserver_for({"runner":value})
        except (OSError,ValueError):continue
        rows.append({"kind":"wine","name":engine_label(value),"value":value})
    for backend in ("Bottles","Lutris","Steam"):
        try:external_base(backend)
        except (OSError,ValueError):continue
        rows.append({"kind":"external","name":backend,"value":backend})
    if shutil.which("umu-run"):
        rows.append({"kind":"info","name":"UMU/Proton 감지됨 (직접 실행 미지원)","value":"umu-run"})
    return rows

def engine_target(app,data=DATA):
    """The original installer or portable file to test in a different prefix."""
    original=P(app["file"]).resolve()
    inside=original.is_relative_to(prefix_for(app,data).resolve())
    if app.get("installer_file"):
        original=P(app["installer_file"]).resolve()
        if original.is_relative_to(prefix_for(app,data).resolve()):
            raise ValueError("기존 환경 밖의 원본 설치기를 먼저 선택하세요.")
        return str(original),app.get("installer_args",""),"installer"
    if inside:raise ValueError("기존 환경 안에 설치된 EXE입니다. 원본 설치기를 별도로 등록해서 새 엔진에서 설치하세요.")
    return str(original),app.get("args",""),app.get("mode","auto")

def split_windows_args(text):
    """MS CRT-style argument text (not an entire command line or cmd.exe script).
    Unclosed quotes are rejected to catch input mistakes before launch.
    """
    if not isinstance(text,str) or "\x00" in text:raise ValueError("잘못된 실행 인자")
    args=[];i=0;n=len(text)
    while i<n:
        while i<n and text[i] in " \t":i+=1
        if i==n:break
        arg=[];quoted=False
        while i<n and (quoted or text[i] not in " \t"):
            count=0
            while i<n and text[i]=="\\":count+=1;i+=1
            if i<n and text[i]=='"':
                arg.append("\\"*(count//2));i+=1
                if count%2:arg.append('"')
                elif quoted and i<n and text[i]=='"':arg.append('"');i+=1
                else:quoted=not quoted
            else:
                arg.append("\\"*count)
                if i<n and (quoted or text[i] not in " \t"):arg.append(text[i]);i+=1
        if quoted:raise ValueError("Windows 실행 인자의 큰따옴표를 닫아 주세요.")
        args.append("".join(arg))
    return args

def split_app_args(app):
    text=app.get("args","");style=app.get("args_style","posix")
    if not isinstance(text,str) or "\x00" in text:raise ValueError("잘못된 실행 인자")
    if style=="windows":return split_windows_args(text)
    if style!="posix":raise ValueError("지원되지 않는 실행 인자 형식")
    return shlex.split(text)

def target_args_style(app):
    return app.get("installer_args_style","posix") if app.get("installer_file") else app.get("args_style","posix")

def attempt_identity(app):
    """Cheap metadata identity: do not claim cryptographic equivalence."""
    try:
        p=P(app["file"]).resolve()
        if not p.is_file():return None
        st=p.stat()
        return {"file":str(p),"size":st.st_size,"mtime_ns":st.st_mtime_ns,
                "args":app.get("args",""),"mode":app.get("mode","auto"),
                **({"args_style":"windows"} if app.get("args_style")=="windows" else {}),
                "graphics":app.get("graphics","OpenGL / WineD3D"),
                "profile":profile_for(app),"desktop":app.get("desktop","끔"),
                "gamemode":app.get("gamemode",False),
                **({"wait_children":True} if app.get("wait_children") is True else {})}
    except (OSError,ValueError,KeyError):return None

def engine_choices(app,inventory,apps,data=DATA):
    """Rank by locally recorded matching outcomes; do not infer API coverage."""
    rows=[]
    try:
        path,args,mode=engine_target(app,data)
        target=dict(app,file=path,args=args,mode=mode,args_style=target_args_style(app))
        identity=attempt_identity(target)
    except (OSError,ValueError):
        path=None;identity=None
    for item in inventory:
        row={k:v for k,v in item.items() if k not in ("existing_id","evidence","rank")}
        value=row["value"]
        if row["kind"]!="wine":
            row.update(evidence="기존 런처 연결",rank=4);rows.append(row);continue
        candidates=[]
        if identity is not None:
            for a in apps:
                if a.get("id")==app.get("id") or a.get("kind") not in ("EXE","MSI installer") or a.get("runner","wine")!=value:continue
                if attempt_identity(a)==identity:candidates.append(a)
        # A matching result is a measured return code, not proof of successful installation.
        comparable=candidates+([app] if identity is not None and app.get("runner","wine")==value and attempt_identity(app)==identity else [])
        measured=[a for a in comparable if isinstance(a.get("last_attempt"),dict) and
                  a["last_attempt"].get("identity")==identity and
                  a["last_attempt"].get("runner")==value and
                  type(a["last_attempt"].get("exit")) is int]
        measured.sort(key=lambda a:str(a["last_attempt"].get("at","")),reverse=True)
        if measured:
            chosen=measured[0];rc=chosen["last_attempt"]["exit"]
            observation=chosen["last_attempt"].get("installer_result")
            if rc==0 and installer_mode(chosen) and (not isinstance(observation,dict) or observation.get("child_wait")!="confirmed" or not observation.get("candidate_count")):
                row.update(evidence="종료 0 · 설치 미확인",rank=1)
            elif rc==0 and job_kind(chosen)=="chain":
                state=chosen["last_attempt"].get("child_wait")
                row.update(evidence="종료 0 · 하위 종료 확인" if state=="confirmed" else "종료 0 · 하위 미확인",
                           rank=0 if state=="confirmed" else 1)
            else:
                row.update(evidence=("기록: 종료 0" if rc==0 else f"기록: 종료 {rc}"),rank=0 if rc==0 else 3)
            if chosen["id"]!=app.get("id"):row["existing_id"]=chosen["id"]
        elif candidates:
            row.update(existing_id=candidates[0]["id"],evidence="기존 시험 환경 · 결과 미확인",rank=1)
        else:
            row.update(evidence="현재 파일 미검증",rank=2)
        rows.append(row)
    return sorted(rows,key=lambda row:row["rank"])

def engine_pe_roots(engine,arch):
    """Known PE-library layouts, without loading or starting the runner."""
    folder={"x86":"i386-windows","x64":"x86_64-windows"}.get(arch)
    if not folder:return []
    if engine=="wine":
        host={"x86":"i386-linux-gnu","x64":"x86_64-linux-gnu"}[arch]
        return [P("/usr/lib")/host/"wine"/folder,P("/usr/lib/wine")/folder,P("/usr/lib64/wine")/folder]
    root=P(engine).parent.parent
    return [root/lib/"wine"/folder for lib in ("lib","lib64","lib32")]
def engine_dll(engine,arch,dll):
    if not re.fullmatch(r"[A-Za-z0-9_.+@-]{1,160}\.dll",dll,re.I):return None
    candidates=set()
    for root in engine_pe_roots(engine,arch):
        p=root/dll.casefold()
        try:
            if p.is_file():candidates.add(p.resolve())
        except OSError:continue
    return next(iter(candidates)) if len(candidates)==1 else None
def compare_engine_exports(path,report=None,engines=None):
    """Static Wine DLL export evidence, not a loader or proof of functional API support."""
    import pecheck
    report=report if report is not None else pecheck.analyze(path,include_symbols=True)
    arch=report.get("architecture")
    result={"architecture":arch,"pe_state":report["state"],"engines":[],
            "limitations":"Declarations only. Stubs, forwards, overrides, native DLLs, API sets, dynamic imports, installer payloads, and real compatibility are not resolved."}
    if arch not in ("x86","x64") or report["state"]=="invalid":return result
    grouped={}
    for entry in report.get("import_symbols",[]):
        name=entry["dll"];grouped.setdefault(name,set()).update(entry["symbols"])
    result["observed_symbols"]=sum(map(len,grouped.values()))
    result["partial_imports"]=report["state"]=="partial" or any(not x["complete"] for x in report.get("import_symbols",[]))
    # An app-local DLL can override the bundled Wine file. Do not infer a gap from it.
    local=set()
    try:
        with os.scandir(P(path).resolve().parent) as files:
            for i,item in enumerate(files):
                if i>=512:break
                if item.name.casefold() in grouped and item.is_file():local.add(item.name.casefold())
    except OSError:pass
    candidates=list(installed_runners() if engines is None else engines)[:6]
    for engine in candidates:
        row={"engine":engine,"name":engine_label(engine),"declared":0,"forwarded":0,"not_declared":0,"unknown":0,
             "not_declared_examples":[],"unknown_dlls":[],"dlls_checked":0,"known_symbols":{}}
        for j,(dll,symbols) in enumerate(sorted(grouped.items())):
            if not symbols:continue
            if j>=16 or dll in local or dll.startswith(("api-ms-","ext-ms-")):
                row["unknown"]+=len(symbols);row["unknown_dlls"].append(dll);continue
            module=engine_dll(engine,arch,dll)
            if not module:
                row["unknown"]+=len(symbols);row["unknown_dlls"].append(dll);continue
            exports=pecheck.analyze(module,include_exports=True)
            ex=exports.get("exports")
            if exports["architecture"]!=arch or exports["state"]=="invalid" or not ex or not exports["is_dll"]:
                row["unknown"]+=len(symbols);row["unknown_dlls"].append(dll);continue
            row["dlls_checked"]+=1
            names=set(ex["names"]);ords=set(ex["ordinals"]);fnames=set(ex["forwarded_names"]);fords=set(ex["forwarded_ordinals"])
            for sym in sorted(symbols,key=lambda x:(isinstance(x,int),str(x))):
                numeric=isinstance(sym,int);found=sym in (ords if numeric else names)
                key=dll+"!"+("ordinal:"+str(sym) if numeric else "name:"+sym)
                if found:
                    row["known_symbols"][key]=True
                    row["declared"]+=1
                    if sym in (fords if numeric else fnames):row["forwarded"]+=1
                elif ex["complete"] and exports["state"]=="parsed":
                    row["known_symbols"][key]=False
                    row["not_declared"]+=1
                    if len(row["not_declared_examples"])<36:row["not_declared_examples"].append(f"{dll}!"+("#"+str(sym) if numeric else sym))
                else:row["unknown"]+=1
        row["unknown_dlls"]=row["unknown_dlls"][:30]
        result["engines"].append(row)
    result["static_preferences"]=static_engine_preferences(result["engines"])
    return result

def runtime_api_errors(text):
    """Bounded Wine crash-line recognition; logs are clues, never trusted instructions."""
    pattern=r"(?im)^\s*(?:[0-9a-f]{4,8}:)?wine:\s*(?:Call from (?:0x)?[0-9a-f]+ to )?unimplemented function ([A-Za-z0-9_.+-]{1,100}\.dll)[.!]([A-Za-z_?@$][A-Za-z0-9_?@$]{0,159}|#[0-9]{1,5})(?:,|\s|$)"
    found=[]
    for match in re.finditer(pattern,str(text)[-100*1024:]):
        dll,sym=match.group(1).lower(),match.group(2)
        if sym.startswith("#"):
            sym=int(sym[1:])
            if not 0<sym<=65535:continue
        item={"dll":dll,"symbol":sym}
        if item not in found:found.append(item)
        if len(found)>=12:break
    return found

def matching_runtime_api(app):
    """Only a completed failed attempt of this exact file/settings/runner."""
    attempt=app.get("last_attempt")
    identity=attempt_identity(app)
    if (not isinstance(attempt,dict) or identity is None or attempt.get("identity")!=identity
        or attempt.get("runner")!=app.get("runner","wine") or type(attempt.get("exit")) is not int or not attempt["exit"]):
        return []
    # Revalidate persisted data; never use log-derived values as commands or paths.
    errors=attempt.get("api_errors")
    if not isinstance(errors,list):return []
    result=[]
    for item in errors[:12]:
        if not isinstance(item,dict):continue
        dll,sym=item.get("dll"),item.get("symbol")
        if not isinstance(dll,str) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,100}\.dll",dll,re.I):continue
        if not ((type(sym) is int and 0<sym<=65535) or (isinstance(sym,str) and re.fullmatch(r"[A-Za-z_?@$][A-Za-z0-9_?@$]{0,159}",sym))):continue
        record={"dll":dll.lower(),"symbol":sym}
        if record not in result:result.append(record)
    return result

def compare_runtime_api(path,report,errors,engines,current):
    """Compare APIs mentioned by a failed run separately from PE imports.
    Child process bitness and stubs cannot be established from the log.
    """
    if not errors or report.get("architecture") not in ("x86","x64"):return None
    grouped={}
    for row in errors:grouped.setdefault(row["dll"],[]).append(row["symbol"])
    observed=dict(report,import_symbols=[{"dll":dll,"symbols":symbols,"complete":True}
        for dll,symbols in grouped.items()])
    compared=compare_engine_exports(path,observed,engines)
    compared["errors"]=errors
    compared["current"]=current
    return compared

def runtime_api_leads(options,result):
    """Prefer actual matched successes; never recommend another observed failure."""
    if not result:return {}
    eligible={r["value"]:r for r in options if r.get("kind")=="wine"}
    current=next((r for r in result["engines"] if r["engine"]==result["current"]),None)
    if not current:return {}
    leads={}
    for row in result["engines"]:
        engine=row["engine"]
        if engine==result["current"] or engine not in eligible or eligible[engine].get("rank")==3:continue
        if not row["declared"]:continue
        improvement=sum(value and current["known_symbols"].get(key) is False for key,value in row["known_symbols"].items())
        # A declared stub can still fail: no claim of improvement unless current lacks the export.
        if improvement or (row["not_declared"]==0 and row["unknown"]==0 and eligible[engine].get("rank")==0):
            leads[engine]={"name":row["name"],"extra":improvement,"declared":row["declared"],"total":result["observed_symbols"],
                           "measured":eligible[engine].get("rank")==0}
    return leads

def static_engine_preferences(rows):
    """Only compare identical checked symbols; a strict declaration superset is an inspection lead."""
    preferences=[]
    for left in rows:
        a=left.get("known_symbols",{})
        if not a:continue
        for right in rows:
            if left["engine"]==right["engine"]:continue
            b=right.get("known_symbols",{})
            if set(a)!=set(b):continue
            improvements=sorted(k for k in a if a[k] and not b[k])
            regressions=[k for k in a if b[k] and not a[k]]
            if improvements and not regressions:
                preferences.append({"candidate":left["name"],"compared_with":right["name"],"candidate_engine":left["engine"],"compared_engine":right["engine"],
                                    "extra_declarations":len(improvements),"checked":len(a),
                                    "examples":improvements[:5]})
    return preferences

def engine_inspection_leads(current,options,result):
    """Static comparisons are informational; contrary matching runtime evidence wins."""
    by_engine={row["value"]:row for row in options if row.get("kind")=="wine"}
    current_ok=by_engine.get(current,{}).get("rank")==0
    leads={}
    for pref in result.get("static_preferences",[]):
        engine=pref.get("candidate_engine")
        if pref.get("compared_engine")!=current or engine not in by_engine:continue
        row=by_engine[engine]
        if row.get("rank")==3: # Same-file observed failure: never label it a candidate.
            continue
        leads[engine]={"name":row["name"],"extra":pref["extra_declarations"],"checked":pref["checked"],
                       "examples":list(pref.get("examples",[]))[:5],"current_ok":current_ok}
    return leads

def export_comparison_summary(result):
    lines=[f"아키텍처: {result['architecture'] or '?'}",f"읽은 요청 함수: {result.get('observed_symbols',0)}개"+(" (부분 분석)" if result.get("partial_imports") else "")]
    for row in result["engines"]:
        lines+=["",row["name"],f"  Wine DLL {row['dlls_checked']}개 · 선언 {row['declared']} · 미선언 {row['not_declared']} · 미확인 {row['unknown']}",
                f"  선언 중 전달(export forwarder): {row['forwarded']}"]
        if row["not_declared_examples"]:lines+=["  해당 Wine DLL에 선언되지 않은 요청:"]+["    "+x for x in row["not_declared_examples"][:15]]
        if row["unknown_dlls"]:lines+=["  비교하지 못한 DLL: "+", ".join(row["unknown_dlls"][:12])]
    for preference in result.get("static_preferences",[]):
        lines+=["",f"Whisper 우선 검토 후보: {preference['candidate']} (비교: {preference['compared_with']})",
                f"  동일 {preference['checked']}개 확인 함수 중 추가 선언 {preference['extra_declarations']}개, 반대 방향 손실 없음.",
                "  "+", ".join(preference["examples"])]
    runtime=result.get("runtime_api")
    if runtime:
        lines+=["","최근 동일 설정에서 실패한 실행 · Wine 로그에 나온 함수",
                "  "+", ".join(x["dll"]+"!"+str(x["symbol"]) for x in runtime["errors"])]
        for row in runtime["engines"]:
            lines.append(f"  {row['name']}: 선언 {row['declared']} / 미선언 {row['not_declared']} / 미확인 {row['unknown']}")
        lines+=["  원본 EXE 아키텍처 기준. 하위 프로세스의 아키텍처·DLL override·스텁은 미확인.",
                "  로그는 오류 단서이며 실제 구현/재실행 성공을 보장하지 않습니다."]
    lines+=["","함수 선언은 실제 구현의 증거가 아닙니다. 전달 DLL·스텁·네이티브 DLL/override·동적 요청·실제 실행은 별도 검증해야 합니다. 미선언 또한 실행 실패를 단정하지 않습니다."]
    return "\n".join(lines)

def engine_switchable(app,data=DATA):
    """Only a not-yet-used, non-legacy Wisp registration may change runner in place."""
    try:
        p=prefix_for(app,data)
        return (app.get("kind") in ("EXE","MSI installer") and app.get("source")!="legacy"
                and not app.get("prefix") and not app.get("installer_file")
                and app.get("runs",0)==0 and not p.exists() and not p.is_symlink())
    except (OSError,ValueError,KeyError):return False
def select_wine_engine(app,engine,data=DATA):
    """Return a new record configuration, no execution or prefix creation."""
    if not engine_switchable(app,data):
        raise ValueError("기존 또는 부분 생성된 환경은 변경하지 않습니다. 별도 시험 환경을 사용하세요.")
    if engine not in installed_runners():raise ValueError("실제로 설치된 Wine 엔진만 선택할 수 있습니다.")
    kind,arch=inspect_file(app["file"])
    if arch.startswith(("ARM","Unknown")):raise ValueError("지원되지 않는 PE 아키텍처")
    out=dict(app,runner=engine,kind=kind,arch=arch)
    runner(out);wineserver_for(out)
    return out

def engine_variant(app,engine,data=DATA):
    """Start a new isolated prefix, never convert/copy an existing prefix."""
    if app.get("kind") not in ("EXE","MSI installer"):
        raise ValueError("Windows EXE/MSI에만 새 엔진 환경을 만들 수 있습니다.")
    if engine not in installed_runners():
        raise ValueError("실제로 설치된 Wine 엔진을 선택하세요.")
    original,args,mode=engine_target(app,data)
    out=new_app(original,app["name"]+" · "+engine_label(engine))
    if out.get("kind") not in ("EXE","MSI installer"):raise ValueError("지원되지 않는 Windows 파일")
    out.update(source="variant",variant_of=app["id"],runner=engine,args=args,mode=mode,args_style=target_args_style(app),
               graphics=app.get("graphics","OpenGL / WineD3D"),profile=app.get("profile","기본"),
               desktop=app.get("desktop","끔"),gamemode=app.get("gamemode",False),wait_children=app.get("wait_children") is True)
    runner(out);wineserver_for(out);game_options(out);preflight(out,data)
    return out

def game_options(app):
    desktop=app.get("desktop","끔")
    if desktop not in DESKTOP_SIZES:raise ValueError("지원하지 않는 가상 화면 해상도")
    mode=app.get("gamemode",False)
    if not isinstance(mode,bool):raise ValueError("잘못된 GameMode 설정")
    return desktop,mode

def game_hints(app,imports=None):
    imports={x.casefold() for x in (pe_imports(app["file"]) if imports is None else imports)}
    messages=[]
    if imports & {"d3d8.dll","d3d9.dll","d3d10.dll","d3d11.dll","dxgi.dll","d3d10core.dll"}:
        messages.append("Direct3D 그래픽 사용 후보: 구형 GPU는 WineD3D(OpenGL) 우선.")
    if imports & {"d3d12.dll","d3d12core.dll"}:
        messages.append("Direct3D 12 사용 후보: 최신 Vulkan/VKD3D 지원이 필요할 수 있으며 이 PC에서 보장되지 않습니다.")
    if "vulkan-1.dll" in imports:messages.append("네이티브 Vulkan을 요구할 수 있습니다. GPU 드라이버 지원 확인 필요.")
    if "opengl32.dll" in imports:messages.append("OpenGL 사용 후보: 실제 지원 버전은 GPU/드라이버에 따라 다릅니다.")
    name=P(app.get("file","")).stem.lower()
    if "robloxplayer" in name or name=="roblox":
        messages.append("Roblox Player는 공식 Linux 미지원입니다. Wine 실행을 보장하지 않습니다. 공식 지원 OS를 사용하세요.")
    if game_options(app)[1] and not shutil.which("gamemoderun"):messages.append("GameMode 미설치: 이 옵션을 끄면 일반 실행할 수 있습니다.")
    return messages

def runner(app):
    # System Wine or an explicitly selected local executable. No shell.
    value=app.get("runner","wine")
    exe=shutil.which(value) if not os.path.isabs(value) else value
    if not exe or not os.path.isfile(exe) or not os.access(exe,os.X_OK):raise ValueError("Wine 실행 엔진을 찾지 못했습니다. 진단 탭을 확인하세요.")
    return exe
PROFILES=("자동","기본","게임 · 저사양","영상 편집 · GPU 가속 제한","소프트웨어 렌더링")
def profile_for(app):
    profile=app.get("profile","기본")
    if profile not in PROFILES or installer_mode(app) or not c_file_is_exe(app["file"]):
        return "기본"
    if profile!="자동":return profile
    path=P(app["file"])
    if path.stem.casefold()=="capcut":return PROFILES[3]
    if (path.stem.casefold() in ("neverball","neverputt") or
        (path.parent/"UnityPlayer.dll").is_file() or
        path.stem.casefold().endswith(("-win64-shipping","-win32-shipping"))):
        return PROFILES[2]
    return "기본"

def graphics_retry(app,text):
    if profile_for(app) not in PROFILES[2:4]:return False
    return bool(re.search(r"failed to (?:create|initialize) (?:a |the )?(?:d3d|opengl|direct3d|graphics)|err:(?:wgl|d3d|dxgi):|gpu process isn't usable",latest_log(text),re.I))

def env_for(app,data=DATA):
    env=os.environ.copy()
    env.pop("WINEARCH",None)
    # Do not inherit stale loader/server from a different Wine build.
    env.pop("WINELOADER",None);env.pop("WINESERVER",None)
    if app.get("runner","wine")!="wine":
        # Wine uses WINELOADER for newly created Windows processes.
        # Keep the chosen installed build paired with its own wineserver.
        env["WINELOADER"]=runner(app);env["WINESERVER"]=wineserver_for(app)
    else:
        server=shutil.which("wineserver")
        if server:env["WINESERVER"]=server
    env["WINEPREFIX"]=str(prefix_for(app,data).absolute())
    env["WINEDEBUG"]="fixme-all,warn+winhttp"  # certificate failure details, no verbose request traces
    env.pop("GAMEMODERUNEXEC",None)
    if app.get("graphics")=="OpenGL / WineD3D":
        env["WINEDLLOVERRIDES"]="d3d8,d3d9,d3d10,d3d10_1,d3d10core,d3d11,dxgi=b"
    elif app.get("graphics")=="Auto (Wine default)":
        env.pop("WINEDLLOVERRIDES",None)
    profile=profile_for(app)
    # i965 crashes during GStreamer probing on the local Ivy Bridge GPU.
    if profile in PROFILES[2:] or "lutris-GE-Proton8-26" in app.get("runner",""):
        try:
            if any(path.read_text().strip()=="0x0166" for path in P("/sys/class/drm").glob("card[0-9]/device/device")):
                env["LIBVA_DRIVER_NAME"]="disabled"
        except OSError:pass
    if profile==PROFILES[2]:
        env["vblank_mode"]="1"
        env["WINE_FULLSCREEN_FSR"]="1"
    if profile==PROFILES[3] or (profile==PROFILES[4] and P(app["file"]).stem.lower()=="capcut"):
        env.update(QSG_RHI_BACKEND="opengl",QT_OPENGL="software",QT_QUICK_BACKEND="software",
                   QTWEBENGINE_CHROMIUM_FLAGS="--disable-gpu --disable-accelerated-video-decode")
    if profile in PROFILES[3:] and P(app["file"]).stem.casefold()=="capcut":
        if env.get("LIBVA_DRIVER_NAME")=="disabled":
            lvp=P("/usr/share/vulkan/icd.d/lvp_icd.json")
            if lvp.is_file():env["VK_DRIVER_FILES"]=str(lvp)
            env.update(LP_NUM_THREADS="2",MALLOC_ARENA_MAX="2")
    if profile==PROFILES[4]:
        env["LIBGL_ALWAYS_SOFTWARE"]="1"
        env["WINEDLLOVERRIDES"]="d3d8,d3d9,d3d10,d3d10_1,d3d10core,d3d11,dxgi=b"
    return env
def launch_cmd(app,custom_file=None):
    p=P(custom_file or app["file"])
    kind,arch=inspect_file(p)
    if arch.startswith(("ARM","Unknown")):raise ValueError("지원되지 않는 CPU 아키텍처")
    args=split_app_args(app) if custom_file is None else []
    if custom_file is None and p.stem.casefold()=="capcut" and profile_for(app) in PROFILES[3:]:
        for flag in ("--disable-gpu","--disable-accelerated-video-decode","--disable-gpu-compositing"):
            if flag not in args:args.append(flag)
    return [runner(app)]+(["msiexec","/i",str(p)] if kind=="MSI installer" else [str(p)])+args
def preflight(app,data=DATA,min_free=MIN_FREE):
    prefix=prefix_for(app,data)
    arch=inspect_file(app["file"])[1] if P(app["file"]).is_file() else app.get("arch","")
    if arch.startswith(("ARM","Unknown")):raise ValueError("현재 Wine 환경에서 지원하지 않는 실행 파일 아키텍처")
    if (prefix/"system.reg").is_file() and arch.startswith("x64") and prefix_status(app,data)["arch"]=="win32":
        raise ValueError("64비트 EXE는 기존 32비트 전용 Wine 환경에서 실행할 수 없습니다. 원본 환경을 보존하고 새 환경을 사용하세요.")
    if not (prefix/"system.reg").is_file():
        parent=prefix
        while not parent.exists():parent=parent.parent
        free=shutil.disk_usage(parent).free
        if free<min_free:raise ValueError(f"새 Wine 환경은 최소 {min_free/1024**3:.0f} GiB 여유 공간을 요구합니다. 현재 {free/1024**3:.2f} GiB. 기존 환경은 유지됩니다.")
    return prefix
def diagnostics():
    d={}
    for n in ["wine","wineboot","wineserver","winetricks","vulkaninfo","flatpak","bottles-cli","lutris","steam","gamemoderun","glxinfo"]:
        d[n]=shutil.which(n) or "없음"
    d["free_gib"]=round(shutil.disk_usage(P.home()).free/1024**3,2)
    if shutil.which("wine"):
        try:d["wine_version"]=subprocess.run(["wine","--version"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=5).stdout.strip()
        except (OSError,subprocess.TimeoutExpired):d["wine_version"]="확인 실패"
    if shutil.which("vulkaninfo"):
        try:
            p=subprocess.run(["vulkaninfo","--summary"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=7)
            devices=re.findall(r"deviceName\s*=\s*(.*)",p.stdout)
            d["vulkan"]="; ".join(devices) if p.returncode==0 and devices else "장치 확인 실패"
            d["vulkan_hardware"]=bool(p.returncode==0 and any(not any(x in s.lower() for x in ("llvmpipe","lavapipe","software")) for s in devices))
        except (OSError,subprocess.TimeoutExpired):d["vulkan"]="확인 실패";d["vulkan_hardware"]=False
    d["installed_wine_runners"]=installed_runners()
    d["available_engines"]=[r["name"] for r in engine_inventory()]
    if shutil.which("glxinfo"):
        try:
            p=subprocess.run(["glxinfo","-B"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5)
            lines=[x.strip() for x in p.stdout.splitlines() if "OpenGL renderer string:" in x or "OpenGL version string:" in x or "OpenGL core profile version string:" in x or "direct rendering:" in x]
            d["opengl"]="; ".join(lines) if p.returncode==0 and lines else "확인 실패"
        except (OSError,subprocess.TimeoutExpired):d["opengl"]="확인 실패"
    return d
def diagnose_log(text):
    t=text.lower();out=[]
    if "msvproc.dll" in t and ("not found" in t or "failed" in t):
        out.append(("DXVA","Windows 영상 처리 모듈(msvproc.dll)을 불러오지 못했습니다. 영상 편집 설정으로 하드웨어 디코딩을 제한해 보세요."))
    unsupported=re.search(r"unimplemented function ([A-Za-z0-9_.@]+)",text,re.I)
    if unsupported:out.append(("Wine API","현재 Wine에서 구현되지 않은 함수 · "+unsupported[1]+" · 다른 엔진으로 확인하세요."))
    checks=[(("vcruntime140","msvcp140","vcruntime140_1"),"Visual C++ 2022","Visual C++ 런타임 누락 가능"),
            (("msvcr100","msvcp100"),"Visual C++ 2010","Visual C++ 2010 런타임 누락 가능"),
            (("msvcr110","msvcp110"),"Visual C++ 2012","Visual C++ 2012 런타임 누락 가능"),
            (("msvcr120","msvcp120"),"Visual C++ 2013","Visual C++ 2013 런타임 누락 가능"),
            (("d3dx9_","d3dx9.dll"),"DirectX 9","DirectX 9 DLL 누락 가능"),
            (("d3dcompiler_47",),"DirectX 11 compiler","D3D 컴파일러 DLL 누락 가능"),
            (("mscoree","clr runtime","dotnet"),".NET 4.8",".NET 구성 확인 필요")]
    for needles,verb,reason in checks:
        if any(n in t for n in needles):out.append((verb,reason))
    if any(n in t for n in ("vulkan","dxgi","dxvk","vkd3d","failed to create device")):out.append(("OpenGL / WineD3D","그래픽 API/드라이버 문제 가능. WineD3D로 다시 시도"))
    if any(n in t for n in ("wine32 is missing","could not load kernel32.dll","bad exe format","wrong architecture")):out.append(("Architecture","32/64비트 Wine 설치와 prefix 호환성 확인"))
    if any(n in t for n in ("no space left","disk full")):out.append(("Storage","저장 공간 확보 필요"))
    return out
def runtime_cmd(app,choice):
    if choice not in RUNTIMES:raise ValueError("지원하지 않는 런타임")
    if not shutil.which("winetricks"):raise ValueError("Winetricks 설치 필요")
    if app.get("runner","wine")!="wine":raise ValueError("런타임 설치는 검증된 시스템 Wine에서만 지원합니다.")
    return [shutil.which("winetricks"),RUNTIMES[choice]]
def tail(p,max_bytes=100_000):
    try:
        with P(p).open("rb") as f:
            f.seek(max(0,os.fstat(f.fileno()).st_size-max_bytes));return f.read().decode("utf-8","replace")
    except OSError:return ""
def log_path(app,data=DATA):
    uid=app["id"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}",uid):raise ValueError("잘못된 앱 ID")
    return data/"logs"/(uid+".log")

def external_base(backend):
    if backend=="Steam":
        if shutil.which("steam"):return [shutil.which("steam")]
        appid="com.valvesoftware.Steam"
    elif backend=="Lutris":
        if shutil.which("lutris"):return [shutil.which("lutris")]
        appid="net.lutris.Lutris"
    elif backend=="Bottles":
        if shutil.which("bottles-cli"):return [shutil.which("bottles-cli")]
        appid="com.usebottles.bottles"
    else:raise ValueError("지원하지 않는 외부 런처")
    if shutil.which("flatpak"):
        try:
            if subprocess.run(["flatpak","info",appid],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=4).returncode==0:
                return ["flatpak","run"]+(["--command=bottles-cli"] if backend=="Bottles" else [])+[appid]
        except (OSError,subprocess.TimeoutExpired):pass
    raise ValueError(f"{backend}가 설치되어 있지 않습니다.")
def new_external(name,backend,ref,bottle=""):
    if not name.strip() or not ref.strip():raise ValueError("이름과 프로그램 ID를 입력하세요.")
    if backend in ("Steam","Lutris") and not re.fullmatch(r"[1-9][0-9]{0,11}",ref):raise ValueError("숫자 게임 ID를 입력하세요.")
    if backend=="Bottles" and (not bottle.strip() or "\x00" in bottle+ref):raise ValueError("Bottle 이름과 프로그램 이름이 필요합니다.")
    if backend not in ("Steam","Lutris","Bottles"):raise ValueError("지원되지 않는 런처")
    return dict(id=uuid.uuid4().hex,name=name.strip(),file=ref,kind="external",arch=backend,backend=backend,bottle=bottle,source="external",favorite=False,args="",runs=0,last_run="",last_exit=None)
def parse_bottles_catalog(text):
    """Parse only structured local Bottles CLI listing output, never shell text."""
    if not isinstance(text,str) or len(text)>1024*1024:raise ValueError("Bottle 목록이 너무 큽니다.")
    try:raw=json.loads(text)
    except (ValueError,TypeError) as exc:raise ValueError("Bottles JSON 목록 형식을 확인할 수 없습니다.") from exc
    if isinstance(raw,dict) and "bottles" in raw:raw=raw["bottles"]
    if isinstance(raw,dict):
        # Version-dependent catalogue mapping: require each value to be an object.
        if any(not isinstance(v,dict) for v in raw.values()):raise ValueError("지원하지 않는 Bottle 목록 형식")
        names=list(raw)
    elif isinstance(raw,list):
        names=[x if isinstance(x,str) else x.get("Name",x.get("name")) if isinstance(x,dict) else None for x in raw]
    else:raise ValueError("지원하지 않는 Bottle 목록 형식")
    if len(names)>200:raise ValueError("Bottle 목록 제한 초과")
    if any(not isinstance(n,str) or not n.strip() or n.startswith("-") or len(n)>128 or any(ord(ch)<32 for ch in n) for n in names):raise ValueError("유효하지 않은 Bottle 이름")
    return sorted(set(names),key=str.casefold)
def bottles_catalog():
    """Explicit read-only CLI list; do not create a bottle or launch a program."""
    base=external_base("Bottles")
    try:q=subprocess.run(base+["--json","list","bottles"],capture_output=True,text=True,timeout=8)
    except (OSError,subprocess.TimeoutExpired) as exc:raise ValueError("Bottles 목록을 읽지 못했습니다.") from exc
    if q.returncode:raise ValueError("Bottles CLI 목록 조회가 실패했습니다. Bottles에서 기존 환경을 확인하세요.")
    return parse_bottles_catalog(q.stdout)
def bottles_file_args(base,text,style="posix"):
    args=split_app_args({"args":text,"args_style":style})
    if not args:return []
    # Older documented CLI has --args ARGS; newer CLI accepts positional args.
    try:q=subprocess.run(base+["run","--help"],capture_output=True,text=True,timeout=4)
    except (OSError,subprocess.TimeoutExpired) as exc:raise ValueError("Bottles 인자 지원을 확인하지 못했습니다.") from exc
    if q.returncode:raise ValueError("Bottles 인자 지원을 확인하지 못했습니다.")
    if re.search(r"--args(?:[ =]ARGS)\b",q.stdout,re.I):return ["--args="+shlex.join(args)]
    if re.search(r"\[args ?\.\.\.\]",q.stdout,re.I) or re.search(r"(?m)^\s+args\s+Arguments to pass",q.stdout,re.I):return ["--",*args]
    raise ValueError("현재 Bottles CLI 버전의 실행 인자 방식은 확인되지 않았습니다.")
def new_bottles_file(app,bottle,data=DATA):
    """Link an EXE to a user-selected existing Bottle; never create a Bottle."""
    external_base("Bottles")
    bottle=bottle.strip()
    if not bottle or bottle.startswith("-") or "\x00" in bottle:
        raise ValueError("기존 Bottle 이름을 확인하세요.")
    original,args,_=engine_target(app,data)
    path=P(original).resolve()
    if path.is_relative_to(prefix_for(app,data).resolve()):
        raise ValueError("기존 Wisp 환경 안의 파일 대신 원본 설치 EXE를 선택하세요.")
    kind,arch=inspect_file(path)
    if kind!="EXE" or arch.startswith(("ARM","Unknown")):
        raise ValueError("Bottles 파일 연결은 Windows EXE만 지원합니다.")
    linked=new_external(app["name"]+" · Bottles","Bottles",str(path),bottle)
    linked.update(bottles_target="file",variant_of=app["id"],args=args,args_style=target_args_style(app))
    return linked
def external_cmd(a):
    b=a["backend"];ref=a["file"];base=external_base(b)
    if b in ("Steam","Lutris"):
        if not re.fullmatch(r"[1-9][0-9]{0,11}",ref):raise ValueError("유효한 게임 ID가 필요합니다.")
        return base+(["-applaunch",ref] if b=="Steam" else ["lutris:rungameid/"+ref])
    if b=="Bottles" and a.get("bottle") and ref:
        bottle=a["bottle"]
        if not isinstance(bottle,str) or bottle.startswith("-") or "\x00" in bottle:
            raise ValueError("잘못된 Bottle 이름")
        if a.get("bottles_target")=="file":
            if not P(ref).is_absolute():raise ValueError("절대 파일 경로가 필요합니다.")
            kind,arch=inspect_file(ref)
            if kind!="EXE" or arch.startswith(("ARM","Unknown")):raise ValueError("지원되지 않는 Bottles 실행 파일")
            return base+["run","-b",bottle,"-e",ref]+bottles_file_args(base,a.get("args",""),a.get("args_style","posix"))
        if ref.startswith("-") or "\x00" in ref:raise ValueError("잘못된 프로그램 이름")
        return base+["run","-b",bottle,"-p",ref]
    raise ValueError("외부 프로그램 설정 오류")

def _program_roots(drive):
    """Only bounded ordinary locations inside this Wine C drive; never scan Z: or symlinks."""
    roots=[drive/x for x in ("Program Files","Program Files (x86)","ProgramData","Tools","tools","mingw64","msys64","Development")]
    users=drive/"users"
    if users.is_dir() and not users.is_symlink():
        try:
            for u in sorted(users.iterdir())[:32]:
                if u.is_dir() and not u.is_symlink():
                    for sub in ("Local","Roaming","LocalLow"):
                        parent=u/"AppData";base=parent/sub
                        if not parent.is_symlink() and not base.is_symlink():roots.append(base)
        except OSError:pass
    return roots

def installed_snapshot(app,data=DATA,limit=450,max_files=18000,seconds=2.0):
    """Return (path -> size/mtime fingerprint, complete). No file execution."""
    drive=prefix_for(app,data)/"drive_c"
    if drive.is_symlink():return {},False
    result={};seen=0;deadline=time.monotonic()+seconds
    builtin_paths={f"{base}/{relative}" for base in ("program files","program files (x86)")
                   for relative in ("internet explorer/iexplore.exe","windows media player/wmplayer.exe","windows nt/accessories/wordpad.exe")}
    excluded={"common files","installer","redist","redistributables","uninstall","cache","caches","temp","tmp","logs","crashpad","packages","windowsapps","node_modules","package cache"}
    for base in _program_roots(drive):
        if not base.is_dir() or base.is_symlink():continue
        for root,dirs,files in os.walk(base,followlinks=False):
            root=P(root)
            if time.monotonic()>deadline:return result,False
            dirs[:]=sorted(d for d in dirs if not (root/d).is_symlink() and d.casefold() not in excluded)
            if len(root.relative_to(base).parts)>7:dirs[:]=[];continue
            for name in sorted(files):
                seen+=1
                if seen>max_files or len(result)>=limit or time.monotonic()>deadline:return result,False
                p=root/name
                if p.relative_to(drive).as_posix().casefold() in builtin_paths:continue
                if p.is_symlink() or p.suffix.lower()!=".exe" or re.search(r"^(unins|uninstall|setup|install|update|crash|vcredist|dxsetup)",name,re.I):continue
                try:
                    kind,arch=inspect_file(p)
                    if not arch.startswith(("ARM","Unknown")):
                        st=p.stat();result[p]=(st.st_size,st.st_mtime_ns)
                except (ValueError,OSError):pass
    return result,True

def _sort_candidates(paths):
    # Main binaries first, standard tools/helpers later. No automatic winner.
    return sorted(paths,key=lambda p:(bool(re.search(r"(helper|service|daemon|agent|crash|report|uninst)",p.name,re.I)),p.name.casefold(),str(p).casefold()))

def shortcut_target(blob):
    """Limited MS-SHLLINK local LinkInfo reader. Never resolves or runs a shortcut."""
    if len(blob)<76 or len(blob)>128*1024:return None
    if blob[:20]!=bytes.fromhex("4c0000000114020000000000c000000000000046"):return None
    flags=struct.unpack_from("<I",blob,20)[0]
    if not flags&2:return None
    pos=76
    if flags&1:
        if pos+2>len(blob):return None
        pos+=2+struct.unpack_from("<H",blob,pos)[0]
    if pos+28>len(blob):return None
    size,header,info,volume,base,network,suffix=struct.unpack_from("<7I",blob,pos)
    if not 28<=header<=size<=len(blob)-pos or (header!=28 and header<36) or info!=1 or network:return None
    data=blob[pos:pos+size]
    def string(offset,wide=False):
        if not header<=offset<size:return None
        if wide:
            end=next((i for i in range(offset,size-1,2) if data[i:i+2]==b"\0\0"),-1)
            return data[offset:end].decode("utf-16-le") if end>=0 else None
        end=data.find(b"\0",offset)
        # Unknown Windows ANSI codepage: only trust ASCII fallback.
        return data[offset:end].decode("ascii") if end>=0 else None
    try:
        bwide,swide=struct.unpack_from("<II",data,28) if header>=36 else (0,0)
        first=string(bwide,True) if bwide else string(base)
        last=string(swide,True) if swide else string(suffix)
        if not first or last is None:return None
        if last and not first.casefold().endswith("\\"+last.casefold()):
            first=first.rstrip("\\")+"\\"+last.lstrip("\\")
        if not re.fullmatch(r"[Cc]:\\[^\x00-\x1f]+",first):return None
        parts=first[3:].split("\\")
        if any(not x or x in (".","..") or any(ch in x for ch in ':/*?"<>|') for x in parts):return None
        if not parts[-1].lower().endswith(".exe"):return None
        return tuple(x.casefold() for x in parts)
    except (UnicodeError,struct.error,ValueError):return None

def startup_shortcut_targets(app,data=DATA,seconds=.30):
    """Bounded scan of only ordinary Windows Start Menu folders in this prefix."""
    drive=prefix_for(app,data)/"drive_c";roots=[drive/"ProgramData/Microsoft/Windows/Start Menu/Programs"]
    users=drive/"users"
    try:
        if users.is_dir() and not users.is_symlink():
            for u in sorted(users.iterdir())[:32]:
                if u.is_dir() and not u.is_symlink():roots.append(u/"AppData/Roaming/Microsoft/Windows/Start Menu/Programs")
    except OSError:pass
    targets=set();deadline=time.monotonic()+seconds;seen=0
    if drive.is_symlink():return targets
    for base in roots:
        try:
            relative=base.relative_to(drive)
            if any(drive.joinpath(*relative.parts[:i]).is_symlink() for i in range(1,len(relative.parts)+1)):continue
            if not base.is_dir():continue
            for root,dirs,files in os.walk(base,followlinks=False):
                root=P(root);seen+=1
                if seen>500 or time.monotonic()>deadline:return targets
                dirs[:]=[d for d in dirs if not (root/d).is_symlink()]
                if len(root.relative_to(base).parts)>5:dirs[:]=[];continue
                for name in files:
                    seen+=1
                    if seen>500 or time.monotonic()>deadline:return targets
                    p=root/name
                    if not name.lower().endswith(".lnk") or p.is_symlink():continue
                    try:
                        if not p.is_file() or p.stat().st_size>128*1024:continue
                        with p.open("rb") as f:target=shortcut_target(f.read(128*1024+1))
                        if target:targets.add(target)
                    except OSError:continue
        except (OSError,ValueError):continue
    return targets

def rank_install_candidates(app,paths,data=DATA):
    """Prioritize known Start Menu EXE targets; all choices remain user-controlled."""
    ordered=_sort_candidates(paths)
    if len(ordered)<2:return ordered
    targets=startup_shortcut_targets(app,data)
    if not targets:return ordered
    drive=prefix_for(app,data)/"drive_c"
    def priority(path):
        try:return tuple(part.casefold() for part in path.relative_to(drive).parts) not in targets
        except ValueError:return True
    return sorted(ordered,key=priority)

def list_installed(app,data=DATA,limit=150,max_files=8000):
    found,_=installed_snapshot(app,data,limit=max(limit,450),max_files=max_files)
    return rank_install_candidates(app,found,data)[:limit]

def changed_installed(before,after):
    old,complete_before=before;new,complete_after=after
    if not complete_before:return _sort_candidates(new)[:150],False
    return _sort_candidates(p for p,stamp in new.items() if old.get(p)!=stamp)[:150],complete_after

def recovery_candidates(before,after,exit_code):
    """On a failed installer, show only observed changes from a complete baseline."""
    if exit_code and not before[1]:return [],False
    return changed_installed(before,after)

def link_installed(app,path,data=DATA,inside=True):
    """Connect an approved candidate to the original record and Wine prefix."""
    p=P(path)
    if inside:
        drive=prefix_for(app,data)/"drive_c"
        if drive.is_symlink() or p.is_symlink():raise ValueError("링크 파일은 설치 후보로 연결하지 않습니다.")
        try:relative=p.absolute().relative_to(drive.absolute())
        except ValueError:raise ValueError("선택된 Wine 환경 안의 프로그램이 아닙니다.")
        if any((drive.joinpath(*relative.parts[:i])).is_symlink() for i in range(1,len(relative.parts)+1)) or not p.resolve().is_relative_to(drive.resolve()):
            raise ValueError("Wine 환경 외부로 연결된 경로는 허용하지 않습니다.")
    kind,arch=inspect_file(p)
    if kind!="EXE" or arch.startswith(("ARM","Unknown")):raise ValueError("지원되지 않는 실행 파일")
    if installer_mode(app):
        app["installer_file"]=app["file"];app["installer_args"]=app.get("args","");app["installer_mode"]=app.get("mode","auto");app["installer_args_style"]=app.get("args_style","posix")
    app.update(file=str(p.resolve()),kind=kind,arch=arch,mode="normal",args="",args_style="posix")

def reconnect_installer(app):
    p=app.get("installer_file")
    if not p:raise ValueError("저장된 원본 설치기가 없습니다.")
    kind,arch=inspect_file(p)
    if arch.startswith(("ARM","Unknown")):raise ValueError("지원되지 않는 아키텍처")
    app.update(file=p,kind=kind,arch=arch,args=app.get("installer_args",""),args_style=app.get("installer_args_style","posix"),mode="installer")

def pe_imports(path):
    """Limited read-only PE import table parser. Returns direct DLL names, not runtime guarantees."""
    p=P(path)
    if p.suffix.lower()!=".exe":return []
    try:
        inspect_file(p)
        size=p.stat().st_size
        with p.open("rb") as f:
            def read_at(pos,n):
                if pos<0 or n<0 or pos+n>size:return b""
                f.seek(pos);return f.read(n)
            dos=read_at(0,64);off=struct.unpack_from("<I",dos,60)[0]
            h=read_at(off,24);sections=struct.unpack_from("<H",h,6)[0];optsize=struct.unpack_from("<H",h,20)[0]
            if not 1<=sections<=96 or not 96<=optsize<=4096:return []
            optional=read_at(off+24,optsize)
            if len(optional)!=optsize:return []
            magic=struct.unpack_from("<H",optional)[0]
            dd={0x10b:96,0x20b:112}.get(magic)
            if dd is None or len(optional)<dd+16:return []
            count=struct.unpack_from("<I",optional,dd-4)[0]
            if count<2:return []
            imp_rva,imp_size=struct.unpack_from("<II",optional,dd+8)
            if not imp_rva or not imp_size:return []
            maps=[]
            for i in range(sections):
                b=read_at(off+24+optsize+40*i,40)
                if len(b)!=40:return []
                vsize,va,rawsize,raw=struct.unpack_from("<IIII",b,8)
                if rawsize and raw+rawsize<=size:maps.append((va,rawsize,raw))
            def offset(rva,n):
                for va,rawsize,raw in maps:
                    if va<=rva and rva+n<=va+rawsize:return raw+rva-va
                return None
            output=[]
            for i in range(min(256,imp_size//20)):
                pos=offset(imp_rva+i*20,20)
                if pos is None:break
                desc=read_at(pos,20)
                fields=struct.unpack("<IIIII",desc)
                if not any(fields):break
                pos=offset(fields[3],1)
                if pos is None:continue
                name=read_at(pos,min(260,size-pos)).split(b"\0",1)[0].decode("ascii","ignore")
                if re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}\.dll",name,re.I):output.append(name)
            return sorted(set(output),key=str.casefold)
    except (OSError,ValueError,struct.error):return []

def latest_log(text):
    matches=list(re.finditer(r"^--- \d{4}-\d\d-\d\d .*? (?:launch|game|chain|runtime|config|external|installer|prefix-repair|local|deb-open) ---$",text,re.M))
    return text[matches[-1].start():] if matches else text

def repair_plan(text):
    """Prioritize explicit dependency evidence. Never downloads or retries automatically."""
    text=latest_log(text)
    # Missing DLL lines only. General Wine noisy messages aren't strong enough.
    missing=[]
    for line in text.splitlines():
        if re.search(r"(not found|failed to load|cannot find|missing|could not load|cannot load|unimplemented function)",line,re.I):
            missing.append(line)
    result=diagnose_log("\n".join(missing))
    # Exact graphic failure signals, not generic mentions of Vulkan.
    if re.search(r"(failed to create (?:vulkan|device|.*d3d)|vulkan.*(?:failed|not supported|unsupported)|dxvk.*(?:failed|unsupported)|VK_ERROR)",text,re.I):
        if not any(k=="OpenGL / WineD3D" for k,_ in result):result.append(("OpenGL / WineD3D","그래픽 초기화 실패 가능. WineD3D로 변경 후 재실행"))
    return result

def find_existing(apps,path):
    wanted=str(P(path).resolve())
    return next((a for a in apps if a.get("kind") not in ("external","Flatpak","apk") and str(P(a["file"]).resolve())==wanted),None)

def plan_imports(apps,paths):
    """Prepare a batch without touching disk or executing files; isolate invalid inputs."""
    paths=list(paths)
    if len(paths)>100:raise ValueError("한 번에 최대 100개 파일을 등록할 수 있습니다.")
    result=list(apps);added=existing=0;selected=None;errors=[]
    for path in paths:
        try:
            if P(path).suffix.lower()==".apk":raise ValueError("APK는 지원하지 않습니다.")
            if not P(path).is_file():raise ValueError("파일을 찾을 수 없습니다.")
            a=find_existing(result,path)
            if a:existing+=1
            else:
                a=new_app(path)
                result.append(a);added+=1
            selected=a
        except (ValueError,OSError,RuntimeError) as exc:
            errors.append({"file":P(path).name or str(path),"error":str(exc)})
    return result,selected,added,existing,errors

def format_size(n):
    return f"{n/1024**2:.1f} MiB" if n>=1024**2 else f"{n/1024:.1f} KiB"

def steam_games(roots=None):
    """Read installed Steam app manifests only, never Steam account/session files."""
    if roots is None:
        roots=[P.home()/".local/share/Steam",P.home()/".steam/steam",P.home()/".var/app/com.valvesoftware.Steam/.local/share/Steam"]
    folders=set()
    for root in roots:
        root=P(root)
        if not root.is_dir():continue
        folder=(root/"steamapps").resolve();folders.add(folder)
        f=folder/"libraryfolders.vdf"
        try:
            if f.is_file() and f.stat().st_size<=2*1024**2:
                contents=f.read_text(encoding="utf-8",errors="replace")
                for path in re.findall(r'"path"\s+"([^"\n]+)"',contents):
                    path=path.replace("\\\\","\\")
                    p=P(path)
                    if p.is_absolute() and (p/"steamapps").is_dir():folders.add((p/"steamapps").resolve())
        except OSError:pass
    results={}
    for folder in sorted(folders):
        for f in list(folder.glob("appmanifest_*.acf"))[:2000]:
            if f.is_symlink():continue
            try:
                if f.stat().st_size>1024**2:continue
                content=f.read_text(encoding="utf-8",errors="replace")
                def value(key):
                    m=re.search(r'"'+key+r'"\s+"([^"\n]+)"',content,re.I);return m.group(1) if m else ""
                ref=value("appid");name=value("name");flag=value("StateFlags");install=value("installdir")
                if not re.fullmatch(r"[1-9][0-9]{0,11}",ref) or f.name!=f"appmanifest_{ref}.acf" or not name or not flag.isdigit() or not (int(flag)&4):continue
                if not install or P(install).name!=install or not (folder/"common"/install).is_dir():continue
                results[ref]=new_external(name,"Steam",ref)
            except (OSError,ValueError):continue
    return list(results.values())

def lutris_games(paths=None):
    import sqlite3
    if paths is None:paths=[P.home()/".local/share/lutris/pga.db",P.home()/".var/app/net.lutris.Lutris/data/lutris/pga.db"]
    results={}
    for p in paths:
        p=P(p)
        if not p.is_file():continue
        try:
            db=sqlite3.connect(p.resolve().as_uri()+"?mode=ro",uri=True,timeout=1)
            try:
                for ref,name in db.execute("SELECT id,name FROM games WHERE installed=1 LIMIT 2000"):
                    if ref and name:results[str(ref)]=new_external(str(name),"Lutris",str(ref))
            finally:db.close()
        except (sqlite3.Error,ValueError,OSError):continue
    return list(results.values())

def discover_external():
    return steam_games()+lutris_games()
def merge_external(apps,candidates):
    existing={(a.get("backend"),a.get("file"),a.get("bottle","")) for a in apps if a.get("kind")=="external"}
    additions=[]
    for a in candidates:
        key=(a.get("backend"),a.get("file"),a.get("bottle",""))
        if key not in existing:existing.add(key);additions.append(a)
    return additions

NETWORK_RUNTIMES={"Visual C++ 2010":"vcrun2010","Visual C++ 2012":"vcrun2012","Visual C++ 2013":"vcrun2013","WinHTTP (native DLL)":"winhttp","WinINet (native DLL)":"wininet","URLMon":"urlmon","MSXML 6":"msxml6"}
RUNTIMES.update(NETWORK_RUNTIMES)
MIN_REPAIR_FREE=512*1024**2

def installer_mode(app):
    if app.get("kind") in ("external","apk","deb"):return False
    mode=app.get("mode","auto")
    if mode=="installer":return True
    if mode=="normal":return False
    name=P(app.get("file","")).stem
    path=P(app.get("file",""))
    if path.suffix.lower()==".msi" or re.search(r"(setup|installer|install|bootstrap|websetup|webinstaller|downloader|updater)",name,re.I):return True
    if path.suffix.lower()==".exe":
        import pecheck
        return bool(pecheck.installer_evidence(path))
    return False

def command_for_mode(app):
    cmd=launch_cmd(app)
    if installer_mode(app) and c_file_is_exe(app["file"]):
        # A console installer should inherit captured output rather than open a new console.
        import pecheck
        console=pecheck.analyze(app["file"]).get("subsystem")=="Windows console"
        return [cmd[0],"start"]+(["/b"] if console else [])+["/wait","/unix",str(P(app["file"]).resolve())]+cmd[2:]
    if not installer_mode(app) and c_file_is_exe(app["file"]):
        desktop,mode=game_options(app)
        if profile_for(app)==PROFILES[2]:
            if desktop=="끔":desktop="800x600"
            if (P(app["file"]).parent/"UnityPlayer.dll").is_file() and not any(arg.startswith("-screen-") for arg in cmd):
                cmd+=["-screen-fullscreen","0","-screen-width",desktop.split("x")[0],"-screen-height",desktop.split("x")[1]]
            if P(app["file"]).stem.lower().endswith(("-win64-shipping","-win32-shipping")):
                flags={x.lower().split("=")[0] for x in cmd[2:]}
                if not flags.intersection({"-fullscreen","-windowed","-resx","-resy"}):
                    width,height=desktop.split("x")
                    cmd+=["-windowed","-ResX="+width,"-ResY="+height]
                if not flags.intersection({"-dx12","-d3d12","-vulkan","-dx11","-d3d11"}) and app.get("graphics")=="OpenGL / WineD3D":
                    cmd.append("-dx11")
        if desktop!="끔":cmd=[cmd[0],"explorer",f"/desktop=Wisp-{app['id'][:12]},{desktop}"]+cmd[1:]
        if mode:
            gm=shutil.which("gamemoderun")
            if not gm:raise ValueError("GameMode가 설치되어 있지 않습니다. 앱 설정에서 비활성화하세요.")
            cmd=[gm]+cmd
    return cmd

def job_kind(app):
    if installer_mode(app):return "installer"
    if c_file_is_exe(app["file"]) and any((profile_for(app)==PROFILES[2],game_options(app)[0]!="끔",game_options(app)[1])):return "game"
    if c_file_is_exe(app["file"]) and app.get("wait_children") is True:return "chain"
    return "launch"

def chain_result_summary(rc,state):
    label=f"초기 EXE 종료 {rc}"
    if state=="cancelled":return "사용자 중지 · "+label
    if state=="confirmed":return label+" · 하위 작업 종료 확인 (개별 종료 코드 미확인)"
    return label+" · 하위 작업 종료 미확인"

def matching_chain_summary(app):
    attempt=app.get("last_attempt")
    if app.get("wait_children") is not True or not isinstance(attempt,dict):return None
    identity=attempt_identity(app)
    if identity is None or attempt.get("identity")!=identity or attempt.get("runner")!=app.get("runner","wine"):return None
    rc=attempt.get("exit");state=attempt.get("child_wait")
    if type(rc) is not int or state not in ("confirmed","failed","unavailable","timeout"):return None
    return chain_result_summary(rc,state)

def c_file_is_exe(path):return P(path).suffix.lower()==".exe"

def wineserver_for(app):
    exe=runner(app)
    if app.get("runner","wine")=="wine":
        result=shutil.which("wineserver")
    else:
        # Never mix the system wineserver with a custom Wine runner.
        candidate=P(exe).parent/"wineserver"
        result=str(candidate) if candidate.is_file() and os.access(candidate,os.X_OK) else None
    if not result:raise ValueError("동일 Wine 엔진의 wineserver를 찾을 수 없습니다.")
    return result

def prefix_status(app,data=DATA):
    p=prefix_for(app,data)
    regs={name:(p/name).is_file() for name in ("system.reg","user.reg","userdef.reg")}
    dll=(p/"drive_c/windows/system32/kernel32.dll").exists()
    arch="unknown"
    if regs["system.reg"]:
        try:
            with (p/"system.reg").open("r",encoding="utf-8",errors="replace") as f:
                for _,line in zip(range(30),f):
                    if line.startswith("#arch="):arch=line.strip().split("=",1)[1];break
        except OSError:pass
    return {"exists":p.is_dir(),"registry":regs,"kernel32":dll,"arch":arch,"complete":all(regs.values()) and dll}

def prefix_repair(app,data=DATA):
    """Back up small registry metadata before approved in-place Wine update."""
    p=prefix_for(app,data)
    if not p.is_dir():raise ValueError("기존 Wine 환경이 없습니다. 먼저 새 환경을 생성해야 합니다.")
    if not (p/"system.reg").is_file():raise ValueError("손상된 환경의 안전한 자동 수정이 어렵습니다. 원본을 보존하고 새 환경을 생성하세요.")
    if shutil.disk_usage(p).free<MIN_REPAIR_FREE:raise ValueError("Wine 구성 복구를 위해 512 MiB 이상 여유 공간이 필요합니다.")
    uid=app["id"]
    log_path(app,data) # validate id
    dest=data/"registry-backups"/uid/(time.strftime("%Y%m%d-%H%M%S")+"-"+uuid.uuid4().hex[:6])
    dest.mkdir(parents=True,exist_ok=False)
    for name in ("system.reg","user.reg","userdef.reg"):
        src=p/name
        if src.is_file() and not src.is_symlink() and src.stat().st_size<=64*1024**2:shutil.copy2(src,dest/name)
    return [runner(app),"wineboot","--update"],dest

def engine_health():
    result={}
    result["disk_free_gib"]=round(shutil.disk_usage(P.home()).free/1024**3,2)
    result["certificates_present"]=P("/etc/ssl/certs/ca-certificates.crt").is_file()
    try:
        q=subprocess.run(["dpkg-query","-W","-f=${binary:Package}|${db:Status-Abbrev}|${Version}\\n","wine","wine64","wine32:i386","libwine:amd64","libwine:i386","ca-certificates","winetricks"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5)
        result["packages"]={}
        for line in q.stdout.splitlines():
            parts=line.split("|")
            if len(parts)==3:result["packages"][parts[0]]=parts[2].strip() if parts[1].startswith("ii") else "설치 불완전"
    except (OSError,subprocess.TimeoutExpired):result["packages"]={}
    try:
        result["foreign_architectures"]=subprocess.check_output(["dpkg","--print-foreign-architectures"],text=True,timeout=4).split()
    except (OSError,subprocess.SubprocessError):result["foreign_architectures"]=[]
    return result

def installer_result(exit_code,wait_state,candidates=None,scan_error=None):
    """Record observations separately: launcher exit, child wait, and scan."""
    paths,complete=candidates if candidates is not None else ([],False)
    return {"launcher_exit":exit_code,"child_wait":wait_state,
            "candidate_count":len(paths),"scan_complete":bool(complete),
            "scan_error":bool(scan_error)}
def installer_result_summary(result):
    if not isinstance(result,dict):return ""
    rc=result.get("launcher_exit")
    state=result.get("child_wait")
    if state=="cancelled":return "설치 작업 취소 · 실제 설치 상태 별도 확인"
    if rc!=0:
        count=result.get("candidate_count",0)
        if state=="confirmed" and count:
            return f"설치기 종료 {rc} · EXE 후보 {count}개 · 설치 성공 미확인"
        return f"설치 실행 종료 {rc} · 설치 실패 가능, 최근 로그 확인"
    if state!="confirmed":return "설치기 종료 0 · 하위 작업 종료 미확인"
    if result.get("scan_error"):return "하위 작업 종료 확인 · 설치 파일 검색 실패"
    count=result.get("candidate_count",0)
    if count:return f"하위 작업 종료 확인 · 새/변경 EXE 후보 {count}개"+(" (부분 검색)" if not result.get("scan_complete") else "")
    return "하위 작업 종료 확인 · 새/변경 EXE 미발견 (설치 성공 여부 미확인)"
def network_diagnosis(text):
    t=latest_log(text).lower();result=[]
    def add(key,why):
        if key not in [k for k,_ in result]:result.append((key,why))
    for dll,verb in [("winhttp.dll","WinHTTP (native DLL)"),("wininet.dll","WinINet (native DLL)"),("urlmon.dll","URLMon"),("msxml6.dll","MSXML 6")]:
        if any(dll in x and re.search(r"missing|not found|failed to load|cannot load|could not load",x) for x in t.splitlines()):add(verb,f"{dll} 누락 또는 로드 오류. 원래 Wine 빌드의 지원 여부 확인 후 런타임 설치를 고려")
    if re.search(r"0x80072f8f|0x80072f0d|0x800b0109|0x80090325|certificate.*(?:invalid|failed|untrusted|expired)|schannel.*(?:fatal|error)|secure channel.*fail|error_winhttp_secure_[a-z_]+|\b12175\b|(?:winhttp|wininet|error|failed|tls|ssl)[^\n]{0,100}\b(?:12037|12038|12045|12057|12157|12169|12170|12179)\b",t):
        # Wine can return generic 12157 to an app even after completing the
        # handshake and logging the more specific certificate validation error.
        cert_codes=set(re.findall(r"(?m)^(?:[0-9a-f]+:)?(?:warn|err):winhttp:netconn_secure_connect cert verify failed:\s*(12037|12038|12045|12057|12169|12170|12179)\b",t))
        details={"12045":"신뢰할 수 없는 인증 기관 (12045)", "12038":"인증서 이름과 접속 주소 불일치 (12038)",
                 "12037":"인증서 유효 기간 또는 시스템 시간 (12037)", "12057":"인증서 폐기 상태 확인 실패 (12057)",
                 "12169":"잘못된 인증서 (12169)", "12170":"폐기된 인증서 (12170)", "12179":"인증서 검증 실패 (12179)"}
        if cert_codes:
            add("TLS","HTTPS 인증서 검증 실패: "+" · ".join(details[code] for code in sorted(cert_codes))+". 공식 주소, OS 인증서와 시스템 시간을 확인. 인증서 검증은 끄지 않음.")
        elif re.search(r"error_winhttp_secure_channel_error|(?:winhttp|wininet|error|failed|tls|ssl)[^\n]{0,100}\b12157\b|schannel.*(?:fatal|error)|secure channel.*fail",t):
            add("TLS","HTTPS 보안 채널 연결 실패. TLS 프로토콜·Wine/호스트 TLS 라이브러리 지원 확인 후 다른 엔진 검토. 인증서 검증을 끄지 않음")
        else:
            add("TLS","HTTPS 인증서 또는 시스템 시간/CA 문제. 인증서 검증을 끄지 말고 OS 인증서와 시스템 시간, 설치 프로그램 지원 여부를 확인")
    if re.search(r"0x80072ee7|0x80072efd|0x80072ee2|error_winhttp_name_not_resolved|error_winhttp_cannot_connect|\b12007\b|\b12029\b|\b12002\b|(?:dns|connection|download).*(?:timed out|refused|unreachable)",t):
        add("Network","DNS/연결/타임아웃 오류 가능. 인터넷 연결과 공식 다운로드 주소, 프록시 설정, 디스크 여유를 확인")
    # Only explicit HTTP status context, never a bare number in a file/log.
    statuses={int(x) for x in re.findall(r"(?:\bhttp(?:/\d(?:\.\d)?)?\s+(?:status(?:\s+code)?\s*[:=]?\s*)?|\bhttp_status\s*[:=]\s*)([45]\d\d)\b",t)}
    if statuses & {401,403,407}:
        add("HTTP access","서버 인증/접근 또는 프록시 권한 문제. 공식 로그인·다운로드 권한을 확인 (우회하지 않음)")
    if statuses & {404,410}:
        add("HTTP source","다운로드 파일 주소가 없거나 배포가 종료됐을 수 있음. 공식 최신 설치기를 확인")
    if statuses & {408,429} or any(500<=n<600 for n in statuses):
        add("HTTP server","서버 타임아웃·요청 제한·서버 장애 가능. 잠시 후 공식 주소로 재시도; 반복 다운로드 금지")
    if re.search(r"wine client error.*version mismatch|wineserver.*version mismatch",t):
        add("Runner mismatch","서로 다른 Wine 엔진이 같은 환경을 사용 중일 수 있음. 해당 환경의 앱을 종료하고 동일 엔진으로 실행")
    if re.search(r"wineboot.*(?:timed out|failed|error)|could not load kernel32\.dll|could not load ntdll|wine:.*configuration.*failed",t):
        add("Prefix update","Wine 환경 초기화/구성 실패 가능. 기존 레지스트리 백업 후 Wine 구성 업데이트 고려")
    if re.search(r"wine32 is missing|wow64.*(?:not supported|failed)|wrong architecture|bad exe format",t):
        add("Architecture","32/64비트 Wine 구성 및 실행 파일 아키텍처를 확인")
    if re.search(r"wine (?:mono|gecko).*not installed|mshtml.*gecko.*missing|mscoree.*mono.*missing",t):
        add("Wine add-ons","Wine Mono/Gecko가 필요할 수 있음. Wine의 공식 구성 대화상자에서 승인하여 설치")
    if re.search(r"wasapi.*(?:can.t find requested audio endpoint|failed to open)|unable to open audio|alsa lib.*(?:cannot open shared library|unknown pcm)",t):
        add("Audio","오디오 출력 장치 또는 호스트 PipeWire/ALSA 접근 오류 단서. Wine 오디오 설정과 실제 출력 장치를 확인 (자동 패키지 설치하지 않음)")
    if re.search(r"ntlm_auth was not found|no ntlm support",t):
        add("NTLM","NTLM 인증 기능 없음: 해당 인증을 요구하는 프로그램에서만 중요합니다. 일반 HTTPS 실패로 단정하지 않음")
    return result

def all_repairs(text):
    result=repair_plan(text)
    for item in network_diagnosis(text):
        if item[0] not in [x[0] for x in result]:result.append(item)
    return result

def https_probe(url):
    """User-provided official HTTPS URL; HEAD only, normal TLS validation."""
    import urllib.parse,urllib.request,urllib.error,ssl
    p=urllib.parse.urlsplit(url)
    if p.scheme.lower()!="https" or not p.hostname or p.username or p.password:raise ValueError("공식 HTTPS 주소를 입력하세요. 사용자명·암호는 넣지 마세요.")
    class SafeRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,req,fp,code,msg,headers,newurl):
            new=urllib.parse.urlsplit(newurl)
            if new.scheme.lower()!="https" or new.username or new.password:raise ValueError("HTTPS가 아닌 리디렉션을 거부했습니다.")
            return urllib.request.Request(newurl,method="HEAD")
    opener=urllib.request.build_opener(SafeRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(urllib.request.Request(url,method="HEAD"),timeout=8) as response:
            return f"HTTPS 인증서 검증/연결 성공 · HTTP {response.status}. Wine 내부 다운로드 성공을 보장하지는 않습니다."
    except urllib.error.HTTPError as e:return f"서버 연결됨 · HTTP {e.code}. HEAD를 차단하거나 접근 권한이 필요한 주소일 수 있습니다."
    except urllib.error.URLError as e:
        if isinstance(e.reason,ssl.SSLCertVerificationError):return "TLS 인증서 검증 실패. 인증서를 우회하지 않았습니다."
        return "연결 실패 또는 시간 초과. DNS/프록시/네트워크를 확인하세요."
