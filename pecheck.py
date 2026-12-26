"""Wisp static PE compatibility analysis; no PE execution, loading or network.

Based on Microsoft's documented PE/COFF format. This is not a full loader,
authenticity validator, or a prediction that a Windows application works.
"""
import os
from functools import lru_cache
import re
import stat
import struct
from pathlib import Path

MACHINES = {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64", 0xa641: "ARM64EC", 0xa64e: "ARM64X", 0x1c4: "ARM"}
SUBSYSTEMS = {0:"unknown",1:"native",2:"Windows GUI",3:"Windows console",5:"OS/2",7:"POSIX",8:"native Win9x",9:"Windows CE",10:"EFI application",11:"EFI boot driver",12:"EFI runtime driver",13:"EFI ROM",14:"Xbox",16:"Windows boot application"}

VERSION_KEYS={"FileDescription","OriginalFilename","ProductName","InternalName","FileVersion","CompanyName"}
def _version_fields(blob):
    """Read bounded VS_VERSION_INFO string tables, never execute resource data."""
    fields={};budget=128
    def aligned(n):return (n+3)&~3
    def parse(pos,end,parents):
        nonlocal budget
        budget-=1
        if budget<0 or len(parents)>4 or pos+6>end:raise ValueError("version node limit")
        length,value_len,typ=struct.unpack_from("<HHH",blob,pos)
        stop=pos+length
        if length<8 or stop>end or typ not in (0,1):raise ValueError("bad version block")
        key_end=pos+6
        while key_end+2<=stop and blob[key_end:key_end+2]!=b"\0\0":
            key_end+=2
        if key_end+2>stop or key_end-pos>260:raise ValueError("bad version key")
        key=blob[pos+6:key_end].decode("utf-16-le")
        value_start=aligned(key_end+2)
        value_end=value_start+value_len*(2 if typ==1 else 1)
        if value_len and value_end>stop:raise ValueError("bad version value")
        if (len(parents)==3 and parents[:2]==("VS_VERSION_INFO","StringFileInfo")
            and re.fullmatch(r"[0-9A-Fa-f]{8}",parents[2]) and key in VERSION_KEYS
            and typ==1 and 0<value_len<=256):
            value=blob[value_start:value_end].decode("utf-16-le").rstrip("\x00").strip()
            if value and value.isprintable():fields.setdefault(key,value)
        if len(parents)<3:
            child=aligned(value_end)
            while child+6<=stop:
                if not any(blob[child:stop]):break
                child=aligned(parse(child,stop,parents+(key,)))
        return stop
    parse(0,len(blob),())
    return fields

def _resource_blobs(read,base,length,resource_type):
    if not base or length<16 or base+length>2**32:raise ValueError("invalid resource directory")
    def bounded(offset,size):
        if offset<0 or offset+size>length:raise ValueError("resource offset out of bounds")
        return read(base+offset,size)
    budget=128;outputs=[]
    def walk(offset,depth,seen):
        nonlocal budget
        if offset in seen or depth>2:raise ValueError("resource cycle/depth")
        h=bounded(offset,16)
        count=sum(struct.unpack_from("<HH",h,12))
        if count>128 or count>budget:raise ValueError("resource count limit")
        budget-=count
        entries=bounded(offset+16,8*count)
        for ident,target in struct.iter_unpack("<II",entries):
            if depth==0 and ident!=resource_type:continue
            off=target&0x7fffffff
            if depth<2:
                if not target&0x80000000:raise ValueError("bad resource directory entry")
                walk(off,depth+1,seen|{offset})
            else:
                if target&0x80000000:raise ValueError("bad resource leaf")
                rva,size,_,_=struct.unpack("<IIII",bounded(off,16))
                if not 0<size<=65536:raise ValueError("resource blob size limit")
                outputs.append(read(rva,size))
                if len(outputs)>=4:return
            if len(outputs)>=4:return
    walk(0,0,set())
    return outputs

def _manifest_facts(blob):
    # Bounded text inspection; no XML external entity processing.
    encoding="utf-16" if blob.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig"
    text=blob.decode(encoding,errors="replace")
    match=re.search(r"<description\s*>([^<>]{1,256})</description\s*>",text,re.I)
    desc=match.group(1).strip() if match else ""
    return desc if desc.isprintable() else "", bool(re.search(r"\bNullsoft\.NSIS\.exehead\b",text,re.I))

def _installer_facts(fields,description,nsis):
    out=[]
    for key,value in (("FileDescription",fields.get("FileDescription","")),("Manifest description",description)):
        if re.search(r"\b(?:installer|setup|installation wizard|install system)\b",value,re.I):
            out.append(key+": "+value)
    original=fields.get("OriginalFilename","")
    if re.fullmatch(r"(?i)(?:setup|installer|bootstrap|websetup|downloader)(?:[-_][A-Za-z0-9_-]+)?\.exe",original):
        out.append("OriginalFilename: "+original)
    if nsis:out.append("NSIS installer manifest")
    return out

@lru_cache(maxsize=128)
def _cached_installer(path,size,mtime,ctime):
    return tuple(analyze(path,include_resources=True)["installer_indicators"])

def installer_evidence(path):
    try:
        p=Path(path).resolve(strict=True);st=p.stat()
        if not stat.S_ISREG(st.st_mode):return ()
        return _cached_installer(str(p),st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    except (OSError,ValueError,RuntimeError):return ()

def analyze(path,include_symbols=False,include_exports=False,include_resources=False):
    """Return bounded JSON-compatible facts, warnings and compatibility hints."""
    p = Path(path)
    report = {"analyzer":"Whisper","version_fields":{},"manifest_description":"","installer_indicators":[], "format": "PE", "state": "invalid", "architecture": None,
              "bits": None, "subsystem": None, "os_header_version": None,
              "subsystem_version": None, "is_dll": None, "clr_header": False,
              "clr_flags": None, "imports": [], "delay_imports": [],
              "import_symbols": [], "exports": None,
              "indicators": [], "warnings": [], "recommendations": [],
              "limitations": "Static headers only; dynamic loading, installer payloads, missing APIs, signatures, safety and actual compatibility are not established."}
    warnings = report["warnings"]
    def warn(message):
        if message not in warnings and len(warnings) < 24:
            warnings.append(message)
    def finish():
        names = {x.casefold() for key in ("imports","delay_imports") for x in report[key]}
        indicators = report["indicators"]
        advice = report["recommendations"]
        arch = report["architecture"]
        if arch and arch not in ("x86","x64"):
            indicators.append("non-x86/x64 machine")
            advice.append("This Wisp x86/x64 Wine configuration does not support this PE architecture.")
        if report["subsystem"] not in (None,"Windows GUI","Windows console"):
            indicators.append("non-Win32 desktop subsystem")
            advice.append("Native/driver/firmware and other non-desktop subsystems are not normal Win32 applications.")
        if report["is_dll"]:
            indicators.append("DLL image")
            advice.append("A DLL is not a standalone executable.")
        if names & {"ntoskrnl.exe","hal.dll","ndis.sys","wdfldr.sys"} or p.suffix.lower()==".sys":
            indicators.append("kernel/driver indicator")
            advice.append("Windows kernel-mode drivers are outside Wisp's ordinary Wine support.")
        if report["clr_header"] or "mscoree.dll" in names:
            indicators.append("managed .NET")
            advice.append("Check the required .NET version; a CLR header does not identify the exact framework.")
        if any(re.match(r"^(vcruntime14|msvcp14|concrt14)",x) for x in names):
            indicators.append("Visual C++ 2015-2022")
            advice.append("Check matching Visual C++ runtime architecture only if a launch reports a missing dependency.")
        for n in ("100","110","120"):
            if names & {"msvcr"+n+".dll","msvcp"+n+".dll"}:
                indicators.append("Visual C++ "+{"100":"2010","110":"2012","120":"2013"}[n])
        if names & {"d3d12.dll","d3d12core.dll","vulkan-1.dll"}:
            indicators.append("Direct3D 12 / Vulkan")
            advice.append("Check actual Vulkan/VKD3D capability; older GPUs may not support these APIs.")
        if names & {"d3d8.dll","d3d9.dll","d3d10.dll","d3d10_1.dll","d3d11.dll","dxgi.dll"}:
            indicators.append("Direct3D 8-11 / DXGI")
            advice.append("On older GPUs, try WineD3D/OpenGL in a separate tested prefix.")
        if "opengl32.dll" in names:
            indicators.append("OpenGL")
        if names & {"winhttp.dll","wininet.dll","urlmon.dll","ws2_32.dll"}:
            indicators.append("network APIs")
            advice.append("If networking fails, inspect Wine log and TLS/DNS status; do not disable verification.")
        if report["state"]=="parsed" and warnings:
            report["state"]="partial"
        return report
    try:
        # Reject special files; non-blocking open also avoids a FIFO swap race.
        if not p.is_file():raise ValueError("not a regular file")
        fd=os.open(p,os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("not a regular file")
            size=st.st_size
            def read_at(pos,n):
                if pos<0 or n<0 or pos+n>size:
                    raise ValueError("header or table outside file")
                f.seek(pos)
                b=f.read(n)
                if len(b)!=n:
                    raise ValueError("truncated file")
                return b
            dos=read_at(0,64)
            if dos[:2]!=b"MZ":
                raise ValueError("missing MZ signature")
            pe=struct.unpack_from("<I",dos,60)[0]
            if pe<64:
                raise ValueError("invalid PE header offset")
            h=read_at(pe,24)
            if h[:4]!=b"PE\0\0":
                raise ValueError("missing PE signature")
            machine,nsects=struct.unpack_from("<HH",h,4)
            optsize,characteristics=struct.unpack_from("<HH",h,20)
            report["architecture"]=MACHINES.get(machine,f"0x{machine:04x}")
            report["is_dll"]=bool(characteristics&0x2000)
            if not 1<=nsects<=96 or not 96<=optsize<=4096:
                raise ValueError("invalid section count or optional-header size")
            opt=read_at(pe+24,optsize)
            magic=struct.unpack_from("<H",opt)[0]
            dirs={0x10b:96,0x20b:112}.get(magic)
            if dirs is None or len(opt)<dirs:
                raise ValueError("unsupported or truncated optional header")
            report["bits"]=32 if magic==0x10b else 64
            if (machine==0x14c and report["bits"]!=32) or (machine in (0x8664,0xaa64) and report["bits"]!=64):
                warn("machine and optional-header bitness disagree")
            report["os_header_version"]=".".join(map(str,struct.unpack_from("<HH",opt,40)))
            report["subsystem_version"]=".".join(map(str,struct.unpack_from("<HH",opt,48)))
            subsystem=struct.unpack_from("<H",opt,68)[0]
            report["subsystem"]=SUBSYSTEMS.get(subsystem,f"unknown ({subsystem})")
            size_headers=struct.unpack_from("<I",opt,60)[0]
            imagebase=struct.unpack_from("<I" if report["bits"]==32 else "<Q",opt,28 if report["bits"]==32 else 24)[0]
            ndirs=struct.unpack_from("<I",opt,dirs-4)[0]
            available=(len(opt)-dirs)//8
            if ndirs>available:
                warn("data directory count exceeds optional header")
            ndirs=min(ndirs,available,16)
            sections=[]
            section_start=pe+24+optsize
            for i in range(nsects):
                s=read_at(section_start+i*40,40)
                vsize,va,rawsize,raw=struct.unpack_from("<IIII",s,8)
                if not rawsize:
                    continue
                if raw+rawsize>size or va+rawsize>2**32:
                    warn("section raw data outside file or RVA range")
                    continue
                sections.append((va,rawsize,raw))
            report["state"]="parsed"
            def locate(rva,n):
                # Headers may contain data directories but virtual zero-fill is not file-backed.
                found=[]
                if rva>0 and rva+n<=min(size_headers,size):
                    found.append((rva,min(size_headers,size)-rva))
                for va,rawsize,raw in sections:
                    if va<=rva and rva+n<=va+rawsize:
                        found.append((raw+rva-va,va+rawsize-rva))
                if len(found)!=1:
                    raise ValueError("unmapped or ambiguous RVA")
                return found[0]
            def directory(index):
                if index>=ndirs:return (0,0)
                return struct.unpack_from("<II",opt,dirs+index*8)
            def rva_bytes(rva,n):
                pos,_=locate(rva,n)
                return read_at(pos,n)
            def symbol_name(rva):
                pos,span=locate(rva,1)
                b=read_at(pos,min(512,span))
                if b"\0" not in b:raise ValueError("unterminated symbol name")
                value=b.split(b"\0",1)[0].decode("ascii")
                if not value or any(ord(ch)<32 or ord(ch)>126 for ch in value):raise ValueError("invalid symbol name")
                return value
            symbol_budget=2048
            def imported_symbols(desc,dll,delayed):
                nonlocal symbol_budget
                entry={"dll":dll.casefold(),"delayed":delayed,"symbols":[],"complete":False}
                report["import_symbols"].append(entry)
                table=(desc[4] or desc[3]) if delayed else (desc[0] or desc[4])
                if not table:
                    warn("import function table unavailable");return
                legacy=delayed and not desc[0]&1
                # Old delay descriptor addresses are VA rather than RVA.
                if legacy:table-=imagebase
                width=report["bits"]//8;fmt="<Q" if width==8 else "<I"
                flag=1<<(report["bits"]-1)
                try:
                    for i in range(min(512,symbol_budget)+1):
                        value=struct.unpack(fmt,rva_bytes(table+i*width,width))[0]
                        if not value:
                            entry["complete"]=True;return
                        if i>=512 or symbol_budget<=0:
                            warn("import function scan limit reached");return
                        if value&flag:
                            if value&~(flag|0xffff):raise ValueError("invalid ordinal import")
                            symbol=value&0xffff
                        else:
                            if legacy and value>=imagebase:value-=imagebase
                            if value>0x7fffffff:raise ValueError("invalid import name RVA")
                            rva_bytes(value,2) # hint
                            symbol=symbol_name(value+2)
                        entry["symbols"].append(symbol);symbol_budget-=1
                except (ValueError,UnicodeError,struct.error):
                    warn("partial import function table (bound or malformed)")
            def export_table():
                ex={"complete":False,"names":[],"ordinals":[],"forwarded_names":[],"forwarded_ordinals":[]}
                rva,length=directory(0)
                if not rva and not length:
                    ex["complete"]=True;return ex
                try:
                    if not rva or length<40 or rva+length>2**32:raise ValueError("invalid export directory")
                    header=rva_bytes(rva,40)
                    base,nfunc,nname,faddr,naddr,oaddr=struct.unpack_from("<IIIIII",header,16)
                    if nfunc>16384 or nname>16384 or base+nfunc>2**32:raise ValueError("export table scan limit")
                    if not nfunc and nname:raise ValueError("export names without addresses")
                    funcs=struct.unpack("<"+"I"*nfunc,rva_bytes(faddr,4*nfunc)) if nfunc else ()
                    if nname:
                        names=struct.unpack("<"+"I"*nname,rva_bytes(naddr,4*nname))
                        ords=struct.unpack("<"+"H"*nname,rva_bytes(oaddr,2*nname))
                    else:names=ords=()
                    defined={i for i,va in enumerate(funcs) if va}
                    forwarded={i for i in defined if rva<=funcs[i]<rva+length}
                    ex["ordinals"]=[base+i for i in sorted(defined)]
                    ex["forwarded_ordinals"]=[base+i for i in sorted(forwarded)]
                    for name_rva,index in zip(names,ords):
                        if index>=nfunc:raise ValueError("invalid export ordinal index")
                        if index not in defined:continue
                        name=symbol_name(name_rva)
                        ex["names"].append(name)
                        if index in forwarded:ex["forwarded_names"].append(name)
                    ex["complete"]=True
                except (ValueError,UnicodeError,struct.error):
                    warn("partial or malformed export table")
                return ex
            def names(index,width,delayed):
                rva,length=directory(index)
                if not rva and not length:return []
                if not rva or length<width:
                    warn("invalid import directory")
                    return []
                output=set()
                terminated=False
                for i in range(min(length//width,256)):
                    try:
                        pos,_=locate(rva+i*width,width)
                        desc=struct.unpack("<"+"I"*(width//4),read_at(pos,width))
                        if not any(desc):
                            terminated=True;break
                        name=desc[1] if delayed else desc[3]
                        if delayed:
                            if desc[0]&~1:
                                warn("unsupported delay-import attributes");continue
                            if not desc[0]&1:
                                name-=imagebase
                        pos,span=locate(name,1)
                        raw=read_at(pos,min(256,span))
                        if b"\0" not in raw:
                            raise ValueError("unterminated import name")
                        dll=raw.split(b"\0",1)[0].decode("ascii")
                        if not re.fullmatch(r"[A-Za-z0-9_.+@-]{1,160}\.(?:dll|sys|exe|drv|ocx)",dll,re.I):
                            raise ValueError("unrecognized import name")
                        output.add(dll.casefold())
                        if include_symbols:imported_symbols(desc,dll,delayed)
                    except (ValueError,UnicodeError,struct.error):
                        warn("partial import table (invalid or unmapped entry)")
                if not terminated:
                    warn("import table truncated or scan limit reached")
                return sorted(output)
            report["imports"]=names(1,20,False)
            report["delay_imports"]=names(13,32,True)
            if include_exports:report["exports"]=export_table()
            if include_resources:
                base,length=directory(2)
                if base or length:
                    for resource_type in (16,24):
                        try:
                            for blob in _resource_blobs(rva_bytes,base,length,resource_type):
                                if resource_type==16:
                                    for key,value in _version_fields(blob).items():
                                        report["version_fields"].setdefault(key,value)
                                else:
                                    desc,nsis=_manifest_facts(blob)
                                    if desc and not report["manifest_description"]:report["manifest_description"]=desc
                                    for fact in _installer_facts({},desc,nsis):
                                        if fact not in report["installer_indicators"]:report["installer_indicators"].append(fact)
                        except (ValueError,UnicodeError,struct.error):
                            warn("partial or malformed PE resource metadata")
                    for fact in _installer_facts(report["version_fields"],report["manifest_description"],False):
                        if fact not in report["installer_indicators"]:report["installer_indicators"].append(fact)
            clr,length=directory(14)
            if clr or length:
                try:
                    if not clr or length<72:raise ValueError("invalid CLR directory")
                    pos,_=locate(clr,72)
                    header=read_at(pos,72)
                    if struct.unpack_from("<I",header)[0]<72:raise ValueError("invalid CLR header")
                    report["clr_header"]=True
                    report["clr_flags"]=f"0x{struct.unpack_from('<I',header,16)[0]:08x}"
                except (ValueError,struct.error):
                    warn("CLR directory present but header could not be validated")
    except (OSError,ValueError,struct.error) as exc:
        warn(str(exc))
    return finish()

def korean_summary(report):
    lines=[f"Whisper PE 구조 검사: { {'parsed':'헤더 확인','partial':'일부 정보만 확인','invalid':'유효 헤더 확인 실패'}[report['state']] }",
           f"아키텍처: {report['architecture'] or '?'} / {report['bits'] or '?'} bit",
           f"서브시스템: {report['subsystem'] or '?'}",
           f"헤더 OS / 서브시스템 버전: {report['os_header_version'] or '?'} / {report['subsystem_version'] or '?'} (실제 최소 OS 보장 아님)",
           "CLR 헤더: "+("확인됨" if report["clr_header"] else "미확인"),
           "직접 DLL: "+(", ".join(report["imports"][:35]) or "확인된 목록 없음"),
           "지연 로딩 DLL: "+(", ".join(report["delay_imports"][:35]) or "확인된 목록 없음"),
           "호환성 분류: "+(", ".join(report["indicators"]) or "특정 의존성 확인 안 됨")]
    if report.get("version_fields"):
        lines+=["","PE 버전 리소스 (제작자 기입 정보; 인증 아님):"]
        lines += [key+": "+value for key,value in report["version_fields"].items()]
    if report.get("installer_indicators"):
        lines+=["","설치 파일 탐지 근거:"]+report["installer_indicators"]
    if report.get("import_symbols"):
        lines+=["","정적 요청 함수 (이름/ordinal):"]
        for row in report["import_symbols"][:20]:
            display=", ".join("#"+str(v) if isinstance(v,int) else v for v in row["symbols"][:12])
            lines.append(row["dll"]+(" (지연)" if row["delayed"] else "")+": "+(display or "확인 불가")+(" …" if len(row["symbols"])>12 or not row["complete"] else ""))
    if report["warnings"]:lines+=["", "분석 경고:"]+report["warnings"]
    if report["recommendations"]:lines+=["","권장 확인 사항 (정적 분석 근거):"]+report["recommendations"]
    lines+=["","실제 호환성, 안전성, 동적 DLL, 웹 설치 페이로드 및 누락 여부를 보장하지 않습니다."]
    return lines
