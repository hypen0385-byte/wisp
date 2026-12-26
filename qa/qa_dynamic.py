"""Local-only test: a benign PE downloads another benign PE via HTTP and starts it.
Files created only inside a disposable Wine prefix. No external network.
"""
import pathlib,struct,subprocess,tempfile,shutil,time,threading,http.server,tkinter as tk
from unittest.mock import patch
import core
from wisp import App
P=pathlib.Path
def build(path,code,imports,strings):
    asm=".text\n.global _start\n_start:\n"+code+"\n.org 0x1000\n"
    for i,(dll,funcs) in enumerate(imports):
        asm+=f".long ilt_{i}-_start+0x1000,0,0,name_{i}-_start+0x1000,iat_{i}-_start+0x1000\n"
    asm+=".fill 20,1,0\n.balign 8\n"
    for i,(dll,funcs) in enumerate(imports):
        asm+=f"ilt_{i}:\n"
        for fn in funcs:asm+=f".quad hint_{fn}-_start+0x1000\n"
        asm+=".quad 0\n"
    for i,(dll,funcs) in enumerate(imports):
        asm+=f"iat_{i}:\n"
        for fn in funcs:asm+=f"iat_{fn}: .quad hint_{fn}-_start+0x1000\n"
        asm+=".quad 0\n"
        asm+=f'name_{i}: .asciz "{dll}"\n.balign 8\n'
        for fn in funcs:asm+=f'.balign 2\nhint_{fn}: .short 0\n.asciz "{fn}"\n'
    for key,value in strings.items():asm+=key+": .byte "+",".join(map(str,value.encode()+b"\0"))+"\n"
    src=path.with_suffix(".s");obj=path.with_suffix(".o");raw=path.with_suffix(".raw")
    src.write_text(asm);subprocess.run(["as","--64",str(src),"-o",str(obj)],check=True);subprocess.run(["objcopy","-O","binary","-j",".text",str(obj),str(raw)],check=True)
    data=raw.read_bytes();text=data[:4096];idata=data[4096:];pad=lambda b:b+b"\0"*((-len(b))%512);idata_raw=pad(idata)
    h=bytearray(512);h[:2]=b"MZ";struct.pack_into("<I",h,60,0x80);h[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",h,0x84,0x8664,2,0,0,0,0xf0,0x22)
    o=0x98;struct.pack_into("<HBBIIIIIQII",h,o,0x20b,1,0,len(text),len(idata_raw),0,0x1000,0x1000,0x140000000,0x1000,0x200)
    struct.pack_into("<HHHHHHI",h,o+40,6,0,0,0,6,0,0);struct.pack_into("<IIIHH",h,o+56,((0x2000+len(idata)+4095)//4096)*4096,0x200,0,3,0x100)
    struct.pack_into("<QQQQII",h,o+72,0x100000,0x1000,0x100000,0x1000,0,16)
    struct.pack_into("<II",h,o+120,0x2000,(len(imports)+1)*20)
    sec=o+240
    struct.pack_into("<8sIIIIIIHHI",h,sec,b".text",len(text),0x1000,len(text),0x200,0,0,0,0,0x60000020)
    struct.pack_into("<8sIIIIIIHHI",h,sec+40,b".idata",len(idata),0x2000,len(idata_raw),0x1200,0,0,0,0,0xc0000040)
    path.write_bytes(h+text+idata_raw)

def main():
    have=int(next(x.split()[1] for x in open("/proc/meminfo") if x.startswith("MemAvailable:")))*1024
    if have<2.5*1024**3 or shutil.disk_usage("/dev/shm").free<2.5*1024**3:
        print("SKIP: RAM constraints");return
    dest=r"C:\Program Files\WispOnlineQA\DynamicApp.exe";directory=r"C:\Program Files\WispOnlineQA";marker=directory+r"\child.ok"
    child_code=r"""
    subq $72,%rsp
    leaq mark(%rip),%rcx
    movl $0x40000000,%edx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    movq $2,32(%rsp)
    movq $0x80,40(%rsp)
    movq $0,48(%rsp)
    call *iat_CreateFileA(%rip)
    cmpq $-1,%rax
    je fail
    movq %rax,%rcx
    call *iat_CloseHandle(%rip)
    xorl %ecx,%ecx
    call *iat_ExitProcess(%rip)
fail:
    movl $1,%ecx
    call *iat_ExitProcess(%rip)
    int3
"""
    install_code=r"""
    subq $72,%rsp
    leaq directory(%rip),%rcx
    xorl %edx,%edx
    call *iat_CreateDirectoryA(%rip)
    xorl %ecx,%ecx
    leaq url(%rip),%rdx
    leaq destination(%rip),%r8
    xorl %r9d,%r9d
    movq $0,32(%rsp)
    call *iat_URLDownloadToFileA(%rip)
    testl %eax,%eax
    jnz fail
    leaq command(%rip),%rcx
    movl $1,%edx
    call *iat_WinExec(%rip)
    cmpl $31,%eax
    jbe fail
    xorl %ecx,%ecx
    call *iat_ExitProcess(%rip)
fail:
    movl $1,%ecx
    call *iat_ExitProcess(%rip)
    int3
"""
    hits=[]
    with tempfile.TemporaryDirectory(prefix="wisp55-qa-",dir="/dev/shm") as tmp:
        data=P(tmp);child=data/"fixture-child.exe"
        build(child,child_code,[("KERNEL32.dll",["CreateFileA","CloseHandle","ExitProcess"])],{"mark":marker})
        payload=child.read_bytes()
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path!="/app.exe":self.send_error(404);return
                hits.append(self.path);self.send_response(200);self.send_header("Content-Type","application/octet-stream");self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
            def log_message(self,*a):pass
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            setup=data/"websetup.exe"
            build(setup,install_code,[("URLMON.dll",["URLDownloadToFileA"]),("KERNEL32.dll",["CreateDirectoryA","WinExec","ExitProcess"])],{"directory":directory,"url":f"http://127.0.0.1:{server.server_port}/app.exe","destination":dest,"command":'"'+dest+'"'})
            a=core.new_app(setup,"Online installer QA")
            prefix=core.preflight(a,data);prefix.parent.mkdir(parents=True)
            core.atomic_json(data/"library.json",[a]);root=tk.Tk();app=App(root,data,data/"legacy");a=app.apps[0];app.selected=a["id"];app.refresh()
            env=core.env_for(a,data);env["WINEDLLOVERRIDES"]+=";mscoree,mshtml,winemenubuilder.exe=";env["WINEDEBUG"]="-all"
            opened=[]
            app.installed_dialog=lambda a,paths,automatic=False,complete=True:opened.append((paths,automatic,complete))
            try:
                # Approve only this self-authored local test installer, not any user file.
                with patch("core.env_for",return_value=env),patch("tkinter.messagebox.askyesno",return_value=True):
                    app.run();until=time.monotonic()+75
                    while time.monotonic()<until and (app.jobs or not opened):root.update();time.sleep(.06)
                    assert not app.jobs,"installer timed out"
                    target=prefix/"drive_c/Program Files/WispOnlineQA/DynamicApp.exe"
                    assert a["last_exit"]==0,(a["last_exit"],core.tail(core.log_path(a,data))[-1000:])
                    assert a["last_installer_result"]["child_wait"]=="confirmed" and a["last_installer_result"]["candidate_count"]>=1
                    assert hits, "no local HTTP download"
                    assert target.read_bytes()==payload, "downloaded PE mismatch"
                    assert (target.parent/"child.ok").is_file(),"child process did not execute in same prefix"
                    assert opened and opened[0][1] and target in opened[0][0],opened
                    assert a["file"]==str(setup.resolve()),"candidate incorrectly auto-connected"
                    core.link_installed(a,target,data);app.save();app.refresh()
                    assert core.prefix_for(a,data)==prefix and a["installer_file"]==str(setup.resolve())
                    # Re-run the candidate only after explicitly selecting/linking it.
                    (target.parent/"child.ok").unlink()
                    app.run();until=time.monotonic()+25
                    while app.jobs and time.monotonic()<until:root.update();time.sleep(.05)
                    assert not app.jobs and a["last_exit"]==0 and (target.parent/"child.ok").is_file()
                    print("Actual Wisp GUI -> Wine URLMon local HTTP EXE download -> child EXE launched in same prefix -> candidate discovered -> re-run confirmed: PASS",flush=True)
            finally:
                subprocess.run(["wineserver","-k"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False)
                root.destroy()
        finally:server.shutdown();server.server_close()
if __name__=="__main__":main()
