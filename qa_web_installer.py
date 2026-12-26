"""Local-only benign WinHTTP fixture. Builds minimal PE using installed GNU as/objcopy.
No external endpoints, no third-party files, no security bypass, no fixture distribution.
"""
import core, os, pathlib, struct, subprocess, tempfile, shutil, threading, http.server, tkinter as tk, time
from unittest.mock import patch
from wisp import App
P=pathlib.Path
def build_fixture(path,port,secure=False,hostname="127.0.0.1"):
    functions=["WinHttpSetOption","WinHttpOpen","WinHttpConnect","WinHttpOpenRequest","WinHttpSendRequest","WinHttpReceiveResponse","WinHttpReadData","WinHttpCloseHandle"]
    tls_setup="""
    movq %r12,%rcx
    movl $84,%edx
    leaq tls_protocols(%rip),%r8
    movl $4,%r9d
    call *iat_WinHttpSetOption(%rip)
    testl %eax,%eax
    jz fail
""" if secure else ""
    asm=f"""
.text
.global _start
_start:
    subq $72, %rsp
    leaq agent(%rip), %rcx
    movl $1, %edx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    movq $0,32(%rsp)
    call *iat_WinHttpOpen(%rip)
    testq %rax,%rax
    jz fail
    movq %rax,%r12
    {tls_setup}
    movq %r12,%rcx
    leaq host(%rip),%rdx
    movl ${port},%r8d
    xorl %r9d,%r9d
    call *iat_WinHttpConnect(%rip)
    testq %rax,%rax
    jz fail
    movq %rax,%r13
    movq %r13,%rcx
    leaq verb(%rip),%rdx
    leaq url(%rip),%r8
    xorl %r9d,%r9d
    movq $0,32(%rsp)
    movq $0,40(%rsp)
    movq ${0x800000 if secure else 0},48(%rsp)
    call *iat_WinHttpOpenRequest(%rip)
    testq %rax,%rax
    jz fail
    movq %rax,%r14
    movq %r14,%rcx
    xorl %edx,%edx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    movq $0,32(%rsp)
    movq $0,40(%rsp)
    movq $0,48(%rsp)
    call *iat_WinHttpSendRequest(%rip)
    testl %eax,%eax
    jz fail
    movq %r14,%rcx
    xorl %edx,%edx
    call *iat_WinHttpReceiveResponse(%rip)
    testl %eax,%eax
    jz fail
    movq %r14,%rcx
    leaq buf(%rip),%rdx
    movl $32,%r8d
    leaq readcount(%rip),%r9
    call *iat_WinHttpReadData(%rip)
    testl %eax,%eax
    jz fail
    cmpl $8, readcount(%rip)
    jne fail
    movabsq $0x4b4f323550534957,%rax
    cmpq %rax,buf(%rip)
    jne fail
    movq %r14,%rcx
    call *iat_WinHttpCloseHandle(%rip)
    movq %r13,%rcx
    call *iat_WinHttpCloseHandle(%rip)
    movq %r12,%rcx
    call *iat_WinHttpCloseHandle(%rip)
    xorl %ecx,%ecx
    call *iat_ExitProcess(%rip)
fail:
    call *iat_GetLastError(%rip)
    leaq tlsmsg_ca(%rip),%r15
    cmpl $12045,%eax
    je tlsfail
    leaq tlsmsg_cert(%rip),%r15
    cmpl $12175,%eax
    je tlsfail
    leaq tlsmsg_cn(%rip),%r15
    cmpl $12038,%eax
    je tlsfail
    leaq tlsmsg_channel(%rip),%r15
    cmpl $12157,%eax
    je tlsfail
    movl $1,%ecx
    call *iat_ExitProcess(%rip)
tlsfail:
    movl $-11,%ecx
    call *iat_GetStdHandle(%rip)
    movq %rax,%rcx
    movq %r15,%rdx
    movl $20,%r8d
    leaq readcount(%rip),%r9
    movq $0,32(%rsp)
    call *iat_WriteFile(%rip)
    movl $42,%ecx
    call *iat_ExitProcess(%rip)
    int3
.org 0x1000
import_desc:
    .long ilt_winhttp-_start+0x1000,0,0,name_winhttp-_start+0x1000,iat_winhttp-_start+0x1000
    .long ilt_kernel-_start+0x1000,0,0,name_kernel-_start+0x1000,iat_kernel-_start+0x1000
    .fill 20,1,0
.balign 8
ilt_winhttp:
"""
    for fn in functions:asm+=f".quad hint_{fn}-_start+0x1000\n"
    kernel=["ExitProcess","GetLastError","GetStdHandle","WriteFile"]
    asm+=".quad 0\nilt_kernel:\n"+"".join(f".quad hint_{fn}-_start+0x1000\n" for fn in kernel)+".quad 0\niat_winhttp:\n"
    for fn in functions:asm+=f"iat_{fn}: .quad hint_{fn}-_start+0x1000\n"
    asm+=".quad 0\niat_kernel:\n"+"".join(f"iat_{fn}: .quad hint_{fn}-_start+0x1000\n" for fn in kernel)+".quad 0\nname_winhttp: .asciz \"WINHTTP.dll\"\nname_kernel: .asciz \"KERNEL32.dll\"\n"
    for fn in functions+kernel:asm+=f".balign 2\nhint_{fn}: .short 0\n.asciz \"{fn}\"\n"
    for name,val in [("agent","WispQA"),("host",hostname),("verb","GET"),("url","/payload")]:
        asm+=name+": .short "+",".join(str(ord(c)) for c in val)+",0\n"
    asm+='tlsmsg_ca: .ascii "WinHTTP error 12045\\n"\ntlsmsg_cert: .ascii "WinHTTP error 12175\\n"\ntlsmsg_cn: .ascii "WinHTTP error 12038\\n"\ntlsmsg_channel: .ascii "WinHTTP error 12157\\n"\n.balign 8\nbuf: .fill 32,1,0\nreadcount: .long 0\ntls_protocols: .long 0x800\n'
    src=path.with_suffix(".s");obj=path.with_suffix(".o");raw=path.with_suffix(".raw")
    src.write_text(asm);subprocess.run(["as","--64",str(src),"-o",str(obj)],check=True);subprocess.run(["objcopy","-O","binary","-j",".text",str(obj),str(raw)],check=True)
    data=raw.read_bytes();text=data[:4096];idata=data[4096:];pad=lambda b:b+b"\0"*((-len(b))%512);idata_raw=pad(idata)
    h=bytearray(512);h[:2]=b"MZ";struct.pack_into("<I",h,60,0x80);h[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",h,0x84,0x8664,2,0,0,0,0xf0,0x22)
    o=0x98;struct.pack_into("<HBBIIIIIQII",h,o,0x20b,1,0,len(text),len(idata_raw),0,0x1000,0x1000,0x140000000,0x1000,0x200)
    struct.pack_into("<HHHHHHI",h,o+40,6,0,0,0,6,0,0);struct.pack_into("<IIIHH",h,o+56,0x3000,0x200,0,3,0x100)
    struct.pack_into("<QQQQII",h,o+72,0x100000,0x1000,0x100000,0x1000,0,16)
    struct.pack_into("<II",h,o+120,0x2000,60)
    sec=o+240
    struct.pack_into("<8sIIIIIIHHI",h,sec,b".text",len(text),0x1000,len(text),0x200,0,0,0,0,0x60000020)
    struct.pack_into("<8sIIIIIIHHI",h,sec+40,b".idata",len(idata),0x2000,len(idata_raw),0x1200,0,0,0,0,0xc0000040)
    path.write_bytes(h+text+idata_raw)

def main():
    hits=[]
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path!="/payload":self.send_error(404);return
            hits.append(self.path);self.send_response(200);self.send_header("Content-Length","8");self.end_headers();self.wfile.write(b"WISP52OK")
        def log_message(self,*args):pass
    avail=int(next(x.split()[1] for x in open("/proc/meminfo") if x.startswith("MemAvailable:")))*1024
    if avail<2.5*1024**3 or shutil.disk_usage("/dev/shm").free<2.5*1024**3:
        print("SKIP: memory constraints");return
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix="wisp52-qa-",dir="/dev/shm") as tmp:
            data=P(tmp);path=data/"websetup.exe";build_fixture(path,server.server_port)
            assert core.inspect_file(path)==("EXE","x64 (64-bit)")
            assert "WINHTTP.dll" in core.pe_imports(path)
            a=core.new_app(path,"Local Web Installer QA")
            assert core.installer_mode(a)
            prefix=core.preflight(a,data);prefix.parent.mkdir(parents=True)
            core.atomic_json(data/"library.json",[a]);root=tk.Tk();app=App(root,data,data/"legacy");a=app.apps[0];app.selected=a["id"];app.refresh()
            env=core.env_for(a,data);env["WINEDLLOVERRIDES"]="mscoree,mshtml,winemenubuilder.exe=";env["WINEDEBUG"]="-all"
            try:
                with patch("core.env_for",return_value=env),patch("tkinter.messagebox.askyesno",return_value=True):
                    app.run();until=time.monotonic()+50
                    while app.jobs and time.monotonic()<until:root.update();time.sleep(.05)
                    assert not app.jobs,"installer wait timed out"
                    assert a["last_exit"]==0,(a["last_exit"],core.tail(core.log_path(a,data))[-1500:])
                    assert hits==["/payload"],hits
                    print("Actual GUI -> Wine start /wait -> PE WinHTTP local GET -> exit 0 -> history: PASS")
                    state=core.prefix_status(a,data);print("Prefix registry/kernel check",state["complete"],state["arch"])
                    cmd,backup=core.prefix_repair(a,data);before=(backup/"system.reg").is_file();assert before
                    app.start(a,cmd,"prefix-repair")
                    until=time.monotonic()+30
                    while app.jobs and time.monotonic()<until:root.update();time.sleep(.05)
                    assert not app.jobs,"prefix update timed out"
                    assert (prefix/"system.reg").is_file()
                    assert "종료 코드 0" in app.status.get(),app.status.get()
                    print("Wine prefix registry backup + wineboot update EXIT 0: PASS")
            finally:
                subprocess.run(["wineserver","-k"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False);root.destroy()
    finally:server.shutdown();server.server_close()
if __name__=="__main__":main()
