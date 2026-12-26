"""Local benign D3D9 initialization and Wine virtual desktop smoke test."""
import pathlib, struct, subprocess, tempfile, shutil, time, tkinter as tk
from unittest.mock import patch
from wisp import App
import core
P=pathlib.Path
def build_probe(path):
    asm=r"""
.text
.global _start
_start:
    subq $40, %rsp
    movl $32,%ecx
    call *iat_create(%rip)
    testq %rax,%rax
    jz fail
    movq %rax,%rbx
    movq %rax,%rcx
    movq (%rax),%rax
    call *32(%rax)
    testl %eax,%eax
    jz fail
    movq %rbx,%rcx
    movq (%rbx),%rax
    call *16(%rax)
    xorl %ecx,%ecx
    call *iat_exit(%rip)
fail:
    movl $1,%ecx
    call *iat_exit(%rip)
    int3
.org 0x1000
    .long ilt_d3d-_start+0x1000,0,0,name_d3d-_start+0x1000,iat_d3d-_start+0x1000
    .long ilt_kernel-_start+0x1000,0,0,name_kernel-_start+0x1000,iat_kernel-_start+0x1000
    .fill 20,1,0
.balign 8
ilt_d3d: .quad hint_create-_start+0x1000,0
ilt_kernel: .quad hint_exit-_start+0x1000,0
iat_d3d:
iat_create: .quad hint_create-_start+0x1000,0
iat_kernel:
iat_exit: .quad hint_exit-_start+0x1000,0
name_d3d: .asciz "D3D9.dll"
name_kernel: .asciz "KERNEL32.dll"
.balign 2
hint_create: .short 0
.asciz "Direct3DCreate9"
.balign 2
hint_exit: .short 0
.asciz "ExitProcess"
"""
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
    avail=int(next(x.split()[1] for x in open("/proc/meminfo") if x.startswith("MemAvailable:")))*1024
    if avail<2.5*1024**3 or shutil.disk_usage("/dev/shm").free<2.5*1024**3:
        print("SKIP: RAM constraints");return
    with tempfile.TemporaryDirectory(prefix="wisp54-qa-",dir="/dev/shm") as tmp:
        data=P(tmp);path=data/"d3d9probe.exe";build_probe(path)
        a=core.new_app(path,"D3D9 initialization test")
        assert "D3D9.dll" in core.pe_imports(path)
        prefix=core.preflight(a,data);prefix.parent.mkdir(parents=True)
        core.atomic_json(data/"library.json",[a])
        root=tk.Tk();app=App(root,data,data/"legacy");a=app.apps[0];app.selected=a["id"];app.refresh()
        env=core.env_for(a,data);env["WINEDLLOVERRIDES"]+=";mscoree,mshtml,winemenubuilder.exe=";env["WINEDEBUG"]="-all"
        try:
            with patch("core.env_for",return_value=env),patch("tkinter.messagebox.askyesno",return_value=True):
                app.run();until=time.monotonic()+70
                while app.jobs and time.monotonic()<until:root.update();time.sleep(.06)
                assert not app.jobs,"Wine probe timeout"
                assert a["last_exit"]==0,(a["last_exit"],core.tail(core.log_path(a,data))[-1500:])
                print("Actual GUI -> WineD3D Direct3DCreate9 -> GetAdapterCount >= 1 -> exit 0: PASS",flush=True)
                np=prefix/"drive_c/windows/system32/notepad.exe"
                assert np.is_file()
                a.update(file=str(np),desktop="800x600",mode="normal");app.save();app.refresh();app.run()
                wanted="Wisp-"+a["id"][:12];seen=False;until=time.monotonic()+18
                while time.monotonic()<until:
                    root.update();time.sleep(.15)
                    r=subprocess.run(["wmctrl","-l"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
                    if wanted in r.stdout:seen=True;break
                assert seen,"virtual desktop window not detected"
                assert a["id"] in app.jobs and app.jobs[a["id"]][2]=="game"
                app.stop()
                until=time.monotonic()+12
                while app.jobs and time.monotonic()<until:root.update();time.sleep(.07)
                assert not app.jobs,"scoped game stop did not finish"
                print("Actual GUI -> Wine explorer /desktop -> virtual desktop window observed: PASS",flush=True)
        finally:
            subprocess.run(["wineserver","-k"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False)
            until=time.monotonic()+5
            while app.jobs and time.monotonic()<until:root.update();time.sleep(.05)
            root.destroy()
if __name__=="__main__":main()
