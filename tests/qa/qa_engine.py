"""Actual GUI alternate-engine fixture, fresh RAM-only prefix; no user executables."""
import os,pathlib,shutil,subprocess,tempfile,time,tkinter as tk
from tkinter import ttk
from unittest.mock import patch
from tests.qa.qa_dynamic import build
import core
from wisp import App
def main():
    have=int(next(x.split()[1] for x in open("/proc/meminfo") if x.startswith("MemAvailable:")))*1024
    if have<2.3*1024**3 or shutil.disk_usage("/dev/shm").free<2.5*1024**3:
        print("SKIP: RAM constraints");return
    rows=core.engine_inventory()
    target=os.environ.get("WISP_QA_ENGINE","wine-12")
    alt=next((r for r in rows if r["kind"]=="wine" and target in r["name"]),None)
    if not alt:print("SKIP: alternate runner unavailable");return
    with tempfile.TemporaryDirectory(prefix="wisp-engine-qa-",dir="/dev/shm") as tmp:
        data=pathlib.Path(tmp);exe=data/"fixture.exe"
        build(exe,"subq $40,%rsp\nxorl %ecx,%ecx\ncall *iat_ExitProcess(%rip)\nint3",
              [("KERNEL32.dll",["ExitProcess"])],{})
        original=core.new_app(exe,"Engine fixture"); original["runner"]="wine"
        old_prefix=core.prefix_for(original,data);old=dict(original)
        core.atomic_json(data/"library.json",[original])
        root=tk.Tk();app=App(root,data,data/"legacy")
        try:
            app.selected=original["id"];app.refresh();root.update()
            app.engine_dialog(app.apps[0],rows);root.update()
            w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
            tree=next(x for x in w.winfo_children() if isinstance(x,ttk.Treeview))
            choice=next(i for i in tree.get_children() if tree.item(i)["text"]==alt["name"])
            tree.selection_set(choice)
            button=next(x for x in w.winfo_children() if isinstance(x,ttk.Button) and x.cget("text")=="별도 앱 등록")
            with patch("tkinter.messagebox.askyesno",return_value=True):button.invoke()
            assert len(app.apps)==2 and app.apps[0]==old
            variant=app.apps[-1];prefix=core.prefix_for(variant,data)
            assert variant["runner"]==alt["value"] and prefix!=old_prefix and not prefix.exists()
            assert not app.jobs and not old_prefix.exists()
            env=core.env_for(variant,data);env["WINEDLLOVERRIDES"]+=";mscoree,mshtml,winemenubuilder.exe=";env["WINEDEBUG"]="-all"
            try:
                with patch("core.env_for",return_value=env),patch("tkinter.messagebox.askyesno",return_value=True):
                    app.run();until=time.monotonic()+90
                    while app.jobs and time.monotonic()<until:root.update();time.sleep(.06)
                    assert not app.jobs,"alternate engine timeout"
                    assert variant["last_exit"]==0,(variant.get("last_exit"),core.tail(core.log_path(variant,data))[-1200:])
                    assert (prefix/"system.reg").is_file() and not old_prefix.exists()
                    assert app.apps[0]==old
                    assert variant["last_attempt"]["exit"]==0
                    assert variant["last_attempt"]["identity"]==core.attempt_identity(variant)
                    assert variant["runs"]==1
                    chosen=core.engine_choices(original,rows,app.apps,data)
                    recorded=next(x for x in chosen if x["value"]==alt["value"])
                    assert recorded["existing_id"]==variant["id"] and recorded["rank"]==0
                    app.selected=original["id"];app.refresh();root.update()
                    app.engine_dialog(app.apps[0],chosen);root.update()
                    w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
                    tree=next(x for x in w.winfo_children() if isinstance(x,ttk.Treeview))
                    choice=next(i for i in tree.get_children() if tree.item(i)["text"]==alt["name"])
                    assert "종료 0" in tree.item(choice)["values"][1]
                    tree.selection_set(choice)
                    button=next(x for x in w.winfo_children() if isinstance(x,ttk.Button) and x.cget("text")=="별도 앱 등록")
                    button.invoke()
                    assert len(app.apps)==2 and app.selected_app()["id"]==variant["id"]
                    assert not app.jobs and not old_prefix.exists()
                    print("GUI observed exit record ranked first and existing environment reused without execution: PASS",flush=True)
                    print(f"GUI alternate {alt['name']} execution in a fresh prefix: PASS; original untouched",flush=True)
            finally:
                subprocess.run([core.wineserver_for(variant),"-k"],env=env,capture_output=True,timeout=12)
        finally:root.destroy()
if __name__=="__main__":main()
