"""GUI direct engine configuration, explicit launch and protected Bottle selection."""
import os,pathlib,shutil,tempfile,time,subprocess,tkinter as tk
from tkinter import ttk
from unittest.mock import patch
from tests.qa.qa_dynamic import build
import core
from wisp import App
def descendants(w):
    for child in w.winfo_children():
        yield child
        yield from descendants(child)
def main():
    have=int(next(x.split()[1] for x in open("/proc/meminfo") if x.startswith("MemAvailable:")))*1024
    if have<2.3*1024**3 or shutil.disk_usage("/dev/shm").free<2.5*1024**3:
        print("SKIP: RAM constraints");return
    rows=core.engine_inventory()
    alt=next((r for r in rows if r["kind"]=="wine" and "wine-12" in r["name"]),None)
    if not alt:print("SKIP: alternate runner unavailable");return
    with tempfile.TemporaryDirectory(prefix="wisp-selector-qa-",dir="/dev/shm") as tmp:
        d=pathlib.Path(tmp);exe=d/"fixture.exe"
        build(exe,"subq $40,%rsp\nxorl %ecx,%ecx\ncall *iat_ExitProcess(%rip)\nint3",[("KERNEL32.dll",["ExitProcess"])],{})
        a=core.new_app(exe,"Selector fixture");a["runner"]="wine";core.atomic_json(d/"library.json",[a])
        root=tk.Tk();app=App(root,d,d/"legacy");env=None
        try:
            app.selected=a["id"];app.refresh();root.update()
            app.engine_dialog(app.apps[0],core.engine_choices(a,rows,app.apps,d),True);root.update()
            w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
            tree=next(x for x in w.winfo_children() if isinstance(x,ttk.Treeview))
            choice=next(i for i in tree.get_children() if tree.item(i)["text"]==alt["name"])
            tree.selection_set(choice)
            button=next(x for x in descendants(w) if isinstance(x,ttk.Button) and x.cget("text")=="선택 엔진 적용")
            with patch("tkinter.messagebox.askyesno",return_value=True):button.invoke()
            assert len(app.apps)==1
            selected=app.selected_app();assert selected["id"]==a["id"] and selected["runner"]==alt["value"]
            prefix=core.prefix_for(selected,d);assert not prefix.exists() and not app.jobs
            env=core.env_for(selected,d);env["WINEDLLOVERRIDES"]+=";mscoree,mshtml,winemenubuilder.exe=";env["WINEDEBUG"]="-all"
            with patch("core.env_for",return_value=env),patch("tkinter.messagebox.askyesno",return_value=True):
                app.run();deadline=time.monotonic()+90
                while app.jobs and time.monotonic()<deadline:root.update();time.sleep(.06)
            assert not app.jobs and selected["last_exit"]==0
            assert prefix.exists() and not core.engine_switchable(selected,d)
            print("Actual GUI direct engine selection and Wine 12 fixture execution: PASS, same app ID, no premature prefix",flush=True)
            # Mock the absent Bottles install/list only; real GUI selection, no external launch.
            with patch("core.bottles_catalog",return_value=["Existing QA Bottle"]),patch("core.external_base",return_value=["bottles-cli"]),patch("tkinter.messagebox.askyesno",return_value=True):
                app.engine_dialog(selected,rows+[{"kind":"external","name":"Bottles","value":"Bottles"}],True);root.update()
                w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
                tree=next(x for x in w.winfo_children() if isinstance(x,ttk.Treeview))
                row=next(i for i in tree.get_children() if tree.item(i)["text"]=="Bottles")
                tree.selection_set(row)
                next(x for x in descendants(w) if isinstance(x,ttk.Button) and x.cget("text")=="선택 엔진 적용").invoke()
                deadline=time.monotonic()+5;picker=None
                while time.monotonic()<deadline:
                    root.update()
                    picker=next((x for x in w.winfo_children() if isinstance(x,tk.Toplevel)),None)
                    if picker:break
                    time.sleep(.03)
                assert picker
                next(x for x in picker.winfo_children() if isinstance(x,ttk.Button) and x.cget("text")=="연결").invoke()
                assert len(app.apps)==2 and app.apps[-1]["backend"]=="Bottles" and app.apps[-1]["bottle"]=="Existing QA Bottle"
                assert prefix.exists() and not app.jobs
                print("GUI Bottles existing-bottle picker and link only: PASS (mocked API, Bottles not installed)",flush=True)
        finally:
            if env:subprocess.run([core.wineserver_for(selected),"-k"],env=env,capture_output=True,timeout=12)
            root.destroy()
if __name__=="__main__":main()
