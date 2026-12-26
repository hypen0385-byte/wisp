"""GUI smoke for native Python and Flatpak rows; no Flatpak app is actually run."""
import pathlib,tempfile,time,tkinter as tk
from tkinter import ttk
from unittest.mock import patch
import core,formats
from wisp import App
with tempfile.TemporaryDirectory(prefix="wisp-local-qa-") as tmp:
    d=pathlib.Path(tmp); script=d/"hello.py";script.write_text("print('WISP_NATIVE_QA_OK')")
    a=core.new_app(script,"Native fixture")
    flat=core.new_local("Flatpak","org.example.Editor","Flatpak fixture")
    core.atomic_json(d/"library.json",[a,flat])
    root=tk.Tk()
    try:
        app=App(root,d,d/"legacy")
        app.selected=flat["id"];app.refresh();root.update()
        assert app.tree.item(flat["id"])["values"][-1]=="Flatpak",app.tree.item(flat["id"])
        def descendants(w):
            for child in w.winfo_children():
                yield child;yield from descendants(child)
        advanced=next(w for w in descendants(root) if isinstance(w,ttk.Menubutton))
        menu=root.nametowidget(str(advanced.cget("menu")))
        menu.invoke # menu exists; invoke only postcommand to populate without selecting commands
        root.tk.call(menu.cget("postcommand"))
        assert menu.index("end")==9
        app.selected=a["id"];app.refresh();root.update()
        with patch("tkinter.messagebox.askyesno",return_value=True):
            app.run()
        until=time.monotonic()+10
        while app.jobs and time.monotonic()<until:
            root.update();time.sleep(.03)
        assert not app.jobs
        result=next(x for x in core.load_apps(d) if x["id"]==a["id"])
        assert result["runs"]==1 and result["last_exit"]==0
        assert "WISP_NATIVE_QA_OK" in core.tail(core.log_path(result,d))
        print("GUI local Python execution and Flatpak row + advanced actions: PASS")
    finally:root.destroy()
