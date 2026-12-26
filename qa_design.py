"""Exercise actual Tk file chooser (default EXE, other formats still selectable)."""
import pathlib,tempfile,tkinter as tk,traceback
from tkinter import filedialog
from unittest.mock import patch
from Xlib import display,X
from PIL import Image
from wisp import App,FILE_TYPES
with tempfile.TemporaryDirectory(prefix="wisp-design-qa-") as tmp:
    d=pathlib.Path(tmp)
    for n in ["a.exe","B.EXE","mixed.ExE","setup.msi","package.deb","notes.txt"]:
        (d/n).write_text("not executed")
    root=tk.Tk();app=App(root,d/"library",d/"legacy")
    try:
        root.update()
        for page,button in app.nav_buttons:
            button.invoke();root.update()
            assert app.nb.select()==str(page)
            assert button.cget("style")=="Active.Nav.TButton"
        app.nav_buttons[0][1].invoke();root.update()
        failures=[]
        actual_options=app.file_picker_options
        def scoped(title):
            return dict(actual_options(title),initialdir=str(d))
        def actual_canvas_names():
            todo=[".__tk_filedialog"];names=set()
            while todo:
                widget=todo.pop()
                todo.extend(root.tk.splitlist(root.tk.call("winfo","children",widget)))
                if root.tk.call("winfo","class",widget)=="Canvas":
                    for item in root.tk.splitlist(root.tk.call(widget,"find","all")):
                        if root.tk.call(widget,"type",item)=="text":
                            names.add(root.tk.call(widget,"itemcget",item,"-text"))
            return names
        def inspect_dialog(switch=False,capture=False):
            try:
                root.update_idletasks()
                names=actual_canvas_names()
                assert {"a.exe","B.EXE","mixed.ExE"}<=names,names
                assert not {"setup.msi","package.deb","notes.txt"}&names,names
                if capture:
                    id_=int(root.tk.call("winfo","id",".__tk_filedialog"),16)
                    disp=display.Display()
                    win=disp.create_resource_object("window",id_);geo=win.get_geometry()
                    pic=win.get_image(0,0,geo.width,geo.height,X.ZPixmap,0xffffffff)
                    Image.frombytes("RGB",(geo.width,geo.height),pic.data,"raw","BGRX").save("wisp-filepicker-preview.png")
                    disp.close()
                if switch:
                    menu=root.tk.call("set","::tk::dialog::file::__tk_filedialog(typeMenu)")
                    root.tk.call(menu,"invoke",1);root.update_idletasks()
                    names=actual_canvas_names()
                    assert "setup.msi" in names and "a.exe" not in names,names
            except Exception as e:failures.append(traceback.format_exc())
            finally:root.tk.call("::tk::dialog::file::CancelCmd",".__tk_filedialog")
        with patch.object(app,"file_picker_options",side_effect=scoped):
            root.after(300,lambda:inspect_dialog(True,True));app.add()
            root.after(300,inspect_dialog);app.quick_add()
        assert not failures,failures
        assert not app.apps and not app.jobs
        print("Actual file picker: EXE only at open, mixed-case exe, MSI filter selectable, next open resets EXE; navigation PASS")
    finally:root.destroy()
