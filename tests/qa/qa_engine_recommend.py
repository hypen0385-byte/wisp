"""Live GUI evidence against actual installed Wine DLLs; inert PE never executes."""
import pathlib,tempfile,tkinter as tk,time
from tkinter import ttk
from unittest.mock import patch
import core
from tests.qa.qa_dynamic import build
from wisp import App

def children(w):
    for x in w.winfo_children():yield x;yield from children(x)

def wait(root,check,timeout=20):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        root.update()
        if check():return True
        time.sleep(.04)
    return False
with tempfile.TemporaryDirectory(prefix="wisp-recommend-") as tmp:
    d=pathlib.Path(tmp);exe=d/"api-fixture.exe"
    build(exe,"subq $40,%rsp\nxorl %ecx,%ecx\ncall *iat_ExitProcess(%rip)\nint3",[("KERNEL32.dll",["ExitProcess","CopyFile2"])],{})
    inv=core.engine_inventory();alt=next((r for r in inv if r["kind"]=="wine" and "wine-12" in r["name"]),None)
    assert alt,"Expected installed Wine12"
    root=tk.Tk()
    try:
        app=App(root,d/"library",d/"legacy");a=app.register_file(exe);root.update()
        app.engine_dialog(a,core.engine_choices(a,inv,app.apps,app.data),True);root.update()
        w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
        tree=next(x for x in w.winfo_children() if isinstance(x,ttk.Treeview))
        cur=next(i for i in tree.get_children() if tree.item(i)["text"]==core.engine_label("wine"))
        recommended=next(i for i in tree.get_children() if tree.item(i)["text"]==alt["name"])
        assert tree.selection()==(cur,)
        api=next(x for x in children(w) if isinstance(x,ttk.Button) and x.cget("text")=="API 함수 비교")
        assert wait(root,lambda:str(api.cget("state"))=="normal"),"analysis timed out"
        assert "검토 +1" in tree.item(recommended,"values")[2],tree.item(recommended)
        assert "미선언 1" in tree.item(cur,"values")[2]
        assert "whisper-lead" in tree.item(recommended,"tags")
        assert tree.selection()==(cur,),"async recommendations must not change selection"
        for control in (tree,api,*[x for x in children(w) if isinstance(x,ttk.Button)]):
            assert control.winfo_ismapped() and control.winfo_rooty()+control.winfo_height()<=w.winfo_rooty()+w.winfo_height(),(str(control),control.winfo_ismapped(),control.winfo_height(),control.winfo_reqheight(),control.winfo_rooty(),w.winfo_rooty(),w.winfo_height())
        # Optional visual check of only the synthetic test window, not user desktop.
        try:
            from Xlib import display,X
            from PIL import Image
            disp=display.Display();win=disp.create_resource_object("window",w.winfo_id());geo=win.get_geometry()
            pic=win.get_image(0,0,geo.width,geo.height,X.ZPixmap,0xffffffff)
            Image.frombytes("RGB",(geo.width,geo.height),pic.data,"raw","BGRX").save("wisp566-engine-preview.png")
            disp.close()
        except Exception:pass
        assert not app.jobs and not core.prefix_for(a,app.data).exists()
        # Detailed report reuses the computed result. No second comparison or execution.
        with patch("core.compare_engine_exports",side_effect=AssertionError("must reuse cached result")):
            api.invoke();root.update()
            child=next(x for x in w.winfo_children() if isinstance(x,tk.Toplevel))
            def descendants(w):
                for x in w.winfo_children():yield x;yield from descendants(x)
            body=next(x for x in descendants(child) if isinstance(x,tk.Text)).get("1.0","end")
            assert "Whisper 우선 검토 후보" in body and "CopyFile2" in body
            next(x for x in child.winfo_children() if isinstance(x,ttk.Button) and x.cget("text")=="닫기").invoke()
        tree.selection_set(recommended);root.update()
        with patch("tkinter.messagebox.askyesno",return_value=True):
            next(x for x in children(w) if isinstance(x,ttk.Button) and x.cget("text")=="선택 엔진 적용").invoke()
        assert app.selected_app()["runner"]==alt["value"] and not app.jobs and not core.prefix_for(a,app.data).exists()
        print("Actual installed Wine DLL API recommendation, unchanged selection, cached details, confirmed engine change, no execution/prefix: PASS")
        selected=app.selected_app();app.engine_dialog(selected,core.engine_choices(selected,inv,app.apps,app.data),True);root.update()
        w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
        api=next(x for x in children(w) if isinstance(x,ttk.Button) and x.cget("text")=="API 함수 비교")
        assert wait(root,lambda:str(api.cget("state"))=="normal")
        exe.write_bytes(exe.read_bytes()+b"changed")
        with patch.object(app,"error") as err,patch("tkinter.messagebox.askyesno") as confirm:
            next(x for x in children(w) if isinstance(x,ttk.Button) and x.cget("text")=="선택 엔진 적용").invoke()
            assert err.called and "변경" in str(err.call_args.args[0]);confirm.assert_not_called()
        assert app.selected_app()["runner"]==alt["value"] and not app.jobs
        print("Source modification after analysis prevents stale engine selection: PASS")
    finally:
        for token in root.tk.splitlist(root.tk.call("after","info")):root.after_cancel(token)
        root.destroy()
