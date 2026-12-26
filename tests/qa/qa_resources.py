"""Actual GUI resource and cleanup QA with simulated pressure/no desktop interruptions."""
import pathlib,tempfile,tkinter as tk,time
from tkinter import ttk
from unittest.mock import patch
from Xlib import display,X
from PIL import Image
from wisp import App
import core
from tests.test_pecheck import fixture
with tempfile.TemporaryDirectory(prefix="wisp-resource-qa-") as tmp:
    d=pathlib.Path(tmp);p=d/"lost.exe";p.write_bytes(fixture());missing=core.new_app(p);p.unlink()
    q=d/"present.exe";q.write_bytes(fixture());present=core.new_app(q)
    prefix=core.prefix_for(missing,d);prefix.mkdir(parents=True);(prefix/"marker").write_text("preserved")
    core.atomic_json(d/"library.json",[missing,present])
    root=tk.Tk()
    try:
        start=time.monotonic()
        with patch("core.diagnostics") as diag:
            app=App(root,d,d/"legacy");root.update()
            assert not diag.called,"heavy diagnostic ran on library startup"
        startup=time.monotonic()-start
        actual=core.resource_snapshot(d);assert actual["available"] is not None and actual["self_rss"] is not None
        assert "GiB" in app.ram_chip.get()
        with patch.object(app.tree,"delete",wraps=app.tree.delete) as delete,patch.object(app.tree,"insert",wraps=app.tree.insert) as insert:
            app.refresh();delete.assert_not_called();insert.assert_not_called()
        app.nb.select(app.diagnostic);root.update()
        assert "Wisp 자체 RAM" in app.resource_text.get()
        before,after,objects=app.cleanup_memory()
        assert before["self_rss"] is not None and after["self_rss"] is not None
        low=dict(actual,total=8*1024**3,available=600*core.MIB)
        app.memory_alert=core.MemoryAlert();app.last_cleanup=-1e9
        with patch("core.resource_snapshot",return_value=low),patch.object(app,"notify_memory") as notice:
            app.resource_tick();assert "RAM 부족" in app.ram_chip.get();notice.assert_not_called()
            app.resource_tick();notice.assert_called_once()
            app.resource_tick();notice.assert_called_once()
        with patch("wisp.shutil.which",return_value="/usr/bin/notify-send"),patch("wisp.subprocess.Popen") as send:
            app.last_notice=-1e9;app.notify_memory("low",low);app.notify_memory("low",low)
            send.assert_called_once();assert send.call_args.args[0][0]=="/usr/bin/notify-send"
        app.notice_process=None
        app.cleanup_library();root.update()
        w=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)
        tree=next(x for x in descendants(w) if isinstance(x,ttk.Treeview))
        assert tree.get_children()==(missing["id"],)
        tree.selection_set(missing["id"])
        button=next(x for x in descendants(w) if isinstance(x,ttk.Button) and x.cget("text")=="선택 등록 정리")
        with patch("tkinter.messagebox.askyesno",return_value=True):button.invoke()
        assert app.apps==[present] and (prefix/"marker").read_text()=="preserved" and q.is_file()
        assert len(list((d/"library-backups").glob("*.json")))==1
        app.nb.select(app.diagnostic);root.update_idletasks();root.update()
        disp=display.Display();win=disp.create_resource_object("window",root.winfo_id());g=win.get_geometry();pic=win.get_image(0,0,g.width,g.height,X.ZPixmap,0xffffffff);Image.frombytes("RGB",(g.width,g.height),pic.data,"raw","BGRX").save("wisp-resource-preview.png");disp.close()
        print(f"GUI resource monitor, warning once per episode, own cleanup, library backup, lazy scan and no-op refresh: PASS; startup={startup:.2f}s; Wisp RSS={actual['self_rss']/core.MIB:.1f} MiB; after cleanup={after['self_rss']/core.MIB:.1f} MiB",flush=True)
    finally:root.destroy()
