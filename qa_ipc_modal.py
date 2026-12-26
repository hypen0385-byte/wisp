import pathlib,tempfile,tkinter as tk,time
from wisp import App
from instance_ipc import Request
with tempfile.TemporaryDirectory(prefix="wisp-ipc-modal-") as tmp:
    d=pathlib.Path(tmp);p=d/"fixture.py";p.write_text("raise RuntimeError('must not run')")
    root=tk.Tk();app=App(root,d/"library",d/"legacy");root.update()
    try:
        modal=tk.Toplevel(root);modal.grab_set();root.update()
        req=Request([str(p)],True);app.receive_local_import(req)
        assert "error" in req.reply.get_nowait() and not app.apps
        modal.destroy()
        stale=Request([str(p)],True);stale.deadline=time.monotonic()-1
        app.receive_local_import(stale);assert not app.apps
        valid=Request([str(p)],False);app.receive_local_import(valid)
        assert valid.reply.get_nowait()["added"]==1 and app.apps[0]["runs"]==0 and not app.jobs
        print("GUI rejects file forwarding while modal or expired, accepts only fresh registration: PASS")
    finally:root.destroy()
