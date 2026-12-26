"""Actual Tk GUI & child output: live, isolated by app, error and confirmed settings repair."""
import pathlib,tempfile,sys,time,tkinter as tk
from tkinter import ttk
from unittest.mock import patch
import core
from tests.test_pecheck import fixture
from wisp import App

def pump(root,check,timeout=7):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        root.update()
        if check():return True
        time.sleep(.025)
    return False

def children(w):
    for child in w.winfo_children():
        yield child
        yield from children(child)

with tempfile.TemporaryDirectory(prefix="wisp-inline-log-") as tmp:
    d=pathlib.Path(tmp);x=d/"one.exe";y=d/"two.exe"
    x.write_bytes(fixture());y.write_bytes(fixture())
    root=tk.Tk()
    try:
        app=App(root,d/"library",d/"legacy")
        a=app.register_file(x);b=app.register_file(y)
        app.selected=a["id"];app.refresh();root.update()
        assert app.inline_text.winfo_ismapped()
        app.start(a,[sys.executable,"-u","-c","import time,sys; print('WISP_LIVE_FIRST'); time.sleep(1.6); print('failed to create Vulkan device'); sys.exit(8)"],"launch")
        get=lambda:app.inline_text.get("1.0","end")
        assert pump(root,lambda:"WISP_LIVE_FIRST" in get() and a["id"] in app.jobs),get()
        assert str(app.inline_repair.cget("state"))=="disabled"
        app.selected=b["id"];app.refresh();root.update()
        assert "WISP_LIVE_FIRST" not in get()
        app.selected=a["id"];app.refresh();root.update()
        assert "WISP_LIVE_FIRST" in get()
        assert pump(root,lambda:a["id"] not in app.jobs)
        assert "failed to create Vulkan device" in get() and "종료 코드 8" in app.inline_status.get()
        assert app.inline_status_label.cget("fg")=="#f48b88"
        assert str(app.inline_repair.cget("state"))=="normal"
        assert app.nb.select()==str(app.lib)
        # Confirm repair settings using the real dialog; no network/runtime install.
        a["graphics"]="Auto (Wine default)";app.save();app.refresh()
        app.inline_repair.invoke();root.update()
        dialog=next(w for w in root.winfo_children() if isinstance(w,tk.Toplevel) and w.title()=="스마트 복구")
        assert any("WineD3D" in str(w.cget("text")) for w in children(dialog) if isinstance(w,ttk.Label))
        next(w for w in children(dialog) if isinstance(w,ttk.Checkbutton)).invoke()
        with patch("tkinter.messagebox.askyesno",return_value=True),patch("core.preflight"),patch("core.command_for_mode",side_effect=lambda record:["fixture",record["graphics"]]),patch.object(app,"start") as start:
            next(w for w in children(dialog) if isinstance(w,ttk.Button) and w.cget("text")=="복구 적용").invoke()
            assert start.call_args.args[1]==["fixture","OpenGL / WineD3D"],start.call_args
        assert a["graphics"]=="OpenGL / WineD3D" and next(row for row in core.load_apps(app.data) if row["id"]==a["id"])["graphics"]==a["graphics"]
        # A new successful run cannot present the old run's error as current.
        app.show_log();assert app.nb.select()==str(app.logs)
        app.nb.select(app.lib);root.update()
        app.start(a,[sys.executable,"-u","-c","import time; print('WISP_FIXED_RUN'); time.sleep(.7)"],"launch")
        assert pump(root,lambda:"WISP_FIXED_RUN" in get())
        assert "failed to create Vulkan device" not in get()
        assert pump(root,lambda:a["id"] not in app.jobs)
        assert "종료 코드 0" in app.inline_status.get() and str(app.inline_repair.cget("state"))=="disabled"
        assert app.inline_status_label.cget("fg")=="#70e8b7"
        assert app.nb.select()==str(app.lib),"completion unexpectedly switched tabs"
        # Real launch-preflight exception, visible without a Windows process.
        with patch("core.command_for_mode",side_effect=ValueError("테스트: 실행 준비 실패")),patch.object(app,"error"):
            app.run()
        assert "테스트: 실행 준비 실패" in get() and "실행 준비 실패" in app.inline_status.get()
        # A disk/permission error cannot orphan a just-started process or stop event draining.
        with patch.object(app,"save",side_effect=OSError("simulated disk full")):
            app.start(a,[sys.executable,"-u","-c","import time; print('WISP_SAVE_FAILED_BUT_TRACKED'); time.sleep(.6)"],"launch")
            assert pump(root,lambda:"WISP_SAVE_FAILED_BUT_TRACKED" in get() and a["id"] in app.jobs)
            assert pump(root,lambda:a["id"] not in app.jobs)
            assert "기록 저장 실패" in app.status.get(),app.status.get()
        app.save()
        app.start(a,[sys.executable,"-u","-c","print('WISP_NEXT_JOB')"],"launch")
        assert pump(root,lambda:a["id"] not in app.jobs and "WISP_NEXT_JOB" in get())
        print("Actual process remains tracked through start/completion save failure; next job works: PASS")
        # Minimum layout includes live console, status, both actions and existing launch button.
        for size in ("850x580","1040x650"):
            root.geometry(size);root.update_idletasks();root.update()
            for w in (app.inline_text,app.inline_full,app.inline_repair,app.controls[0]):
                assert w.winfo_ismapped() and w.winfo_height()>1
                if w is app.inline_text:assert w.winfo_height()>=35,(size,w.winfo_height())
                assert w.winfo_rooty()+w.winfo_height() <= root.winfo_rooty()+root.winfo_height()-20
        print("Live subprocess output, per-app isolation, exit code, real confirmed graphics repair, new launch log, preflight error, and minimum bounds: PASS")
    finally:
        for token in root.tk.splitlist(root.tk.call("after","info")):root.after_cancel(token)
        root.destroy()
