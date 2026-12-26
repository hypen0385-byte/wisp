"""Actual static Wine export inspection through GUI; EXE is never executed."""
import pathlib,tempfile,tkinter as tk,time
from tkinter import ttk
from tests.qa.qa_dynamic import build
from wisp import App
import core,pecheck
with tempfile.TemporaryDirectory(prefix="wisp-api-check-") as tmp:
    d=pathlib.Path(tmp);exe=d/"fixture.exe"
    build(exe,"subq $40,%rsp\nxorl %ecx,%ecx\ncall *iat_ExitProcess(%rip)\nint3",[("KERNEL32.dll",["ExitProcess"])],{})
    report=pecheck.analyze(exe,include_symbols=True)
    assert report["import_symbols"][0]["symbols"]==["ExitProcess"]
    compared=core.compare_engine_exports(exe,report)
    assert compared["engines"] and all(x["declared"]==1 and x["not_declared"]==0 for x in compared["engines"]),compared
    print("Actual static kernel32 ExitProcess declared by",", ".join(r["name"] for r in compared["engines"]),flush=True)
    # An inert PE requests a real API whose declaration differs between actual installed runners.
    difference=d/"difference.exe"
    build(difference,"subq $40,%rsp\nxorl %ecx,%ecx\ncall *iat_ExitProcess(%rip)\nint3",[("KERNEL32.dll",["ExitProcess","CopyFile2"])],{})
    compare=core.compare_engine_exports(difference)
    outcome={r["name"]:r for r in compare["engines"]}
    assert outcome["System Wine"]["not_declared"]==1 and "kernel32.dll!CopyFile2" in outcome["System Wine"]["not_declared_examples"],outcome
    newer=next(r for r in compare["engines"] if "wine-12" in r["name"])
    assert newer["declared"]==2,newer
    assert any(x["candidate"]==newer["name"] and x["compared_with"]=="System Wine" and x["extra_declarations"]==1 for x in compare["static_preferences"]),compare["static_preferences"]
    assert "Whisper 우선 검토 후보" in core.export_comparison_summary(compare)
    print("Real engine distinction: system Wine 9 lacks CopyFile2 export, installed Wine 12 declares it (not runtime proof)",flush=True)
    root=tk.Tk();app=App(root,d/"library",d/"legacy")
    try:
        app.import_dialog_result([str(exe)]);root.update();app.compatibility();root.update()
        main=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
        def descendants(w):
            for child in w.winfo_children():
                yield child
                yield from descendants(child)
        b=next(x for x in descendants(main) if isinstance(x,ttk.Button) and x.cget("text")=="설치된 Wine API 함수 비교")
        b.invoke();deadline=time.monotonic()+12;result=""
        while time.monotonic()<deadline:
            root.update()
            win=next((x for x in root.winfo_children() if isinstance(x,tk.Toplevel) and "API 함수 비교" in x.title()),None)
            if win:
                text=next(x for x in descendants(win) if isinstance(x,tk.Text))
                result=text.get("1.0","end")
                if "함수 선언은 실제 구현" in result:break
            time.sleep(.05)
        assert "선언 1 · 미선언 0" in result,result
        assert not app.jobs and app.selected_app()["runs"]==0
        assert not core.prefix_for(app.selected_app(),app.data).exists()
        print("Actual scrollable GUI API comparison (no execution, no prefix): PASS")
        win.destroy();main.destroy()
        a=app.selected_app();app.engine_dialog(a,core.engine_choices(a,core.engine_inventory(),app.apps,app.data),True);root.update()
        chooser=next(x for x in root.winfo_children() if isinstance(x,tk.Toplevel))
        api=next(x for x in descendants(chooser) if isinstance(x,ttk.Button) and x.cget("text")=="API 함수 비교")
        deadline=time.monotonic()+15
        while str(api.cget("state"))=="disabled" and time.monotonic()<deadline:root.update();time.sleep(.05)
        assert str(api.cget("state"))=="normal"
        api.invoke()
        root.update()
        child=next(x for x in chooser.winfo_children() if isinstance(x,tk.Toplevel))
        assert child.grab_current()==child
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            root.update()
            view=next(x for x in descendants(child) if isinstance(x,tk.Text))
            if "함수 선언은 실제 구현" in view.get("1.0","end"):break
            time.sleep(.05)
        assert "선언 1" in view.get("1.0","end")
        next(x for x in child.winfo_children() if isinstance(x,ttk.Button) and x.cget("text")=="닫기").invoke()
        assert chooser.grab_current()==chooser and not app.jobs
        print("API comparison directly inside engine selection, modal safely restored: PASS")

    finally:root.destroy()
