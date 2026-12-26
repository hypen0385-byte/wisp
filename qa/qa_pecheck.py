"""Actual GUI compatibility-report dialog; synthetic PE is not executed."""
import pathlib,tempfile,tkinter as tk
from tests.test_pecheck import fixture
from tests.test_whisper import resource_fixture
from wisp import App
with tempfile.TemporaryDirectory(prefix="wisp-pecheck-qa-") as tmp:
    d=pathlib.Path(tmp);p=d/"offline.exe";p.write_bytes(fixture(managed=True))
    root=tk.Tk()
    try:
        app=App(root,d/"library",d/"legacy")
        app.import_dialog_result([str(p)])
        root.update()
        assert app.selected_app() is not None
        app.compatibility()
        root.update()
        dialogs=[w for w in root.winfo_children() if isinstance(w,tk.Toplevel)]
        assert len(dialogs)==1
        def descendants(w):
            for child in w.winfo_children():
                yield child
                yield from descendants(child)
        view=next(x for x in descendants(dialogs[0]) if isinstance(x,tk.Text))
        body=view.get("1.0","end")
        assert "Whisper PE 분석" in body and "d3d12.dll" in body and "CLR 헤더: 확인됨" in body
        assert not app.jobs and app.selected_app()["runs"]==0
        assert not (d/"library"/"prefixes").exists()
        print("GUI PE analysis dialog, delayed import and CLR evidence; no execution: PASS")
        dialogs[0].destroy()
        installer=d/"archive-tool.exe";installer.write_bytes(resource_fixture())
        app.import_dialog_result([str(installer)]);root.update()
        app.compatibility();root.update()
        dialog=next(w for w in root.winfo_children() if isinstance(w,tk.Toplevel))
        body=next(x for x in descendants(dialog) if isinstance(x,tk.Text)).get("1.0","end")
        assert "Whisper PE 분석" in body and "Example Installer" in body and "설치 파일 탐지 근거" in body
        assert not app.jobs and app.selected_app()["runs"]==0
        print("GUI Whisper structured installer evidence and no execution: PASS")
    finally:root.destroy()
