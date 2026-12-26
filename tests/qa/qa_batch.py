"""Test the CLI and GUI batch registration with disposable records, no file execution."""
import os, pathlib, tempfile, subprocess, sys, json, tkinter as tk
from unittest.mock import patch
import core
from wisp import App
with tempfile.TemporaryDirectory(prefix="wisp-batch-qa-") as tmp:
    d=pathlib.Path(tmp); src=d/"test file.py";marker=d/"ran"
    src.write_text(f"open({str(marker)!r},'w').write('executed')")
    bad=d/"bad.exe";bad.write_text("not an exe")
    env=dict(os.environ,WISP5_DATA=str(d/"cli-library"),PYTHONDONTWRITEBYTECODE="1")
    cmd=[sys.executable,"src/wisp.py","--import-only","--",str(src),str(src),str(bad)]
    result=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=20)
    assert result.returncode==1,result
    detail=json.loads(result.stdout);assert (detail["added"],detail["existing"],len(detail["errors"]))==(1,1,1),detail
    library=core.load_apps(d/"cli-library");assert len(library)==1 and library[0]["runs"]==0
    assert not marker.exists()
    with patch("tkinter.filedialog.askopenfilenames",return_value=(str(src),str(src),str(bad))),patch("tkinter.messagebox.showwarning") as warning:
        root=tk.Tk()
        try:
            app=App(root,d/"gui-library",d/"legacy");app.add();root.update()
            assert len(app.apps)==1 and app.apps[0]["runs"]==0 and not app.jobs
            assert len(core.load_apps(d/"gui-library"))==1
            assert warning.call_count==1
            assert not marker.exists()
        finally:root.destroy()
    print("CLI and GUI mixed batch registration, duplicate/error handling, no execution: PASS")
