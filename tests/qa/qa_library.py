import pathlib,tempfile,tkinter as tk
from tkinter import ttk
from unittest.mock import patch
from types import SimpleNamespace
from wisp import App
import core
from tests.test_pecheck import fixture
with tempfile.TemporaryDirectory(prefix="wisp-library-qa-") as tmp:
    d=pathlib.Path(tmp)
    p=d/"test.exe";p.write_bytes(fixture())
    q=d/"sample.py";q.write_text("print(1)")
    a=core.new_app(p,"Zulu");b=core.new_app(q,"Alpha");a["favorite"]=True;b["runs"]=4
    core.atomic_json(d/"library.json",[a,b])
    root=tk.Tk();app=App(root,d,d/"legacy");root.update()
    try:
        app.order.set("실행 횟수순");app.refresh();assert app.tree.get_children()[0]==b["id"]
        app.category.set("Windows");app.refresh();assert app.tree.get_children()==(a["id"],)
        app.search.set("zulu exe");assert app.tree.get_children()==(a["id"],)
        app.reset_filters();assert len(app.tree.get_children())==2
        app.keyboard_search();root.update();assert app.nb.select()==str(app.lib)
        with patch.object(app,"add") as add:app.keyboard_add();add.assert_called_once()
        app.selected=a["id"];app.refresh();root.update()
        x,y,w,h=app.tree.bbox(a["id"],"#0")
        with patch.object(app.controls[0],"invoke") as invoke:
            app.run_row(SimpleNamespace(x=x+5,y=y+h//2));invoke.assert_called_once()
            invoke.reset_mock();app.run_row(SimpleNamespace(x=4,y=2));invoke.assert_not_called()
        with patch("tkinter.Menu.tk_popup"):
            app.context_menu(SimpleNamespace(x=x+5,y=y+h//2,x_root=5,y_root=5))
            assert app.context_popup.index("end")==8
        app.category.set("Linux / 로컬");app.refresh()
        extra=d/"new.exe";extra.write_bytes(fixture());app.import_dialog_result([str(extra)])
        assert app.category.get()=="모든 형식" and app.selected_app()["file"]==str(extra)
        assert not app.jobs
        print("GUI type/sort/search/reset, shortcuts, row-specific double-click and context menu, new import visibility: PASS")
    finally:root.destroy()
