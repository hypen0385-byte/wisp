"""Measure GUI completion notification latency for a fast, benign local process."""
import pathlib,tempfile,time,tkinter as tk,statistics
from unittest.mock import patch
from wisp import App
import core

def measure(cls,rounds=3):
    samples=[]
    with tempfile.TemporaryDirectory(prefix="wisp-event-latency-") as tmp:
        d=pathlib.Path(tmp);p=d/"fast.py";p.write_text("print('WISP_DONE')\n")
        for i in range(rounds):
            root=tk.Tk()
            try:
                data=d/str(i);app=cls(root,data,d/"legacy")
                a=app.register_file(p);app.selected=a["id"];app.refresh()
                until=time.monotonic()+.22
                while time.monotonic()<until:root.update();time.sleep(.01)
                start=time.monotonic()
                with patch("tkinter.messagebox.askyesno",return_value=True):
                    app.run()
                assert app.jobs
                while app.jobs and time.monotonic()-start<4:root.update();time.sleep(.005)
                assert not app.jobs and a["last_exit"]==0
                assert "WISP_DONE" in core.tail(core.log_path(a,data))
                samples.append(round((time.monotonic()-start)*1000,1))
            finally:
                for token in root.tk.splitlist(root.tk.call('after','info')):root.after_cancel(token)
                root.destroy()
    return samples

if __name__=="__main__":
    import sys,importlib.util
    if len(sys.argv)>1:
        spec=importlib.util.spec_from_file_location("baseline_wisp",sys.argv[1]);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        baseline=measure(mod.App);print("Previous UI completion ms:",baseline,"median",statistics.median(baseline))
    current=measure(App);print("Current UI completion ms:",current,"median",statistics.median(current))
