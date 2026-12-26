"""Real two-process GUI/file-manager-style dispatch, entirely disposable data."""
import os,pathlib,tempfile,time,subprocess,sys,json,socket
import core,instance_ipc as ipc
from tests.test_pecheck import fixture

def main():
    with tempfile.TemporaryDirectory(prefix="wisp-ipc-qa-") as tmp:
        d=pathlib.Path(tmp);data=d/"library"
        py=d/"not executed.py";marker=d/"marker"
        py.write_text(f"open({str(marker)!r},'w').write('must not run')")
        exe=d/"sample.EXE";exe.write_bytes(fixture())
        bad=d/"malformed.exe";bad.write_text("not PE")
        env=dict(os.environ,WISP5_DATA=str(data),PYTHONDONTWRITEBYTECODE="1")
        log=d/"gui.log"
        with log.open("w") as out:
            p=subprocess.Popen([sys.executable,"src/wisp.py"],env=env,stdout=out,stderr=subprocess.STDOUT)
            try:
                last=None
                for _ in range(4):
                    if p.poll() is not None:raise AssertionError(log.read_text())
                    try:
                        ipc.forward(data,[],False)
                        break
                    except ValueError as exc:last=exc;time.sleep(.2)
                else:raise AssertionError(f"primary GUI not ready: {last}; {log.read_text()}")
                # Same invocation as the desktop MIME handler; second process exits.
                q=subprocess.run([sys.executable,"src/wisp.py","--",str(py),str(exe)],env=env,capture_output=True,text=True,timeout=15)
                assert q.returncode==0,(q.returncode,q.stderr,log.read_text())
                q=subprocess.run([sys.executable,"src/wisp.py","--import-only","--",str(py),str(bad)],env=env,capture_output=True,text=True,timeout=15)
                assert q.returncode==1,q
                result=json.loads(q.stdout);assert (result["added"],result["existing"],len(result["errors"]))==(0,1,1),result
                q=subprocess.run([sys.executable,"src/wisp.py"],env=env,capture_output=True,text=True,timeout=15)
                assert q.returncode==0,q
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                    conn.connect(ipc.endpoint(data));ipc.send(conn,{"version":1,"paths":[str(py)],"focus":False,"execute":True})
                    assert "error" in ipc.receive(conn)
                records=core.load_apps(data);assert len(records)==2 and {a["file"] for a in records}=={str(py),str(exe)}
                assert all(a["runs"]==0 for a in records) and not marker.exists() and not (data/"prefixes").exists()
                assert p.poll() is None
                print("Actual two-process desktop-style multi-file registration, existing GUI focus, CLI counts, reject execute request, no launch: PASS",flush=True)
            finally:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
        fd=core.acquire_library_lock(data);os.close(fd)
        # Socket is automatically removed by kernel when GUI process exits.
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            try:conn.connect(ipc.endpoint(data))
            except OSError:pass
            else:raise AssertionError("stale socket")
        print("Primary shutdown releases library lock and local socket: PASS")
if __name__=="__main__":main()
