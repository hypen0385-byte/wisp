"""Loopback TLS only, own ephemeral CA; never changes host/user prefix trust.
No TLS verification bypass. Actual WinHTTP secure request through Wisp GUI.
"""
import os, pathlib, tempfile, subprocess, shutil, ssl, threading, http.server, tkinter as tk, time
from unittest.mock import patch
import core
from wisp import App
from tests.qa.qa_web_installer import build_fixture
P=pathlib.Path
def main():
    avail=int(next(x.split()[1] for x in open("/proc/meminfo") if x.startswith("MemAvailable:")))*1024
    if avail<2.5*1024**3 or shutil.disk_usage("/dev/shm").free<2.5*1024**3:
        print("SKIP: RAM constraints");return
    hits=[]
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path!="/payload":self.send_error(404);return
            hits.append(self.path)
            self.send_response(200);self.send_header("Content-Length","8");self.end_headers();self.wfile.write(b"WISP52OK")
        def log_message(self,*args):pass
    with tempfile.TemporaryDirectory(prefix="wisp-tls-qa-",dir="/dev/shm") as tmp:
        data=P(tmp)
        def openssl(*args):
            subprocess.run(["openssl",*args],cwd=data,check=True,capture_output=True,timeout=15)
        openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Wisp ephemeral QA root","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout","ca.key","-out","ca.pem")
        openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout","server.key","-out","server.csr")
        (data/"leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
        openssl("x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-days","1","-extfile","leaf.ext","-out","server.pem")
        openssl("x509","-in","ca.pem","-outform","DER","-out","ca.cer")
        server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(data/"server.pem",data/"server.key")
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        root=None;env=None
        try:
            exe=data/"https-websetup.exe";build_fixture(exe,server.server_port,secure=True,hostname="localhost")
            a=core.new_app(exe,"TLS QA")
            preferred=os.environ.get("WISP_QA_ENGINE")
            if preferred:
                target=next((row["value"] for row in core.engine_inventory() if row["kind"]=="wine" and preferred in row["name"]),None)
                if target is None:print("SKIP: desired Wine engine not installed");return
                a["runner"]=target
            core.atomic_json(data/"library.json",[a])
            root=tk.Tk();app=App(root,data,data/"legacy");a=app.apps[0];app.selected=a["id"];app.refresh()
            env=core.env_for(a,data);env["WINEDLLOVERRIDES"]="mscoree,mshtml,winemenubuilder.exe=";assert env["WINEDEBUG"]=="fixme-all,warn+winhttp"
            # Never add certificates to the host or a personal prefix.
            assert P(env["WINEPREFIX"]).is_relative_to(data) and data.is_relative_to(P("/dev/shm"))
            def run():
                with patch("core.env_for",return_value=env),patch("tkinter.messagebox.askyesno",return_value=True):
                    app.run();deadline=time.monotonic()+90
                    while app.jobs and time.monotonic()<deadline:root.update();time.sleep(.05)
                    assert not app.jobs,"TLS fixture timeout"
                return a["last_exit"],core.tail(core.log_path(a,data))
            rc,log=run()
            assert rc!=0 and not hits,(rc,hits,log[-1000:])
            assert "WinHTTP error " in log,log[-1200:]
            assert "12045" in dict(core.network_diagnosis(log))["TLS"],log[-1200:]
            print("Actual HTTPS with untrusted test CA failed closed, no GET; Wisp TLS diagnosis: PASS",flush=True)
            # Positive test only: trust our just-generated loopback CA in this one
            # disposable RAM prefix. Wine certutil may be a stub; use CryptoAPI.
            from tests.qa.qa_dynamic import build
            der=(data/"ca.cer").read_bytes();assert 0<len(der)<4096
            assert P(env["WINEPREFIX"]).is_relative_to(data) and data.is_relative_to(P("/dev/shm"))
            fixture=data/"qa-add-root.exe"
            code="subq $40,%rsp\nleaq store(%rip),%rcx\nleaq der(%rip),%rdx\nmovl $"+str(len(der))+",%r8d\ncall *iat_CertAddEncodedCertificateToSystemStoreA(%rip)\ntestl %eax,%eax\njz fail\nxorl %ecx,%ecx\ncall *iat_ExitProcess(%rip)\nfail:\nmovl $1,%ecx\ncall *iat_ExitProcess(%rip)\nint3\nder: .byte "+",".join(map(str,der))
            build(fixture,code,[("CRYPT32.dll",["CertAddEncodedCertificateToSystemStoreA"]),("KERNEL32.dll",["ExitProcess"])],{"store":"ROOT"})
            q=subprocess.run([core.runner(a),str(fixture)],env=env,text=True,capture_output=True,timeout=45)
            assert q.returncode==0,"CryptoAPI import failed"
            rc,log=run()
            assert rc==0 and hits==["/payload"],(rc,hits,log[-500:])
            print("Actual TLS verified with disposable trusted QA CA, WinHTTP GET and payload check: PASS",flush=True)
            build_fixture(exe,server.server_port,secure=True,hostname="127.0.0.1")
            rc,log=run()
            assert rc!=0 and hits==["/payload"],(rc,hits)
            assert "12038" in dict(core.network_diagnosis(log))["TLS"],log[-1200:]
            print("Trusted signer but wrong hostname rejected, specific diagnosis 12038: PASS",flush=True)
        finally:
            if env:subprocess.run([core.wineserver_for(a),"-k"],env=env,capture_output=True,timeout=15)
            if root:root.destroy()
            server.shutdown();server.server_close()
if __name__=="__main__":main()
