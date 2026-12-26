import os,pathlib,queue,socket,struct,tempfile,threading,unittest,time
from unittest.mock import patch
import instance_ipc as ipc
import core
class LocalIPCTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.d=pathlib.Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_endpoint_unique_and_canonical(self):
        self.assertEqual(ipc.endpoint(self.d),ipc.endpoint(self.d/"."));self.assertNotEqual(ipc.endpoint(self.d),ipc.endpoint(self.d/"other"))
        self.assertTrue(ipc.endpoint(self.d).startswith(b"\0"))
    def test_strict_registration(self):
        for req in [{"version":1,"paths":["/a"],"focus":True,"run":True},{"version":1,"paths":["a"],"focus":True},{"version":1,"paths":["/a\0x"],"focus":True},{"version":1,"paths":["/a"]*101,"focus":True},{"version":1,"paths":["/a"],"focus":1}]:
            with self.assertRaises(ValueError):ipc.validate_request(req)
        self.assertEqual(ipc.validate_request({"version":1,"paths":["/a b.exe"],"focus":True}),(["/a b.exe"],True))
    def test_same_uid_socketpair_and_framing(self):
        a,b=socket.socketpair()
        with a,b:
            self.assertEqual(ipc.peer_uid(a),os.geteuid())
            ipc.check_peer(a)
            ipc.send(a,{"version":1,"paths":["/é.exe"],"focus":False})
            self.assertEqual(ipc.receive(b)["paths"],["/é.exe"])
            with patch("instance_ipc.peer_uid",return_value=os.geteuid()+1):
                with self.assertRaises(PermissionError):ipc.check_peer(a)
    def test_bad_frame_size_rejected(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(struct.pack("!I",ipc.MAX_MESSAGE+1))
            with self.assertRaises(ValueError):ipc.receive(b)
    def test_truncated_frame_rejected(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(struct.pack("!I",20)+b"abc");a.shutdown(socket.SHUT_WR)
            with self.assertRaises(ValueError):ipc.receive(b)
    def test_local_request_response_and_restart(self):
        events=queue.Queue();server=ipc.ImportServer(self.d,events)
        result=queue.Queue()
        def client():
            try:result.put(ipc.forward(self.d,[self.d/"a.exe"],False))
            except Exception as e:result.put(e)
        try:
            thread=threading.Thread(target=client);thread.start()
            label,req=events.get(timeout=3)
            self.assertEqual(label,"local_import");self.assertEqual(req.paths,[str(self.d/"a.exe")]);self.assertTrue(req.valid())
            req.answer({"added":1,"existing":0,"errors":[]})
            thread.join(3);self.assertEqual(result.get(timeout=2),{"added":1,"existing":0,"errors":[]})
        finally:server.close()
        server=ipc.ImportServer(self.d,events);server.close()
    def test_bad_command_never_enqueued(self):
        events=queue.Queue();server=ipc.ImportServer(self.d,events)
        try:
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
                c.connect(ipc.endpoint(self.d));ipc.send(c,{"version":1,"paths":["/tmp/a.exe"],"focus":True,"execute":True})
                self.assertIn("error",ipc.receive(c))
            self.assertTrue(events.empty())
        finally:server.close()
    def test_linked_or_writable_lock_rejected(self):
        p=self.d/".wisp-instance.lock";p.write_text("test");p.chmod(0o666)
        with self.assertRaises(ValueError):core.acquire_library_lock(self.d)
        p.chmod(0o600);os.link(p,self.d/"other")
        with self.assertRaises(ValueError):core.acquire_library_lock(self.d)
