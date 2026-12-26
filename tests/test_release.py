import os, pathlib, tempfile, unittest, json
from unittest.mock import patch
import core, formats

class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.data=pathlib.Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_library_lock_conflict_and_release(self):
        fd=core.acquire_library_lock(self.data)
        try:
            with self.assertRaises(core.LibraryBusyError):core.acquire_library_lock(self.data)
        finally:os.close(fd)
        fd=core.acquire_library_lock(self.data)
        os.close(fd)
    def test_lock_is_not_followed(self):
        target=self.data/"target";target.write_text("unchanged")
        (self.data/".wisp-instance.lock").symlink_to(target)
        with self.assertRaises(OSError):core.acquire_library_lock(self.data)
        self.assertEqual(target.read_text(),"unchanged")
    def test_invalid_record_preserved(self):
        for records in ([{"id":"bad","name":2,"file":"/a"}],[{"id":"../bad","name":"n","file":"/a"}],[{"id":"x","name":"n","file":"/a"}]*2):
            path=self.data/"library.json";data=json.dumps(records);path.write_text(data)
            with self.assertRaises(ValueError):core.load_apps(self.data)
            self.assertEqual(path.read_text(),data)
    def test_existing_flatpak_command(self):
        app=core.new_local("Flatpak","org.example.Editor","Editor")
        with patch("formats.installed_flatpaks",return_value={"org.example.Editor":"Editor"}),patch("formats.local_tool",return_value="/usr/bin/flatpak"):
            self.assertEqual(formats.local_command(app),["/usr/bin/flatpak","run","org.example.Editor"])
    def test_local_python_command(self):
        p=self.data/"hello.py";p.write_text("print(123)")
        app=core.new_app(p);self.assertEqual(app["kind"],"Python")
        self.assertEqual(formats.local_command(app)[1:], [str(p)])

    def test_batch_mixed_files_and_duplicates(self):
        script=self.data/"sample name.py";script.write_text("raise RuntimeError('must not execute')")
        bad=self.data/"bad.exe";bad.write_bytes(b"bad")
        apk=self.data/"unsupported.apk";apk.write_bytes(b"PK")
        original=[]
        updated,last,added,existing,errors=core.plan_imports(original,[script,bad,script,apk])
        self.assertEqual((added,existing,len(errors)),(1,1,2))
        self.assertEqual(original,[])
        self.assertEqual(last,updated[0])
        self.assertFalse((self.data/"library.json").exists())
    def test_batch_validates_limit(self):
        with self.assertRaises(ValueError):core.plan_imports([],["a"]*101)
    def test_hidden_flatpak_not_filesystem_duplicate(self):
        script=self.data/"test.py";script.write_text("print(1)")
        flat=core.new_local("Flatpak",str(script),"Flatpak fixture")
        updated,_,added,_,_=core.plan_imports([flat],[script])
        self.assertEqual(added,1)
        self.assertEqual(len(updated),2)

    def test_engine_variant_safe_new_environment(self):
        import struct
        p=self.data/"portable.exe";h=bytearray(128);h[:2]=b"MZ";struct.pack_into("<I",h,60,64);h[64:68]=b"PE\0\0";struct.pack_into("<H",h,68,0x8664);p.write_bytes(h)
        a=core.new_app(p);a["args"]="--safe";old=dict(a);old_prefix=core.prefix_for(a,self.data)
        old_prefix.mkdir(parents=True);(old_prefix/"system.reg").write_text("original")
        with patch("core.installed_runners",return_value=["wine"]),patch("core.runner",return_value="/usr/bin/wine"),patch("core.wineserver_for",return_value="/usr/bin/wineserver"),patch("core.shutil.disk_usage",return_value=type("Disk",(),{"free":3*1024**3})()):
            b=core.engine_variant(a,"wine",self.data)
            self.assertEqual(a,old);self.assertNotEqual(core.prefix_for(b,self.data),old_prefix)
            self.assertFalse(core.prefix_for(b,self.data).exists());self.assertEqual(b["args"],"--safe")
            self.assertEqual((old_prefix/"system.reg").read_text(),"original")
            a["file"]=str(old_prefix/"installed.exe")
            with self.assertRaises(ValueError):core.engine_variant(a,"wine",self.data)
            a["installer_file"]=str(p);a["installer_args"]="--install"
            variant=core.engine_variant(a,"wine",self.data)
            self.assertEqual(variant["file"],str(p));self.assertEqual(variant["mode"],"installer")
    def test_bottles_executable_mode(self):
        import struct
        p=self.data/"a space.exe";h=bytearray(128);h[:2]=b"MZ";struct.pack_into("<I",h,60,64);h[64:68]=b"PE\0\0";struct.pack_into("<H",h,68,0x8664);p.write_bytes(h)
        a=core.new_app(p)
        with patch("core.external_base",return_value=["bottles-cli"]):
            b=core.new_bottles_file(a,"Existing Bottle",self.data)
            self.assertEqual(core.external_cmd(b),["bottles-cli","run","-b","Existing Bottle","-e",str(p)])
            with self.assertRaises(ValueError):core.new_bottles_file(a,"-bad",self.data)
            p.unlink()
            with self.assertRaises(ValueError):core.external_cmd(b)
