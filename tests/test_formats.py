import unittest,tempfile,zipfile,struct,subprocess
from pathlib import Path
from unittest.mock import patch
import formats as f
import core as c
class FormatsTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def test_apk_removed(self):
  p=self.p/"sample.apk";p.write_bytes(b"old apk")
  self.assertRaises(ValueError,c.new_app,p)
  self.assertFalse(c.visible_app({"kind":"apk","file":str(p)}))
  self.assertFalse(c.visible_app({"kind":"EXE","file":str(p)}))
  self.assertFalse(hasattr(f,"android_start"))
 def test_archived_record_preserved(self):
  old={"id":"old","name":"old","file":"old.apk","kind":"apk"}
  c.atomic_json(self.p/"library.json",[old]);self.assertEqual(c.load_apps(self.p),[old])
 def deb(self):
  d=self.p/"deb";(d/"DEBIAN").mkdir(parents=True)
  (d/"DEBIAN/control").write_text("Package: wisp-test-fixture\nVersion: 1.0\nArchitecture: all\nMaintainer: Wisp QA\nDescription: Test fixture (not installed)\n")
  p=self.p/"test.deb";subprocess.run(["dpkg-deb","--build","--root-owner-group",str(d),str(p)],check=True,stdout=subprocess.DEVNULL)
  return p
 def test_real_deb(self):
  p=self.deb();meta=f.deb_metadata(p);self.assertEqual(meta["package"],"wisp-test-fixture");self.assertEqual(meta["arch"],"all")
  self.assertEqual(c.new_app(p)["kind"],"deb")
  self.assertEqual(f.deb_command(p),["xdg-open",str(p.resolve())])
 def test_bad_deb(self):
  p=self.p/"bad.deb";p.write_bytes(b"not deb")
  self.assertRaises(ValueError,f.deb_metadata,p)
 def test_deb_incompatible(self):
  p=self.deb()
  with patch("formats.deb_compatible",return_value=False):self.assertRaises(ValueError,f.deb_command,p)
if __name__=="__main__":unittest.main()
