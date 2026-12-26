import pathlib,tempfile,unittest
from unittest.mock import patch
import core
from tests.test_pecheck import fixture
class ResourceTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.d=pathlib.Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def sample(self,available):return {"total":8*1024**3,"available":available*core.MIB}
    def test_parse_memavailable_and_rss(self):
        a=self.d/"meminfo";a.write_text("MemTotal: 8192000 kB\nMemFree: 500 kB\nMemAvailable: 512000 kB\nSwapTotal: 102400 kB\nSwapFree: 51200 kB\n")
        b=self.d/"status";b.write_text("Name: Wisp\nVmRSS: 32768 kB\n")
        result=core.resource_snapshot(self.d,a,b)
        self.assertEqual(result["available"],512000*1024)
        self.assertEqual(result["self_rss"],32*core.MIB)
        self.assertEqual(core.memory_pressure(result),"low")
    def test_missing_memavailable_not_invented(self):
        a=self.d/"meminfo";a.write_text("MemTotal: 8192000 kB\nMemFree: 500 kB\n")
        self.assertEqual(core.memory_pressure(core.resource_snapshot(self.d,a,self.d/"missing")),"unknown")
    def test_low_sustained_and_hysteresis(self):
        t=core.MemoryAlert()
        self.assertEqual(t.observe(self.sample(700)),("low",False))
        self.assertEqual(t.observe(self.sample(700)),("low",True))
        self.assertEqual(t.observe(self.sample(900)),("low",False))
        self.assertEqual(t.observe(self.sample(200)),("critical",True))
        self.assertEqual(t.observe(self.sample(200)),("critical",False))
        self.assertEqual(t.observe(self.sample(1400)),("normal",False))
        self.assertEqual(t.observe(self.sample(700)),("low",False))
        self.assertEqual(t.observe(self.sample(700)),("low",True))
    def test_critical_immediate(self):
        self.assertEqual(core.MemoryAlert().observe(self.sample(100)),("critical",True))
    def test_never_remove_active_present_hidden_or_external(self):
        p=self.d/"lost.exe";p.write_bytes(fixture());lost=core.new_app(p);p.unlink()
        p=self.d/"busy.exe";p.write_bytes(fixture());busy=core.new_app(p);p.unlink()
        p=self.d/"present.exe";p.write_bytes(fixture());present=core.new_app(p)
        ext=core.new_external("Steam","Steam","123")
        hidden={"id":"old","kind":"apk","file":str(self.d/"old.apk"),"name":"Old"}
        apps=[lost,busy,present,ext,hidden];core.atomic_json(self.d/"library.json",apps)
        prefix=core.prefix_for(lost,self.d);prefix.mkdir(parents=True);marker=prefix/"preserve";marker.write_text("untouched")
        updated,removed,backup=core.cleanup_missing_records(apps,[a["id"] for a in apps],[busy["id"]],self.d)
        self.assertEqual(removed,[lost]);self.assertEqual(updated,[busy,present,ext,hidden])
        self.assertEqual(core.read_json(backup,[]),apps);self.assertEqual(core.load_apps(self.d),updated)
        self.assertTrue(marker.is_file());self.assertTrue(pathlib.Path(present["file"]).is_file())
    def test_recovered_file_no_removal(self):
        p=self.d/"restored.exe";p.write_bytes(fixture());app=core.new_app(p)
        self.assertEqual(core.cleanup_missing_records([app],[app["id"]],[],self.d),([app],[],None))
    def test_atomic_backup_failure_preserves_library(self):
        p=self.d/"lost.exe";p.write_bytes(fixture());app=core.new_app(p);p.unlink()
        core.atomic_json(self.d/"library.json",[app])
        with patch("core.atomic_json",side_effect=OSError("write failed")):
            with self.assertRaises(OSError):core.cleanup_missing_records([app],[app["id"]],[],self.d)
        self.assertEqual(core.load_apps(self.d),[app])
