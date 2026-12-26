import tempfile,pathlib,unittest,os
from unittest.mock import patch
import core
from tests.test_pecheck import fixture

class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.d=pathlib.Path(self.tmp.name)
        self.p=self.d/"test.exe";self.p.write_bytes(fixture())
        self.a=core.new_app(self.p)
        self.inv=[{"kind":"wine","name":x,"value":x} for x in ("wine","engine-a","engine-b","engine-c")]
    def tearDown(self):self.tmp.cleanup()
    def variant(self,engine):
        a=core.new_app(self.p);a["runner"]=engine
        return a
    def measure(self,app,rc,at="2026-12-26 11:00:00"):
        app["last_attempt"]={"identity":core.attempt_identity(app),"runner":app["runner"],"exit":rc,"at":at}
    def test_measured_order_and_existing_id(self):
        ok=self.variant("engine-b");self.measure(ok,0)
        fail=self.variant("engine-a");self.measure(fail,5)
        rows=core.engine_choices(self.a,self.inv,[self.a,ok,fail],self.d)
        self.assertEqual(rows[0]["value"],"engine-b")
        self.assertEqual(rows[0]["existing_id"],ok["id"])
        self.assertEqual(rows[-1]["value"],"engine-a")
    def test_changed_file_invalidates_measured_result(self):
        b=self.variant("engine-b");self.measure(b,0)
        self.p.write_bytes(fixture()+b"!")
        row=next(x for x in core.engine_choices(self.a,self.inv,[b],self.d) if x["value"]=="engine-b")
        self.assertEqual(row["rank"],1)
        self.assertNotIn("종료 0",row["evidence"])
    def test_changed_settings_no_match(self):
        b=self.variant("engine-b");self.measure(b,0);b["args"]="--different"
        row=next(x for x in core.engine_choices(self.a,self.inv,[b],self.d) if x["value"]=="engine-b")
        self.assertNotIn("existing_id",row)
        self.assertEqual(row["rank"],2)
    def test_stale_existing_row_is_not_reused(self):
        b=self.variant("engine-b");self.measure(b,0)
        row=next(x for x in core.engine_choices(self.a,self.inv,[b],self.d) if x["value"]=="engine-b")
        self.assertIn("existing_id",row)
        self.assertNotIn("existing_id",core.engine_choices(self.a,[row],[],self.d)[0])
    def test_installed_executable_original_installer(self):
        old=self.d/"setup.exe";old.write_bytes(fixture())
        prefix=core.prefix_for(self.a,self.d);prefix.mkdir(parents=True)
        installed=prefix/"installed.exe";installed.write_bytes(fixture())
        self.a.update(file=str(installed),installer_file=str(old),installer_args="/quiet")
        self.assertEqual(core.engine_target(self.a,self.d),(str(old),"/quiet","installer"))
    def test_log_boundaries(self):
        log="--- 2026-12-26 11:00:00 launch ---\nmissing vcruntime140.dll\n--- 2026-12-26 11:01:00 local ---\nOK"
        self.assertEqual(core.all_repairs(log),[])
        self.assertEqual(core.latest_log(log).splitlines()[-1],"OK")
        self.assertEqual(core.all_repairs(log.replace(" local "," deb-open ")),[])
    def test_preflight_architecture_uses_real_file(self):
        self.a["arch"]="x86 (32-bit)"
        p=core.prefix_for(self.a,self.d);p.mkdir(parents=True)
        (p/"system.reg").write_text("#arch=win32\n")
        with self.assertRaisesRegex(ValueError,"64비트 EXE"):core.preflight(self.a,self.d)
    def test_attempt_identity_fallback_is_not_same_as_original(self):
        a=dict(self.a,profile=core.PROFILES[3])
        b=dict(a,profile=core.PROFILES[4])
        self.assertNotEqual(core.attempt_identity(a),core.attempt_identity(b))

class InspectionLeadTests(unittest.TestCase):
    def test_exact_checked_current_comparison_and_no_failure_override(self):
        rows=[{"engine":"old","name":"Old","known_symbols":{"x":True,"y":False}},
              {"engine":"new","name":"New","known_symbols":{"x":True,"y":True}},
              {"engine":"unknown","name":"Unknown","known_symbols":{"x":True}}]
        result={"static_preferences":core.static_engine_preferences(rows)}
        options=[{"kind":"wine","name":"Old","value":"old","rank":2},
                 {"kind":"wine","name":"New","value":"new","rank":2},
                 {"kind":"wine","name":"Unknown","value":"unknown","rank":2}]
        lead=core.engine_inspection_leads("old",options,result)
        self.assertEqual(list(lead),["new"]);self.assertEqual(lead["new"]["extra"],1)
        options[1]["rank"]=3
        self.assertFalse(core.engine_inspection_leads("old",options,result))
        options[1]["rank"]=2;options[0]["rank"]=0
        self.assertTrue(core.engine_inspection_leads("old",options,result)["new"]["current_ok"])
        self.assertFalse(core.engine_inspection_leads("unknown",options,result))
    def test_current_exact_history_and_stale_exit(self):
        with tempfile.TemporaryDirectory() as d:
            d=pathlib.Path(d);exe=d/"test.exe";exe.write_bytes(fixture())
            a=core.new_app(exe);a["last_exit"]=0
            a["last_attempt"]={"identity":core.attempt_identity(a),"runner":"wine","exit":0,"at":"today"}
            inv=[{"name":"Wine","kind":"wine","value":"wine"}]
            row=core.engine_choices(a,inv,[a],d)[0]
            self.assertEqual(row["rank"],0);self.assertNotIn("existing_id",row)
            a["args"]="--changed"
            row=core.engine_choices(a,inv,[a],d)[0]
            self.assertEqual(row["rank"],2);self.assertNotIn("종료 0",row["evidence"])
