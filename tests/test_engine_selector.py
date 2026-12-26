import json,tempfile,pathlib,unittest,types
from unittest.mock import patch
import core
from tests.test_pecheck import fixture
class EngineSelectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.d=pathlib.Path(self.tmp.name)
        p=self.d/"fixture.exe";p.write_bytes(fixture());self.a=core.new_app(p);self.a["args"]="--test"
    def tearDown(self):self.tmp.cleanup()
    def test_fresh_direct_preserves_id_and_settings(self):
        with patch("core.installed_runners",return_value=["wine","test-engine"]),patch("core.runner",return_value="test-engine"),patch("core.wineserver_for",return_value="test-server"):
            before=dict(self.a);new=core.select_wine_engine(self.a,"test-engine",self.d)
            self.assertEqual(self.a,before);self.assertEqual(new["id"],self.a["id"]);self.assertEqual(new["args"],"--test")
            self.assertEqual(new["runner"],"test-engine");self.assertFalse(core.prefix_for(new,self.d).exists())
    def test_partial_prefix_never_switch(self):
        p=core.prefix_for(self.a,self.d);p.mkdir(parents=True);(p/"marker").write_text("original")
        self.assertFalse(core.engine_switchable(self.a,self.d))
        with self.assertRaises(ValueError):core.select_wine_engine(self.a,"wine",self.d)
        self.assertEqual((p/"marker").read_text(),"original")
    def test_previous_run_legacy_excluded(self):
        self.assertFalse(core.engine_switchable(dict(self.a,runs=1),self.d))
        self.assertFalse(core.engine_switchable(dict(self.a,source="legacy"),self.d))
        self.assertFalse(core.engine_switchable(dict(self.a,installer_file=self.a["file"]),self.d))
    def test_catalog_structures(self):
        for obj in ({"bottles":["App","Games"]},{"bottles":[{"Name":"App"},{"name":"Games"}]},{"bottles":{"App":{},"Games":{}}}):
            self.assertEqual(core.parse_bottles_catalog(json.dumps(obj)),["App","Games"])
        for obj in (["-bad"],["a\n"],[{}],{"bottles":"bad"}):
            with self.assertRaises(ValueError):core.parse_bottles_catalog(json.dumps(obj))
        with self.assertRaises(ValueError):core.parse_bottles_catalog("not JSON")
    def test_bottles_catalog_no_run(self):
        with patch("core.external_base",return_value=["bottles-cli"]),patch("core.subprocess.run",return_value=types.SimpleNamespace(returncode=0,stdout='{"bottles":["Existing"]}')) as cmd:
            self.assertEqual(core.bottles_catalog(),["Existing"])
            self.assertEqual(cmd.call_args.args[0],["bottles-cli","--json","list","bottles"])
    def test_bottles_args_legacy_and_current(self):
        base=["bottles-cli"]
        for helptext,expected in [(" -a ARGS, --args ARGS",["--args=--test 'two words'"]),("usage: bottles-cli run [args ...]",["--","--test","two words"])]:
            with patch("core.subprocess.run",return_value=types.SimpleNamespace(returncode=0,stdout=helptext)):
                self.assertEqual(core.bottles_file_args(base,'--test "two words"'),expected)
        with patch("core.subprocess.run",return_value=types.SimpleNamespace(returncode=0,stdout="unknown help")):
            with self.assertRaises(ValueError):core.bottles_file_args(base,"--test")
    def test_file_connection_preserves_args_and_category(self):
        with patch("core.external_base",return_value=["bottles-cli"]),patch("core.subprocess.run",return_value=types.SimpleNamespace(returncode=0,stdout="[args ...]")):
            out=core.new_bottles_file(self.a,"Existing",self.d)
            self.assertEqual(out["args"],"--test")
            self.assertEqual(core.library_category(out),"Windows")
            self.assertEqual(core.external_cmd(out),["bottles-cli","run","-b","Existing","-e",self.a["file"],"--","--test"])
            pathlib.Path(self.a["file"]).unlink()
            self.assertTrue(core.library_missing(out))
