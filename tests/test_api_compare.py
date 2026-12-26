import pathlib,tempfile,unittest,struct,json,subprocess,sys,os
from unittest.mock import patch
import pecheck,core
from tests.test_pecheck import fixture

def import_fixture(bits=64,legacy=False):
    b=fixture(bits=bits,legacy_delay=legacy)
    width=bits//8;fmt="<Q" if bits==64 else "<I";flag=1<<(bits-1)
    def values(off,*numbers):
        for i,n in enumerate(numbers):struct.pack_into(fmt,b,off+i*width,n)
    def name(off,s):
        struct.pack_into("<H",b,off,0);raw=s.encode()+b"\0";b[off+2:off+2+len(raw)]=raw
    struct.pack_into("<I",b,0x200,0x11c0)
    struct.pack_into("<I",b,0x214,0x11e0)
    struct.pack_into("<I",b,0x280+16,0x401240 if legacy else 0x1240)
    values(0x3c0,0x1200,flag|11,0)
    values(0x3e0,0x1220,0)
    values(0x440,0x401270 if legacy else 0x1270,0)
    name(0x400,"Present")
    name(0x420,"Missing")
    name(0x470,"DelayedApi")
    return b

def export_fixture():
    b=fixture()
    o=0x98
    struct.pack_into("<H",b,0x84+18,0x2002)
    struct.pack_into("<II",b,o+112+8,0,0)
    struct.pack_into("<II",b,o+112+13*8,0,0)
    struct.pack_into("<II",b,o+112,0x1000,0x100)
    # Clear directory and export RVA region, then populate explicit tables.
    b[0x200:0x300]=bytes(0x100)
    struct.pack_into("<IIIIII",b,0x210,10,3,2,0x1040,0x1050,0x1060)
    struct.pack_into("<III",b,0x240,0x1400,0x1070,0)
    struct.pack_into("<II",b,0x250,0x1080,0x1090)
    struct.pack_into("<HH",b,0x260,0,1)
    for off,value in [(0x270,b"OTHER.Forwarded\0"),(0x280,b"Present\0"),(0x290,b"Forwarded\0")]:b[off:off+len(value)]=value
    return b

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.d=pathlib.Path(self.tmp.name)
        self.exe=self.d/"fixture.exe";self.dll=self.d/"exports.dll"
    def tearDown(self):self.tmp.cleanup()
    def test_import_functions_and_ordinal(self):
        self.exe.write_bytes(import_fixture())
        r=pecheck.analyze(self.exe,include_symbols=True)
        self.assertEqual(r["state"],"parsed",r)
        rows={x["dll"]:x for x in r["import_symbols"]}
        self.assertEqual(rows["vcruntime140.dll"]["symbols"],["Present",11])
        self.assertEqual(rows["winhttp.dll"]["symbols"],["Missing"])
        self.assertEqual(rows["d3d12.dll"]["symbols"],["DelayedApi"])
        self.assertTrue(rows["d3d12.dll"]["delayed"])
        self.assertTrue(all(x["complete"] for x in rows.values()))
    def test_pe32_legacy_delay(self):
        self.exe.write_bytes(import_fixture(32,True));r=pecheck.analyze(self.exe,include_symbols=True)
        self.assertEqual(r["state"],"parsed",r)
        self.assertEqual(r["import_symbols"][-1]["symbols"],["DelayedApi"])
    def test_invalid_thunk_partial(self):
        b=import_fixture();struct.pack_into("<Q",b,0x3c0,0x7fffffff);self.exe.write_bytes(b)
        r=pecheck.analyze(self.exe,include_symbols=True)
        self.assertEqual(r["state"],"partial")
        self.assertFalse(r["import_symbols"][0]["complete"])
    def test_exports_and_forwarders(self):
        self.dll.write_bytes(export_fixture());r=pecheck.analyze(self.dll,include_exports=True)
        self.assertTrue(r["is_dll"]);self.assertEqual(r["state"],"parsed",r)
        e=r["exports"];self.assertTrue(e["complete"])
        self.assertEqual(e["names"],["Present","Forwarded"])
        self.assertEqual(e["ordinals"],[10,11])
        self.assertEqual(e["forwarded_names"],["Forwarded"]);self.assertEqual(e["forwarded_ordinals"],[11])
    def test_bad_export_no_negative_certainty(self):
        b=export_fixture();struct.pack_into("<H",b,0x262,1000);self.dll.write_bytes(b)
        r=pecheck.analyze(self.dll,include_exports=True)
        self.assertFalse(r["exports"]["complete"]);self.assertEqual(r["state"],"partial")
    def test_targeted_compare_and_unknown(self):
        self.exe.write_bytes(import_fixture());self.dll.write_bytes(export_fixture())
        report=pecheck.analyze(self.exe,include_symbols=True)
        with patch("core.engine_dll",side_effect=lambda engine,arch,dll:self.dll if dll in ("vcruntime140.dll","winhttp.dll") else None):
            x=core.compare_engine_exports(self.exe,report,["wine"])
        row=x["engines"][0]
        self.assertEqual((row["declared"],row["forwarded"],row["not_declared"],row["unknown"]),(2,1,1,1))
        self.assertIn("winhttp.dll!Missing",row["not_declared_examples"])
    def test_user_local_dll_not_assumed_missing(self):
        self.exe.write_bytes(import_fixture());(self.d/"WINHTTP.DLL").write_bytes(b"app supplied")
        self.dll.write_bytes(export_fixture())
        with patch("core.engine_dll",return_value=self.dll):
            x=core.compare_engine_exports(self.exe,engines=["wine"])
        self.assertIn("winhttp.dll",x["engines"][0]["unknown_dlls"])
    def test_cli_read_only(self):
        self.exe.write_bytes(import_fixture())
        env=dict(os.environ,WISP5_DATA=str(self.d/"library"))
        q=subprocess.run([sys.executable,"src/wisp.py","--compare-engines",str(self.exe)],env=env,capture_output=True,text=True,timeout=10)
        self.assertEqual(q.returncode,0,q.stderr)
        self.assertEqual(json.loads(q.stdout)["observed_symbols"],4)
        self.assertFalse((self.d/"library").exists())
