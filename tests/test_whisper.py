import pathlib,struct,tempfile,unittest
import core,pecheck
from tests.test_pecheck import fixture

def pad(b):return b+b"\0"*(-len(b)%4)
def node(key,value=b"",typ=0,children=()):
    prefix=pad(b"\0"*6+(key+"\0").encode("utf-16-le"))
    out=bytearray(prefix+pad(value)+b"".join(children))
    struct.pack_into("<HHH",out,0,len(out),len(value)//2 if typ==1 else len(value),typ)
    return bytes(out)
def resource_fixture(desc="Example Installer"):
    value=node("FileDescription",(desc+"\0").encode("utf-16-le"),1)
    table=node("040904B0",children=(value,))
    version=node("VS_VERSION_INFO",children=(node("StringFileInfo",children=(table,)),))
    raw=fixture()+bytearray(0x800)
    struct.pack_into("<II",raw,0x98+112+16,0x1600,0x800)
    struct.pack_into("<IIII",raw,0x98+240+8,0xe00,0x1000,0xe00,0x200)
    base=0x800
    for off,ident,target in ((0,16,24|0x80000000),(24,1,48|0x80000000),(48,0x409,72)):
        struct.pack_into("<HH",raw,base+off+12,0,1)
        struct.pack_into("<II",raw,base+off+16,ident,target)
    struct.pack_into("<IIII",raw,base+72,0x1700,len(version),0,0)
    raw[base+256:base+256+len(version)]=version
    return raw

class WhisperTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.data=pathlib.Path(self.tmp.name);self.path=self.data/"portable.exe"
    def tearDown(self):self.tmp.cleanup()
    def test_structured_version_and_auto(self):
        self.path.write_bytes(resource_fixture())
        r=pecheck.analyze(self.path,include_resources=True)
        self.assertEqual(r["version_fields"]["FileDescription"],"Example Installer")
        self.assertEqual(r["analyzer"],"Whisper")
        self.assertIn("FileDescription: Example Installer",r["installer_indicators"])
        self.assertTrue(core.installer_mode({"file":str(self.path)}))
        self.assertFalse(core.installer_mode({"file":str(self.path),"mode":"normal"}))
        self.assertEqual(pecheck.analyze(self.path)["version_fields"],{})
    def test_cache_invalidates_and_no_random_string_scan(self):
        self.path.write_bytes(resource_fixture())
        self.assertTrue(pecheck.installer_evidence(self.path))
        raw=resource_fixture("Example Editor");raw[0x400:0x41d]=b"Installer" + b"\0"*20
        self.path.write_bytes(raw)
        self.assertFalse(pecheck.installer_evidence(self.path))
    def test_bad_resource_tree(self):
        raw=resource_fixture();struct.pack_into("<I",raw,0x800+20,0x80000000)
        self.path.write_bytes(raw)
        r=pecheck.analyze(self.path,include_resources=True)
        self.assertIn("partial or malformed PE resource metadata",r["warnings"])
        self.assertFalse(r["installer_indicators"])
    def test_manifest_text(self):
        desc,nsis=pecheck._manifest_facts(b'<assembly><description>Nullsoft Install System</description><assemblyIdentity name="Nullsoft.NSIS.exehead"/></assembly>')
        self.assertEqual(desc,"Nullsoft Install System")
        self.assertTrue(nsis)
        self.assertTrue(pecheck._installer_facts({},desc,nsis))
    def test_builtin_excluded_but_custom_same_name_kept(self):
        self.path.write_bytes(fixture())
        a=core.new_app(self.path);drive=core.prefix_for(a,self.data)/"drive_c";paths=[]
        for sub in ("Program Files/Internet Explorer/iexplore.exe","Program Files (x86)/Windows Media Player/wmplayer.exe","Program Files/Windows NT/Accessories/wordpad.exe","Program Files/MyApp/wordpad.exe"):
            p=drive/sub;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(fixture());paths.append(p)
        got,complete=core.installed_snapshot(a,self.data)
        self.assertTrue(complete);self.assertEqual(list(got),paths[-1:])

class EngineEvidenceTests(unittest.TestCase):
    def test_preference_only_identical_symbol_coverage(self):
        rows=[{"engine":"a","name":"A","known_symbols":{"dll!X":True,"dll!Y":True}},
              {"engine":"b","name":"B","known_symbols":{"dll!X":True,"dll!Y":False}},
              {"engine":"c","name":"C","known_symbols":{"dll!X":True}}]
        prefs=core.static_engine_preferences(rows)
        self.assertEqual([(x["candidate"],x["compared_with"],x["extra_declarations"]) for x in prefs],[("A","B",1)])
    def test_tradeoff_and_equal_have_no_preference(self):
        rows=[{"engine":"a","name":"A","known_symbols":{"X":True,"Y":False}},
              {"engine":"b","name":"B","known_symbols":{"X":False,"Y":True}}]
        self.assertEqual(core.static_engine_preferences(rows),[])
    def test_real_log_advisories_not_automatic_runtime(self):
        logs="WASAPI can't find requested audio endpoint\nntlm_auth was not found"
        keys={k for k,v in core.all_repairs(logs)}
        self.assertTrue({"Audio","NTLM"}<=keys)
        self.assertFalse(keys&set(core.RUNTIMES))

if __name__=="__main__":unittest.main()
