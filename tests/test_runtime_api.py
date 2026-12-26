import tempfile,unittest,pathlib
from unittest.mock import patch
import core
from tests.test_api_compare import import_fixture

class RuntimeApiTests(unittest.TestCase):
    def test_parser(self):
        raw="wine: Call from 000000017002D3F8 to unimplemented function KERNEL32.dll.CopyFile2, aborting\n"
        self.assertEqual(core.runtime_api_errors(raw*2),[{"dll":"kernel32.dll","symbol":"CopyFile2"}])
        self.assertEqual(core.runtime_api_errors("fake unimplemented function KERNEL32.dll.CopyFile2\nwine: unimplemented function ../foo.dll.bad\n"),[])
        self.assertEqual(core.runtime_api_errors("0024:wine: Unimplemented function foo.dll.#12\n"),[{"dll":"foo.dll","symbol":12}])
        self.assertEqual(core.runtime_api_errors(raw+"x"*102401),[])
    def test_matching_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/"x.exe";p.write_bytes(import_fixture())
            a=core.new_app(p);record={"identity":core.attempt_identity(a),"runner":"wine","exit":9,"api_errors":[{"dll":"KERNEL32.dll","symbol":"CopyFile2"},{"dll":"../bad.dll","symbol":"bad"}]}
            a["last_attempt"]=record
            self.assertEqual(core.matching_runtime_api(a),[{"dll":"kernel32.dll","symbol":"CopyFile2"}])
            self.assertEqual(core.matching_runtime_api(dict(a,args="new")),[])
            self.assertEqual(core.matching_runtime_api(dict(a,runner="other")),[])
            record["exit"]=0
            self.assertEqual(core.matching_runtime_api(a),[])
    def test_signals_separate_from_static(self):
        k="kernel32.dll!name:CopyFile2"
        rows=[{"engine":"wine","name":"Wine 9","declared":0,"not_declared":1,"unknown":0,"known_symbols":{k:False}},
              {"engine":"new","name":"Wine 12","declared":1,"not_declared":0,"unknown":0,"known_symbols":{k:True}}]
        opts=[{"kind":"wine","value":"wine","rank":3},{"kind":"wine","value":"new","rank":2}]
        result={"engines":rows,"current":"wine","observed_symbols":1}
        self.assertEqual(core.runtime_api_leads(opts,result)["new"]["extra"],1)
        opts[1]["rank"]=3
        self.assertEqual(core.runtime_api_leads(opts,result),{})
        opts[1]["rank"]=2
        rows[0]["known_symbols"][k]=True
        self.assertEqual(core.runtime_api_leads(opts,result),{})

if __name__=="__main__":unittest.main()
