import unittest,tempfile,pathlib
import core
from tests.test_pecheck import fixture
class LibraryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();d=pathlib.Path(self.tmp.name)
        p=d/"z.exe";p.write_bytes(fixture());self.a=core.new_app(p,"Zulu App");self.a.update(favorite=True,last_run="2026-12-25 07:00:00",runs=3)
        p=d/"a.exe";p.write_bytes(fixture());self.b=core.new_app(p,"Alpha App");self.b.update(last_run="2026-12-26 07:00:00",runs=1)
        p=d/"demo.py";p.write_text("print(1)");self.local=core.new_app(p,"Python demo");self.local["runs"]=9
        self.external=core.new_external("Steam Example","Steam","123")
        p=d/"missing.exe";p.write_bytes(fixture());self.missing=core.new_app(p,"Missing");p.unlink()
        self.hidden={"id":"hidden-apk","name":"Old","file":str(d/"old.apk"),"kind":"apk"}
        self.apps=[self.b,self.a,self.external,self.missing,self.local,self.hidden]
    def tearDown(self):self.tmp.cleanup()
    def test_hidden_and_favorite_order(self):
        out=core.library_rows(self.apps)
        self.assertEqual(out[0],self.a)
        self.assertNotIn(self.hidden,out)
    def test_sort_orders(self):
        self.assertEqual(core.library_rows(self.apps,order="이름순")[0],self.b)
        self.assertEqual(core.library_rows(self.apps,order="최근 실행순")[0],self.b)
        self.assertEqual(core.library_rows(self.apps,order="실행 횟수순")[0],self.local)
    def test_categories(self):
        self.assertEqual(set(a["id"] for a in core.library_rows(self.apps,category="Windows")),{x["id"] for x in (self.a,self.b,self.missing)})
        self.assertEqual(core.library_rows(self.apps,category="Linux / 로컬"),[self.local])
        self.assertEqual(core.library_rows(self.apps,category="외부 런처"),[self.external])
        self.assertEqual(core.library_rows(self.apps,category="파일 없음"),[self.missing])
    def test_multiword_casefold_scope(self):
        self.assertEqual(core.library_rows(self.apps,"alpha EXE"),[self.b])
        self.assertEqual(core.library_rows(self.apps,"app",scope="즐겨찾기"),[self.a])
        self.assertEqual(core.library_rows(self.apps,scope="실행 중",running=[self.external["id"]]),[self.external])
    def test_invalid_history_safe(self):
        self.b["runs"]="99";self.b["last_run"]="not a date"
        self.assertEqual(core.library_rows(self.apps,order="최근 실행순")[0],self.a)
        self.assertEqual(core.library_rows(self.apps,order="실행 횟수순")[0],self.local)
