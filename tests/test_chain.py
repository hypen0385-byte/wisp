import tempfile,pathlib,unittest
import core
from tests.test_api_compare import import_fixture
class ChainTests(unittest.TestCase):
    def test_opt_in_and_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/"app.exe";p.write_bytes(import_fixture())
            a=core.new_app(p);a["mode"]="normal"
            self.assertEqual(core.job_kind(a),"launch")
            base=core.attempt_identity(a)
            a["wait_children"]=True
            self.assertEqual(core.job_kind(a),"chain")
            self.assertNotEqual(base,core.attempt_identity(a))
            a["mode"]="installer";self.assertEqual(core.job_kind(a),"installer")
    def test_summary_does_not_assert_child_success(self):
        self.assertIn("개별 종료 코드 미확인",core.chain_result_summary(0,"confirmed"))
        self.assertIn("종료 미확인",core.chain_result_summary(0,"timeout"))
    def test_latest_log(self):
        t="--- 2026-01-01 12:00:00 launch ---\nold\n--- 2026-01-01 12:01:00 chain ---\nnew\n"
        self.assertNotIn("old",core.latest_log(t))

    def test_persisted_summary_requires_current_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/"app.exe";p.write_bytes(import_fixture())
            a=core.new_app(p);a.update(mode="normal",wait_children=True,last_exit=0)
            a["last_attempt"]={"identity":core.attempt_identity(a),"runner":"wine","exit":0,"child_wait":"confirmed"}
            self.assertIn("하위 작업 종료 확인",core.matching_chain_summary(a))
            self.assertIsNone(core.matching_chain_summary(dict(a,args="changed")))
