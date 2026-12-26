import tempfile,pathlib,struct,unittest
from unittest.mock import patch
import core
from tests.test_pecheck import fixture
class StatusTests(unittest.TestCase):
    def test_unknown_child_is_not_install_success(self):
        r=core.installer_result(0,"timeout")
        self.assertIn("미확인",core.installer_result_summary(r))
        self.assertEqual(r["candidate_count"],0)
    def test_confirmed_candidates_are_not_completion(self):
        r=core.installer_result(0,"confirmed",(["a.exe","b.exe"],False))
        self.assertEqual(r["candidate_count"],2)
        self.assertIn("부분 검색",core.installer_result_summary(r))
        self.assertNotIn("설치 성공",core.installer_result_summary(r))
    def test_confirmed_no_candidates(self):
        r=core.installer_result(0,"confirmed",([],True))
        self.assertIn("미발견",core.installer_result_summary(r))
    def test_failed_and_cancelled(self):
        self.assertIn("실패 가능",core.installer_result_summary(core.installer_result(9,"confirmed")))
        self.assertIn("취소",core.installer_result_summary(core.installer_result(1,"cancelled")))
    def test_explicit_http_classification(self):
        for text,key in [("HTTP/1.1 403 Forbidden","HTTP access"),("HTTP status code: 407","HTTP access"),("HTTP 404","HTTP source"),("HTTP 429","HTTP server"),("http_status=503","HTTP server")]:
            self.assertIn(key,[k for k,_ in core.network_diagnosis(text)],text)
        self.assertFalse(core.network_diagnosis("loaded resource 404 503; HTTP 200"))
    def test_tls_channel_distinguished(self):
        found=dict(core.network_diagnosis("WinHTTP error 12157"))
        self.assertIn("보안 채널",found["TLS"])
        self.assertIn("TLS",dict(core.network_diagnosis("WinHTTP error 12045")))
        self.assertNotIn("TLS",dict(core.network_diagnosis("file 12157.bin")))
    def test_console_installer_captures_stdout(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"setup.exe"
            for subsystem,expected in [(3,True),(2,False)]:
                p.write_bytes(fixture(subsystem=subsystem));a=core.new_app(p)
                with patch("core.runner",return_value="wine"):
                    cmd=core.command_for_mode(a)
                self.assertEqual("/b" in cmd,expected)
                self.assertIn("/wait",cmd);self.assertIn("/unix",cmd)
    def test_unverified_installer_not_ranked_as_success(self):
        with tempfile.TemporaryDirectory() as d:
            d=pathlib.Path(d);p=d/"setup.exe";p.write_bytes(fixture())
            a=core.new_app(p);b=core.new_app(p);b["runner"]="other"
            b["last_attempt"]={"identity":core.attempt_identity(b),"runner":"other","exit":0,"at":"today","installer_result":core.installer_result(0,"timeout")}
            row=core.engine_choices(a,[{"name":"other","kind":"wine","value":"other"}],[b],d)[0]
            self.assertEqual(row["rank"],1);self.assertIn("미확인",row["evidence"])
            b["last_attempt"]["installer_result"]=core.installer_result(0,"confirmed",(["installed.exe"],True))
            row=core.engine_choices(a,[{"name":"other","kind":"wine","value":"other"}],[b],d)[0]
            self.assertEqual(row["rank"],0)
