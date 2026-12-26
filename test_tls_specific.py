import unittest,core
class TlsSpecificTests(unittest.TestCase):
    def test_wire_cert_diagnosis_precedes_channel(self):
        text="0140:warn:winhttp:netconn_secure_connect cert verify failed: 12045\nWinHTTP error 12157"
        result=dict(core.network_diagnosis(text))["TLS"]
        self.assertIn("12045",result);self.assertIn("신뢰할 수 없는",result)
        self.assertNotIn("보안 채널 연결 실패",result)
    def test_name(self):
        text="00d4:warn:winhttp:netconn_secure_connect cert verify failed: 12038\nWinHTTP error 12157"
        self.assertIn("이름과 접속 주소 불일치",dict(core.network_diagnosis(text))["TLS"])
    def test_generic_remains_generic(self):
        self.assertIn("보안 채널 연결 실패",dict(core.network_diagnosis("WinHTTP error 12157"))["TLS"])
