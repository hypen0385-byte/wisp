import pathlib,struct,tempfile,unittest
import core
from tests.test_api_compare import import_fixture

def shortcut(base,suffix="",wide=False):
    prefix=bytearray(76)
    prefix[:20]=bytes.fromhex("4c0000000114020000000000c000000000000046")
    struct.pack_into("<I",prefix,20,2)
    header=36 if wide else 28
    ascii_base=base.encode("ascii","replace")+b"\0";ascii_suffix=suffix.encode("ascii","replace")+b"\0"
    volume=b"\x10\0\0\0"+b"\0"*12
    off=header+len(volume)
    data=bytearray(header)+volume+ascii_base+ascii_suffix
    if wide:
        bwide=len(data);data+=base.encode("utf-16-le")+b"\0\0";swide=len(data);data+=suffix.encode("utf-16-le")+b"\0\0"
        struct.pack_into("<II",data,28,bwide,swide)
    struct.pack_into("<7I",data,0,len(data),header,1,header,off,0,off+len(ascii_base))
    return bytes(prefix+data)

class ShortcutRankTests(unittest.TestCase):
    def test_plain_and_unicode(self):
        self.assertEqual(core.shortcut_target(shortcut(r"C:\Program Files","App.exe")),("program files","app.exe"))
        self.assertEqual(core.shortcut_target(shortcut(r"C:\도구\앱.exe","",True)),("도구","앱.exe"))
        self.assertEqual(core.shortcut_target(shortcut(r"C:\A\App.exe","App.exe")),("a","app.exe"))
    def test_reject_untrusted_targets(self):
        for base in (r"Z:\host\x.exe",r"\\server\share\x.exe",r"C:\A\..\x.exe",r"C:\A\file.exe:stream",r"C:\A\x.bat"):
            self.assertIsNone(core.shortcut_target(shortcut(base)),base)
        invalid=bytearray(shortcut(r"C:\A\app.exe"));struct.pack_into("<I",invalid,76+16,999999)
        self.assertIsNone(core.shortcut_target(invalid))
        self.assertIsNone(core.shortcut_target(b"x"*150))
    def test_rank_only_known_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=pathlib.Path(tmp);p=d/"installer.exe";p.write_bytes(import_fixture())
            a=core.new_app(p);drive=core.prefix_for(a,d)/"drive_c";program=drive/"Program Files"/"QA";program.mkdir(parents=True)
            auxiliary=program/"aaa.exe";main=program/"main.exe"
            for x in (auxiliary,main):x.write_bytes(import_fixture())
            start=drive/"ProgramData/Microsoft/Windows/Start Menu/Programs";start.mkdir(parents=True)
            (start/"App.lnk").write_bytes(shortcut(r"C:\Program Files\QA\main.exe"))
            (start/"Outside.lnk").write_bytes(shortcut(r"Z:\some\app.exe"))
            self.assertEqual(core.rank_install_candidates(a,[auxiliary,main],d),[main,auxiliary])
            self.assertEqual(core.rank_install_candidates(a,[auxiliary],d),[auxiliary])
