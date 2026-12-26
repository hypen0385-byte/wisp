import pathlib, subprocess, tempfile, unittest
from unittest.mock import patch
import core
from tests.test_pecheck import fixture

class WindowsArgsTests(unittest.TestCase):
    def test_unquoted_windows_path_preserved(self):
        text=r'C:\Tools\file.txt --open "C:\My Files\한국어.txt"'
        self.assertEqual(core.split_windows_args(text),[r'C:\Tools\file.txt','--open',r'C:\My Files\한국어.txt'])
        self.assertNotEqual(core.split_app_args({'args':text}),core.split_windows_args(text))
    def test_crt_roundtrip(self):
        samples=['','hello','one two','한국어','a"b','C:\\path\\','C:\\some path\\','\\\\server\\share','a\\\"b',"it's",'^&|','a\tb']
        for args in (samples,[],['',''],['a','b']+[x for x in samples for _ in range(3)]):
            self.assertEqual(core.split_windows_args(subprocess.list2cmdline(args)),args)
        self.assertEqual(core.split_windows_args('"a""b"'),['a"b'])
    def test_reject_malformed(self):
        for text in ('"unclosed','a\x00b'):
            with self.assertRaises(ValueError):core.split_windows_args(text)
        with self.assertRaises(ValueError):core.split_app_args({'args':'x','args_style':'unknown'})
    def test_engine_variant_and_installer_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=pathlib.Path(tmp);p=d/'setup.exe';p.write_bytes(fixture())
            a=core.new_app(p);a.update(mode='installer',args=r'/dir=C:\Tools',args_style='windows')
            old=core.attempt_identity(dict(a,args_style='posix'))
            self.assertNotEqual(old,core.attempt_identity(a))
            self.assertEqual(core.launch_cmd(a)[-1],r'/dir=C:\Tools')
            installed=core.prefix_for(a,d)/'drive_c'/'app.exe';installed.parent.mkdir(parents=True);installed.write_bytes(fixture())
            core.link_installed(a,installed,d)
            self.assertEqual(a['args_style'],'posix')
            self.assertEqual(a['installer_args_style'],'windows')
            with patch('core.installed_runners',return_value=['wine']),patch('core.runner',return_value='wine'),patch('core.wineserver_for'),patch('core.preflight'):
                variant=core.engine_variant(a,'wine',d)
            self.assertEqual(variant['args_style'],'windows')
            core.reconnect_installer(a)
            self.assertEqual(core.split_app_args(a),[r'/dir=C:\Tools'])
    def test_bottles_preserves_tokens(self):
        import shlex
        from types import SimpleNamespace
        with patch('core.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout='--args ARGS')):
            result=core.bottles_file_args(['bottles-cli'],r'--dir "C:\My Files"','windows')
            self.assertEqual(shlex.split(result[0].split('=',1)[1]),['--dir',r'C:\My Files'])
