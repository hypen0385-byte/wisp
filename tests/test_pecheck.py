import json
import os
import pathlib
import random
import struct
import subprocess
import sys
import tempfile
import unittest
import pecheck

def fixture(bits=64, machine=None, subsystem=2, managed=False, legacy_delay=False):
    # Synthetic inert metadata; never execute this buffer.
    raw=bytearray(0x800)
    raw[:2]=b"MZ"
    struct.pack_into("<I",raw,60,0x80)
    raw[0x80:0x84]=b"PE\0\0"
    optsize=224 if bits==32 else 240
    struct.pack_into("<HHIIIHH",raw,0x84,machine or (0x14c if bits==32 else 0x8664),1,0,0,0,optsize,2)
    o=0x98
    struct.pack_into("<H",raw,o,0x10b if bits==32 else 0x20b)
    struct.pack_into("<I" if bits==32 else "<Q",raw,o+(28 if bits==32 else 24),0x400000)
    struct.pack_into("<HH",raw,o+40,6,0)
    struct.pack_into("<HH",raw,o+48,6,1)
    struct.pack_into("<I",raw,o+60,0x200)
    struct.pack_into("<H",raw,o+68,subsystem)
    d=o+(96 if bits==32 else 112)
    struct.pack_into("<I",raw,d-4,16)
    struct.pack_into("<II",raw,d+8,0x1000,60)
    struct.pack_into("<II",raw,d+13*8,0x1080,64)
    if managed:
        struct.pack_into("<II",raw,d+14*8,0x1180,72)
        struct.pack_into("<I",raw,0x380,72)
        struct.pack_into("<I",raw,0x390,1)
    s=o+optsize
    raw[s:s+6]=b".idata"
    struct.pack_into("<IIII",raw,s+8,0x600,0x1000,0x600,0x200)
    struct.pack_into("<IIIII",raw,0x200,0,0,0,0x1100,0)
    struct.pack_into("<IIIII",raw,0x214,0,0,0,0x1120,0)
    for off,name in ((0x300,b"VCRUNTIME140.dll\0"),(0x320,b"WINHTTP.dll\0"),(0x340,b"D3D12.dll\0")):
        raw[off:off+len(name)]=name
    struct.pack_into("<IIIIIIII",raw,0x280,0 if legacy_delay else 1,0x401140 if legacy_delay else 0x1140,0,0,0,0,0,0)
    return raw

class PETests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=pathlib.Path(self.tmp.name)/"fixture.exe"
    def tearDown(self):self.tmp.cleanup()
    def check(self,raw):
        self.path.write_bytes(raw)
        return pecheck.analyze(self.path)
    def test_x64_complete(self):
        x=self.check(fixture(managed=True))
        self.assertEqual(x["state"],"parsed",x)
        self.assertEqual(x["architecture"],"x64")
        self.assertEqual(x["subsystem"],"Windows GUI")
        self.assertEqual(x["os_header_version"],"6.0")
        self.assertEqual(x["subsystem_version"],"6.1")
        self.assertEqual(x["imports"],["vcruntime140.dll","winhttp.dll"])
        self.assertEqual(x["delay_imports"],["d3d12.dll"])
        self.assertEqual(x["clr_flags"],"0x00000001")
        self.assertIn("managed .NET",x["indicators"])
        self.assertIn("Direct3D 12 / Vulkan",x["indicators"])
        self.assertIn("network APIs",x["indicators"])
    def test_x86_legacy_delay(self):
        x=self.check(fixture(bits=32,legacy_delay=True))
        self.assertEqual(x["state"],"parsed",x)
        self.assertEqual(x["bits"],32)
        self.assertEqual(x["delay_imports"],["d3d12.dll"])
    def test_native_driver_and_arm(self):
        x=self.check(fixture(machine=0xaa64,subsystem=1))
        self.assertIn("non-Win32 desktop subsystem",x["indicators"])
        self.assertIn("non-x86/x64 machine",x["indicators"])
    def test_truncated_header(self):
        for raw in (b"",b"MZ",fixture()[:0x90],fixture()[:0xc0]):
            self.assertEqual(self.check(raw)["state"],"invalid")
    def test_bad_import(self):
        raw=fixture()
        struct.pack_into("<I",raw,0x20c,0xfffffff0)
        x=self.check(raw)
        self.assertEqual(x["state"],"partial",x)
        self.assertEqual(x["imports"],["winhttp.dll"])
    def test_malformed_clr_directory(self):
        raw=fixture(managed=True)
        struct.pack_into("<I",raw,0x380,0)
        x=self.check(raw)
        self.assertEqual(x["state"],"partial")
        self.assertFalse(x["clr_header"])
    def test_bad_directory_count(self):
        raw=fixture()
        struct.pack_into("<I",raw,0x98+108,0xffffffff)
        self.assertEqual(self.check(raw)["state"],"partial")
    def test_reject_fifo(self):
        os.mkfifo(self.path)
        self.assertEqual(pecheck.analyze(self.path)["state"],"invalid")
    def test_bounded_random_corruption(self):
        rng=random.Random(42)
        for _ in range(96):
            raw=fixture()
            for __ in range(10):raw[rng.randrange(len(raw))]=rng.randrange(256)
            x=self.check(raw)
            self.assertIn(x["state"],("partial","parsed","invalid"))
            self.assertLessEqual(len(x["imports"]),256)
            self.assertLessEqual(len(x["warnings"]),24)
    def test_cli_json_does_not_register_or_run(self):
        self.path.write_bytes(fixture())
        env=dict(os.environ,WISP5_DATA=str(self.path.parent/"library"))
        ret=subprocess.run([sys.executable,"src/wisp.py","--inspect",str(self.path)],env=env,capture_output=True,text=True,timeout=5)
        self.assertEqual(ret.returncode,0,ret.stderr)
        self.assertEqual(json.loads(ret.stdout)["architecture"],"x64")
        self.assertFalse((self.path.parent/"library").exists())
        self.path.write_bytes(b"invalid")
        ret=subprocess.run([sys.executable,"src/wisp.py","--inspect",str(self.path)],env=env,capture_output=True,text=True,timeout=5)
        self.assertEqual(ret.returncode,1,ret.stderr)
