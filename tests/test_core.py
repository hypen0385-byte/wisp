import unittest,tempfile,struct,json,os
from pathlib import Path
from unittest.mock import patch
import core
class CoreTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.p=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def pe(self,name="test.exe",arch=0x8664):
  p=self.p/name;h=bytearray(128);h[:2]=b'MZ';struct.pack_into('<I',h,60,64);h[64:68]=b'PE\0\0';struct.pack_into('<H',h,68,arch);p.write_bytes(h);return p
 def test_x64(self):self.assertEqual(core.inspect_file(self.pe()),("EXE","x64 (64-bit)"))
 def test_x86(self):self.assertEqual(core.inspect_file(self.pe(arch=0x14c))[1],"x86 (32-bit)")
 def test_bad(self):
  p=self.p/"bad.exe";p.write_bytes(b"MZ");self.assertRaises(ValueError,core.inspect_file,p)
 def test_msi(self):
  p=self.p/"test.msi";p.write_bytes(bytes.fromhex("d0cf11e0a1b11ae1")+bytes(80));self.assertEqual(core.inspect_file(p)[0],"MSI installer")
  p.write_bytes(b"MZ");self.assertRaises(ValueError,core.inspect_file,p)
 def test_ARM(self):self.assertRaises(ValueError,core.new_app,self.pe(arch=0xaa64))
 def test_atomic(self):
  core.atomic_json(self.p/"library.json",[core.new_app(self.pe())]);self.assertEqual(len(core.load_apps(self.p)),1)
 def test_parse_args(self):
  a=core.new_app(self.pe());a["args"]='--name "Hello world" ; echo BAD'
  with patch("core.runner",return_value="/usr/bin/wine"):self.assertEqual(core.launch_cmd(a)[2:],["--name","Hello world",";","echo","BAD"])
 def test_prefix_traversal(self):
  a=core.new_app(self.pe());a["id"]="../../bad";self.assertRaises(ValueError,core.prefix_for,a,self.p)
 def test_env(self):
  a=core.new_app(self.pe());a["graphics"]="OpenGL / WineD3D"
  e=core.env_for(a,self.p);self.assertNotIn("WINEARCH",e);self.assertIn("dxgi=b",e["WINEDLLOVERRIDES"]);self.assertIn("prefixes",e["WINEPREFIX"])
 def test_migration(self):
  d=self.p/"legacy"/"123";d.mkdir(parents=True);f=d/"app.json"
  old={"name":"Old","file":str(self.pe()),"args":"","star":True};f.write_text(json.dumps(old));before=f.read_bytes()
  r=core.migrate_legacy(d.parent);self.assertEqual(len(r),1);self.assertEqual(r[0]["name"],"Old");self.assertEqual(core.merge_legacy(r,r),r);self.assertEqual(f.read_bytes(),before);self.assertTrue(r[0]["favorite"])
 def test_disk_guard(self):
  a=core.new_app(self.pe());self.assertRaises(ValueError,core.preflight,a,self.p,10**20)
 def test_legacy_existing(self):
  a=core.new_app(self.pe());p=core.prefix_for(a,self.p);p.mkdir(parents=True);(p/"system.reg").touch();self.assertEqual(core.preflight(a,self.p,10**20),p)
 def test_diagnosis(self):
  v=core.diagnose_log("err vcruntime140.dll failed to create device no space left")
  self.assertEqual({k for k,_ in v},{"Visual C++ 2022","OpenGL / WineD3D","Storage"})
 def test_runtime_allowlist(self):self.assertRaises(ValueError,core.runtime_cmd,{}, "rm -rf /")
 def test_bad_db(self):
  (self.p/"library.json").write_text('{"bad":1}');self.assertRaises(ValueError,core.load_apps,self.p)
 def test_steam_command(self):
  a=core.new_external("Game","Steam","123")
  with patch("core.external_base",return_value=["steam"]):self.assertEqual(core.external_cmd(a),["steam","-applaunch","123"])
 def test_external_reject_bad_id(self):self.assertRaises(ValueError,core.new_external,"Game","Lutris","1; rm")
 def test_bottles_command(self):
  a=core.new_external("Game","Bottles","Game Name","Bottle One")
  with patch("core.external_base",return_value=["bottles-cli"]):self.assertEqual(core.external_cmd(a),["bottles-cli","run","-b","Bottle One","-p","Game Name"])
 def test_lutris_command(self):
  a=core.new_external("Game","Lutris","42")
  with patch("core.external_base",return_value=["lutris"]):self.assertEqual(core.external_cmd(a),["lutris","lutris:rungameid/42"])
 def test_existing_duplicate(self):
  path=self.pe();a=core.new_app(path);self.assertIs(core.find_existing([a],path),a)
 def test_installed_scan(self):
  a=core.new_app(self.pe());base=core.prefix_for(a,self.p)/"drive_c"/"Program Files"/"Game"
  base.mkdir(parents=True);src=self.pe("candidate.exe");(base/"Game.exe").write_bytes(src.read_bytes());(base/"uninstall.exe").write_bytes(src.read_bytes());(base/"link.exe").symlink_to(src)
  self.assertEqual([x.name for x in core.list_installed(a,self.p)],["Game.exe"])
 def test_repair_latest(self):
  text="--- 2026-12-24 12:00:00 launch ---\nmissing vcruntime140.dll\n--- 2026-12-25 12:00:00 launch ---\nfailed to create device"
  self.assertEqual([x[0] for x in core.repair_plan(text)],["OpenGL / WineD3D"])
 def test_repair_no_generic(self):
  self.assertFalse(core.repair_plan("Vulkan device reported; vcruntime140 loaded successfully"))
 def test_pe_imports_bounds(self):
  self.assertEqual(core.pe_imports(self.pe()),[])
 def test_pe_imports_real(self):
  p=Path("/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/cmd.exe")
  if not p.is_file():self.skipTest("Wine binary not installed")
  self.assertTrue(any(x.casefold()=="kernel32.dll" for x in core.pe_imports(p)))
 def test_steam_discovery(self):
  base=self.p/"Steam"/"steamapps";(base/"common"/"Sample").mkdir(parents=True)
  (base/"appmanifest_123.acf").write_text('"AppState" { "appid" "123" "name" "Sample" "StateFlags" "4" "installdir" "Sample" }')
  (base/"appmanifest_234.acf").write_text('"AppState" { "appid" "234" "name" "Not installed" "StateFlags" "2" "installdir" "Other" }')
  a=core.steam_games([base.parent]);self.assertEqual([x["file"] for x in a],["123"]);self.assertEqual(core.merge_external(a,a),[])
 def test_lutris_discovery(self):
  import sqlite3
  p=self.p/"lutris.db";db=sqlite3.connect(p)
  db.execute("create table games(id integer,name text,installed integer)");db.executemany("insert into games values(?,?,?)",[(1,"Game",1),(2,"Not installed",0)]);db.commit();db.close()
  self.assertEqual([a["file"] for a in core.lutris_games([p])],["1"])
 def test_web_setup_mode(self):
  a=core.new_app(self.pe("WebSetup.exe"));self.assertTrue(core.installer_mode(a))
  with patch("core.runner",return_value="/usr/bin/wine"):self.assertEqual(core.command_for_mode(a),["/usr/bin/wine","start","/wait","/unix",a["file"]])
  a["mode"]="normal";self.assertFalse(core.installer_mode(a))
 def test_installer_msi_dispatch(self):
  f=self.p/"setup.msi";f.write_bytes(bytes.fromhex("d0cf11e0a1b11ae1")+bytes(80));a=core.new_app(f)
  with patch("core.runner",return_value="/usr/bin/wine"):self.assertEqual(core.command_for_mode(a),["/usr/bin/wine","msiexec","/i",str(f)])
 def test_network_error_classes(self):
  entries=core.all_repairs("err: missing winhttp.dll\n12007 ERROR_WINHTTP_NAME_NOT_RESOLVED\n0x80072f8f")
  self.assertEqual({x[0] for x in entries},{"WinHTTP (native DLL)","Network","TLS"})
 def test_generic_http_not_error(self):
  self.assertFalse(core.network_diagnosis("trace: winhttp.dll loaded successfully\nHTTP 200"))
 def test_prefix_repair_backup(self):
  a=core.new_app(self.pe());p=core.prefix_for(a,self.p);p.mkdir(parents=True)
  for n in ("system.reg","user.reg","userdef.reg"):(p/n).write_text("#arch=win64\nfixture")
  wd=p/"drive_c/windows/system32";wd.mkdir(parents=True);(wd/"kernel32.dll").touch()
  self.assertTrue(core.prefix_status(a,self.p)["complete"]);self.assertEqual(core.prefix_status(a,self.p)["arch"],"win64")
  with patch("core.runner",return_value="/usr/bin/wine"),patch("core.shutil.disk_usage",return_value=type("Disk",(),{"free":2**30})()):
   cmd,dest=core.prefix_repair(a,self.p)
  self.assertEqual(cmd,["/usr/bin/wine","wineboot","--update"]);self.assertEqual((dest/"system.reg").read_text(),(p/"system.reg").read_text())
 def test_https_no_insecure(self):
  for url in ("http://example.org","https://user:pass@example.org"):
   self.assertRaises(ValueError,core.https_probe,url)
 def test_version_mismatch(self):
  self.assertIn("Runner mismatch",[x[0] for x in core.network_diagnosis("wine client error:0: version mismatch 0/395")])
 def test_game_virtual_desktop(self):
  a=core.new_app(self.pe("Game File.exe"));a.update(desktop="800x600",gamemode=False,args='--name "A B"');self.assertEqual(core.job_kind(a),"game")
  with patch("core.runner",return_value="/usr/bin/wine"):
   self.assertEqual(core.command_for_mode(a),["/usr/bin/wine","explorer",f"/desktop=Wisp-{a['id'][:12]},800x600",a["file"],"--name","A B"])
 def test_game_mode_wrapper(self):
  a=core.new_app(self.pe());a["gamemode"]=True
  with patch("core.runner",return_value="/usr/bin/wine"),patch("core.shutil.which",return_value="/usr/bin/gamemoderun"):
   self.assertEqual(core.command_for_mode(a),["/usr/bin/gamemoderun","/usr/bin/wine",a["file"]])
  with patch("core.runner",return_value="/usr/bin/wine"),patch("core.shutil.which",return_value=None):
   self.assertRaises(ValueError,core.command_for_mode,a)
 def test_game_settings_do_not_wrap_installers(self):
  a=core.new_app(self.pe("setup.exe"));a.update(desktop="800x600",gamemode=True)
  with patch("core.runner",return_value="/usr/bin/wine"):
   self.assertEqual(core.command_for_mode(a),["/usr/bin/wine","start","/wait","/unix",a["file"]])
 def test_invalid_desktop(self):
  a=core.new_app(self.pe());a["desktop"]="800x600;bad";self.assertRaises(ValueError,core.game_options,a)
 def test_64bit_in_win32_prefix(self):
  a=core.new_app(self.pe());p=core.prefix_for(a,self.p);p.mkdir(parents=True);(p/"system.reg").write_text("#arch=win32\n")
  self.assertRaises(ValueError,core.preflight,a,self.p)
 def test_game_hints(self):
  a=core.new_app(self.pe("RobloxPlayerInstaller.exe"))
  hints=core.game_hints(a,["d3d12.dll","d3d11.dll"])
  self.assertTrue(any("Roblox Player" in x for x in hints));self.assertTrue(any("Direct3D 12" in x for x in hints));self.assertTrue(any("WineD3D" in x for x in hints))
 def test_online_install_candidates(self):
  a=core.new_app(self.pe("websetup.exe"));drive=core.prefix_for(a,self.p)/"drive_c";old=drive/"Program Files"/"Old";old.mkdir(parents=True);(old/"Old.exe").write_bytes(self.pe().read_bytes())
  before=core.installed_snapshot(a,self.p)
  app=drive/"users"/"tester"/"AppData"/"Local"/"Programs"/"MyApp";app.mkdir(parents=True);target=app/"MyApp.exe";target.write_bytes(self.pe().read_bytes())
  cache=app/"Cache";cache.mkdir();(cache/"NotApp.exe").write_bytes(self.pe().read_bytes())
  (app/"link.exe").symlink_to(self.pe())
  paths,complete=core.changed_installed(before,core.installed_snapshot(a,self.p));self.assertTrue(complete);self.assertEqual(paths,[target])
 def test_partial_snapshot_not_claimed_new(self):
  p=self.pe();paths,complete=core.changed_installed(({},False),({p:(1,2)},True));self.assertEqual(paths,[p]);self.assertFalse(complete)
 def test_link_preserves_installer(self):
  a=core.new_app(self.pe("websetup.exe"));a["args"]="--install";prefix=core.prefix_for(a,self.p);path=prefix/"drive_c"/"Program Files"/"App"/"App.exe";path.parent.mkdir(parents=True);path.write_bytes(self.pe().read_bytes())
  original=a["file"];core.link_installed(a,path,self.p);self.assertEqual(core.prefix_for(a,self.p),prefix);self.assertEqual(a["installer_file"],original);self.assertEqual(a["args"],"");self.assertFalse(core.installer_mode(a));core.reconnect_installer(a);self.assertEqual(a["file"],original);self.assertEqual(a["args"],"--install");self.assertTrue(core.installer_mode(a))
 def test_link_reject_outside(self):
  a=core.new_app(self.pe("websetup.exe"));self.assertRaises(ValueError,core.link_installed,a,self.pe(),self.p)
 def test_runner_environment_pin(self):
  a=core.new_app(self.pe());a["runner"]="/opt/wine-test/bin/wine"
  with patch("core.runner",return_value=a["runner"]),patch("core.wineserver_for",return_value="/opt/wine-test/bin/wineserver"):
   e=core.env_for(a,self.p);self.assertEqual(e["WINELOADER"],a["runner"]);self.assertEqual(e["WINESERVER"],"/opt/wine-test/bin/wineserver")
 def test_stale_loader_removed(self):
  a=core.new_app(self.pe())
  with patch.dict(os.environ,{"WINELOADER":"/bad/loader","WINESERVER":"/bad/server"}):
   e=core.env_for(a,self.p);self.assertNotIn("WINELOADER",e);self.assertNotEqual(e.get("WINESERVER"),"/bad/server")
 def test_old_vc_repair(self):
  found=core.repair_plan("err missing msvcr100.dll\nfailed to load msvcp120.dll")
  self.assertEqual({k for k,_ in found},{"Visual C++ 2010","Visual C++ 2013"})
if __name__=="__main__":unittest.main()
