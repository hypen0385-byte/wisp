import tempfile,pathlib,tkinter as tk,struct,time,sys
from Xlib import display,X
from PIL import Image
import core
from wisp import App
with tempfile.TemporaryDirectory(prefix="wisp51-qa-") as tmp:
 d=pathlib.Path(tmp);apps=[]
 for n in ("Sample Game","Text Editor","Drawing Studio","Sample Installer"):
  f=d/(n+".exe");b=bytearray(128);b[:2]=b"MZ";struct.pack_into("<I",b,60,64);b[64:68]=b"PE\0\0";struct.pack_into("<H",b,68,0x8664);f.write_bytes(b)
  a=core.new_app(f,n);apps.append(a)
 apps[0]["favorite"]=True;apps[0]["runs"]=3;apps[0]["last_exit"]=0
 apps.append(core.new_external("Sample Steam Game","Steam","123456"));apps.append({"id":"archive-apk","name":"hidden APK","file":str(d/"old.apk"),"kind":"apk"});core.atomic_json(d/"library.json",apps)
 root=tk.Tk();app=App(root,d,d/"legacy");a=app.apps[0]
 app.register_file(a["file"]);assert len(app.apps)==6 and app.selected==a["id"]
 assert "archive-apk" not in app.tree.get_children();assert len(core.load_apps(d))==6
 try:app.register_file(d/"old.apk");raise AssertionError("APK accepted")
 except ValueError:pass
 app.filter.set("즐겨찾기");app.refresh();assert len(app.tree.get_children())==1
 app.filter.set("전체");app.refresh();assert len(app.tree.get_children())==5
 app.search.set("drawing");assert len(app.tree.get_children())==1;app.search.set("");app.selected=a["id"];app.refresh()
 app.start(a,[sys.executable,"-c","print('WISP51_GUI_JOB_PASS')"],"launch")
 limit=time.monotonic()+8
 while app.jobs and time.monotonic()<limit:root.update();time.sleep(.05)
 assert not app.jobs and a["last_exit"]==0 and a["runs"]==4 and "WISP51_GUI_JOB_PASS" in core.tail(core.log_path(a,d))
 for geom in ("850x580+45+30","1040x650+45+30"):
  root.geometry(geom);root.update_idletasks();root.update();root.lift()
  until=time.monotonic()+.8
  while time.monotonic()<until:root.update();time.sleep(.03)
  for button in app.controls:
   if not button.winfo_ismapped():continue  # advanced menu holds non-primary actions
   bottom=button.winfo_rooty()+button.winfo_height()
   assert bottom<=root.winfo_rooty()+root.winfo_height()-30,(geom,button.cget("text"),bottom,root.winfo_height())
 disp=display.Display();win=disp.create_resource_object("window",root.winfo_id());geo=win.get_geometry();pic=win.get_image(0,0,geo.width,geo.height,X.ZPixmap,0xffffffff)
 Image.frombytes("RGB",(geo.width,geo.height),pic.data,"raw","BGRX").save("wisp51-preview.png")
 root.destroy();disp.close()
 print("GUI workflow and visible buttons within window bounds: PASS (850x580, 1040x650)")
