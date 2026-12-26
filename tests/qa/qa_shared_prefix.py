"""Real Tk + controlled OS processes; no Wine session or user prefix touched."""
import sys, pathlib,tempfile, time, tkinter as tk
from unittest.mock import patch
import core
from tests.test_pecheck import fixture
from wisp import App
def pump(root,predicate,timeout=10):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        root.update()
        if predicate():return True
        time.sleep(.02)
    return False
with tempfile.TemporaryDirectory(prefix='wisp-prefix-qa-') as tmp:
    d=pathlib.Path(tmp);root=tk.Tk();app=App(root,d/'data',d/'legacy')
    paths=[d/(name+'.exe') for name in ['first','alias','independent']]
    for p in paths:p.write_bytes(fixture())
    a,b,c=[app.register_file(p) for p in paths]
    shared=d/'shared';shared.mkdir();alias=d/'alias-dir';alias.symlink_to(shared,target_is_directory=True)
    a.update(source='legacy',prefix=str(shared));b.update(source='legacy',prefix=str(alias))
    app.save()
    errors=[]
    cmd=[sys.executable,'-u','-c','import time; print("active");time.sleep(3)']
    short=[sys.executable,'-u','-c','print("done")']
    def select(row):app.selected=row['id'];app.refresh();root.update()
    marker=d/'must-not-launch'
    blocked_cmd=[sys.executable,'-c',f'from pathlib import Path;Path({str(marker)!r}).touch()']
    with patch.object(app,'error',side_effect=lambda e:errors.append(str(e))),patch('tkinter.messagebox.askyesno',return_value=True):
        select(a);app.start(a,cmd,'launch')
        assert a['id'] in app.jobs
        select(b)
        assert str(app.controls[0].cget('state'))=='disabled'
        assert '공유 Wine 환경 사용 중' in app.inline_status.get()
        assert str(app.controls[6].cget('state'))=='disabled'
        app.start(b,blocked_cmd,'launch')
        assert b['id'] not in app.jobs and a['id'] in app.jobs and not marker.exists()
        with patch('core.prefix_repair') as repair:
            app.repair_prefix();repair.assert_not_called()
        app.runtime();app.winecfg();app.smart_repair()
        assert len(errors)>=5 and all('공유 Wine 환경 사용 중' in e for e in errors),errors
        select(c);assert str(app.controls[0].cget('state'))=='normal'
        app.start(c,short,'launch')
        assert a['id'] in app.jobs and c['id'] in app.jobs
        assert pump(root,lambda:c['id'] not in app.jobs)
        select(b);assert str(app.controls[0].cget('state'))=='disabled'
        assert pump(root,lambda:a['id'] not in app.jobs)
        assert str(app.controls[0].cget('state'))=='normal'
        app.start(b,short,'launch');assert pump(root,lambda:b['id'] not in app.jobs)
        assert b.get('last_exit')==0 and not marker.exists()
        print('Actual process, alias conflict, guard before prefix repair, independent prefix concurrency, release on completion: PASS')
        # Pair with a controlled delayed stop helper. It does not signal any Wine or other process.
        server=d/'test-server'
        server.write_text('#!/bin/sh\ncase "$1" in -k) sleep 3;; -w) sleep 20;; esac\n')
        server.chmod(0o700)
        with patch('core.wineserver_for',return_value=str(server)):
            select(a);app.start(a,[sys.executable,'-u','-c','import time;time.sleep(10)'],'chain')
            assert a['id'] in app.jobs
            app.stop()
            assert pump(root,lambda:a['id'] not in app.jobs,2)
            select(b)
            assert str(app.controls[0].cget('state'))=='disabled' and '종료 요청 처리 중' in app.inline_status.get()
            app.start(b,blocked_cmd,'launch')
            assert not marker.exists() and b['id'] not in app.jobs
            assert pump(root,lambda:not app._stopping_prefixes,7)
            assert str(app.controls[0].cget('state'))=='normal'
            app.start(b,short,'launch');assert pump(root,lambda:b['id'] not in app.jobs)
            print('Delayed stop command continues to reserve same prefix after process exits; unlock only on stop command completion: PASS')
    root.destroy()
