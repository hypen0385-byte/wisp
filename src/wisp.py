#!/usr/bin/env python3
"""Wisp 5 native local launcher."""
import argparse, gc, json, os, pathlib, queue, shlex, shutil, subprocess, threading, time, tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
import core as c
import formats as f
import pecheck
import instance_ipc
P=pathlib.Path
BG="#10151c";PANEL="#19212a";FG="#f0f4f7";ACCENT="#70e8b7";MUTED="#9aa9b8"
HEADER="#0c1117";BORDER="#293744";BUTTON="#23303c";HOVER="#304454";GREEN="#19734e"
FILE_TYPES=[
    ("Windows 실행 파일",("*.exe","*.EXE","*.Exe","*.eXe","*.exE","*.EXe","*.ExE","*.eXE")),
    ("Windows 설치 패키지",("*.msi","*.MSI")),
    ("Linux 패키지 / AppImage",("*.deb","*.DEB","*.AppImage","*.appimage")),
    ("스크립트 / Java",("*.jar","*.py","*.pyw")),
    ("모든 파일","*"),
]
class App:
    def __init__(self,root,data=c.DATA,legacy=c.LEGACY):
        self.r=root; self.data=data; self.legacy=legacy;self.jobs={};self._job_prefixes={};self._stopping_prefixes={};self._installer_baselines={};self._installer_preview_pending={};self.events=queue.Queue();self.apps=c.load_apps(data);self.selected=None;self.diag={};self.log_id=None
        self.filter=tk.StringVar(value="전체");self.category=tk.StringVar(value=c.LIBRARY_KINDS[0]);self.order=tk.StringVar(value=c.LIBRARY_SORTS[0]);self.stats=tk.StringVar(value="");self.engine_status=tk.StringVar(value="시스템 검사 중…")
        self.repair_retry={};self.stopped=set();self.waiters={};self.detail_serial=0
        self.memory_alert=c.MemoryAlert();self.last_cleanup=-1e9;self.last_notice=-1e9;self.notice_process=None
        self.resource_sample={};self._diag_scanned=False;self._scan_pending=False;self._tree_records={};self._drain_after=None;self._last_live_log=0;self._inline_key=None;self._inline_uid=None;self._inline_baselines={};self._inline_errors={};self._inline_results={}
        root.title("Wisp "+c.VERSION);root.geometry("1040x650");root.minsize(850,580);root.configure(bg=BG)
        s=ttk.Style(root);s.theme_use("clam")
        s.configure(".",background=BG,foreground=FG,fieldbackground=PANEL,font=("Noto Sans CJK KR",10))
        s.configure("TFrame",background=BG);s.configure("Card.TFrame",background=PANEL)
        s.configure("TButton",background=BUTTON,foreground=FG,borderwidth=0,padding=(11,7),bordercolor=BUTTON,lightcolor=BUTTON,darkcolor=BUTTON,focuscolor=BUTTON)
        s.map("TButton",background=[("active",HOVER),("disabled","#171e26")],foreground=[("disabled","#677782")])
        s.configure("Compact.TButton",background=BUTTON,foreground=FG,borderwidth=0,padding=(9,8),font=("Noto Sans CJK KR",9))
        s.configure("Go.TButton",background=GREEN,foreground="white",font=("Noto Sans CJK KR",10,"bold"),padding=(14,10),focuscolor=GREEN)
        s.map("Go.TButton",background=[("active","#239361"),("disabled","#20342d")])
        s.configure("Nav.TButton",font=("Noto Sans CJK KR",10,"bold"),background=BG,foreground=MUTED,padding=(18,9),focuscolor=BG)
        s.map("Nav.TButton",background=[("active",BUTTON)])
        s.configure("Active.Nav.TButton",background="#203e34",foreground=ACCENT,focuscolor="#203e34")
        s.map("Active.Nav.TButton",background=[("active","#285144")])
        s.configure("TMenubutton",background=BUTTON,foreground=FG,arrowcolor=MUTED,arrowsize=8,borderwidth=0,padding=(11,8),bordercolor=BUTTON,lightcolor=BUTTON,darkcolor=BUTTON)
        s.map("TMenubutton",background=[("active",HOVER)])
        s.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=FG,rowheight=38,borderwidth=1,bordercolor=BORDER,lightcolor=BORDER,darkcolor=BORDER)
        s.configure("Treeview.Heading",background="#202c36",foreground=MUTED,relief="flat",padding=(8,8),font=("Noto Sans CJK KR",9,"bold"))
        s.map("Treeview",background=[("selected","#234b3f")],foreground=[("selected","#f5fff9")])
        # Flat custom navigation controls the same real notebook pages.
        s.configure("TNotebook",background=BG,borderwidth=0,bordercolor=BG,lightcolor=BG,darkcolor=BG)
        s.layout("TNotebook.Tab",[])
        s.configure("TEntry",fieldbackground=PANEL,foreground=FG,padding=(10,8),insertcolor=FG,bordercolor=BORDER,lightcolor=BORDER,darkcolor=BORDER)
        s.map("TEntry",bordercolor=[("focus","#50ad8b")])
        s.configure("TCombobox",fieldbackground=PANEL,foreground=FG,background=BUTTON,arrowcolor=ACCENT,padding=5,bordercolor=BORDER,lightcolor=BORDER,darkcolor=BORDER)
        s.map("TCombobox",fieldbackground=[("readonly",PANEL)],foreground=[("readonly",FG)])
        s.configure("Vertical.TScrollbar",background="#344350",troughcolor=PANEL,arrowcolor=MUTED,bordercolor=PANEL,lightcolor=PANEL,darkcolor=PANEL,width=12,arrowsize=10)
        s.configure("Horizontal.TPanedwindow",background=BG,sashthickness=5)
        s.configure("TRadiobutton",background=BG,foreground=MUTED,indicatorcolor=PANEL,focuscolor=BG)
        s.map("TRadiobutton",foreground=[("selected",ACCENT),("active",FG)],indicatorcolor=[("selected",ACCENT)])
        header=tk.Frame(root,bg=HEADER);header.pack(fill="x",ipady=6)
        logo=tk.Canvas(header,width=52,height=52,bg=HEADER,highlightthickness=0);logo.pack(side="left",padx=(20,12))
        # Rounded geometric badge, consistent with the packaged vector icon.
        logo.create_polygon(15,4,37,4,48,15,48,37,37,48,15,48,4,37,4,15,smooth=True,fill="#17372d",outline="#326b54",width=1)
        logo.create_line(12,16,18,34,26,22,34,34,40,16,fill=ACCENT,width=3.3,joinstyle="round",capstyle="round")
        brand=tk.Frame(header,bg=HEADER);brand.pack(side="left",anchor="w")
        tk.Label(brand,text="Wisp",font=("Noto Sans CJK KR",22,"bold"),bg=HEADER,fg=FG).pack(anchor="w")
        tk.Label(brand,text="Windows 앱의 Linux 작업 공간",font=("Noto Sans CJK KR",9),bg=HEADER,fg=MUTED).pack(anchor="w")
        tk.Label(header,text="v"+c.VERSION,font=("Noto Sans CJK KR",9,"bold"),bg="#17372d",fg=ACCENT,padx=8,pady=4).pack(side="left",padx=12)
        ttk.Button(header,text="＋ EXE 파일 등록",style="Go.TButton",command=self.add).pack(side="right",padx=(8,20))
        ttk.Button(header,text="Flatpak 등록",command=self.add_flatpak).pack(side="right")
        tk.Frame(root,bg=BORDER,height=1).pack(fill="x")
        self.status=tk.StringVar(value="준비 완료")
        footer=tk.Frame(root,bg=HEADER);footer.pack(side="bottom",fill="x")
        footer.columnconfigure(0,weight=1)
        tk.Label(footer,textvariable=self.status,bg=HEADER,fg=MUTED,font=("Noto Sans CJK KR",9),anchor="w").grid(row=0,column=0,sticky="ew",padx=20,pady=8)
        tk.Label(footer,textvariable=self.stats,bg=HEADER,fg=ACCENT,font=("Noto Sans CJK KR",9,"bold"),anchor="e").grid(row=0,column=1,sticky="e",padx=20)
        nav=tk.Frame(root,bg=BG);nav.pack(fill="x",padx=20,pady=(12,6))
        nb=ttk.Notebook(root);nb.pack(fill="both",expand=True,padx=20,pady=(0,10))
        self.lib=ttk.Frame(nb,padding=(0,6));self.diagnostic=ttk.Frame(nb,padding=(0,6));self.logs=ttk.Frame(nb,padding=(0,6))
        self.nav_buttons=[]
        for page,label in ((self.lib,"라이브러리"),(self.diagnostic,"시스템 / 엔진"),(self.logs,"로그 / 복구")):
            nb.add(page,text=label)
            button=ttk.Button(nav,text=label,style="Nav.TButton",command=lambda page=page:nb.select(page))
            button.pack(side="left",padx=(0,7));self.nav_buttons.append((page,button))
        self.ram_chip=tk.StringVar(value="RAM 확인 중")
        self.ram_label=tk.Label(nav,textvariable=self.ram_chip,bg=BG,fg=ACCENT,font=("Noto Sans CJK KR",9,"bold"),cursor="hand2")
        self.ram_label.pack(side="right",padx=(6,0))
        self.ram_label.bind("<Button-1>",lambda e:nb.select(self.diagnostic))
        def nav_state(event=None):
            selected=nb.select()
            for page,button in self.nav_buttons:button.configure(style="Active.Nav.TButton" if str(page)==selected else "Nav.TButton")
            if selected==str(self.lib) and hasattr(self,"inline_text"):self.update_inline_log()
            if selected==str(self.diagnostic) and hasattr(self,"dtext") and not self._diag_scanned:self.scan()
            if selected==str(self.logs) and hasattr(self,"ltext") and self.log_id and not self.ltext.get("1.0","end").strip():
                target=next((x for x in self.apps if x["id"]==self.log_id),None)
                if target:self.set_text(self.ltext,c.tail(c.log_path(target,self.data)) or "아직 Wisp 5 실행 로그가 없습니다.")
        nb.bind("<<NotebookTabChanged>>",nav_state);nav_state()
        split=ttk.Panedwindow(self.lib,orient="horizontal");split.pack(fill="both",expand=True)
        left=ttk.Frame(split,padding=(0,0,10,0));right=ttk.Frame(split,padding=(12,0,0,0));split.add(left,weight=3);split.add(right,weight=2)
        title=tk.Frame(left,bg=BG);title.pack(fill="x",pady=(2,10))
        tk.Label(title,text="내 라이브러리",font=("Noto Sans CJK KR",17,"bold"),bg=BG,fg=FG).pack(side="left")
        self.library_count=tk.StringVar(value="0개")
        tk.Label(title,textvariable=self.library_count,font=("Noto Sans CJK KR",9),bg=BG,fg=MUTED).pack(side="left",padx=10)
        searchbar=ttk.Frame(left);searchbar.pack(fill="x",pady=(0,8));ttk.Label(searchbar,text="앱 검색").pack(side="left",padx=(0,10));self.search=tk.StringVar();self.search_entry=ttk.Entry(searchbar,textvariable=self.search);self.search_entry.pack(side="left",fill="x",expand=True);self.search.trace_add("write",lambda *_:self.refresh())
        filters=ttk.Frame(left);filters.pack(fill="x",pady=(0,8))
        for label in ("전체","즐겨찾기","실행 중"):
            ttk.Radiobutton(filters,text=label,value=label,variable=self.filter,command=self.refresh).pack(side="left",padx=(0,10))
        viewbar=ttk.Frame(left);viewbar.pack(fill="x",pady=(0,8))
        category=ttk.Combobox(viewbar,state="readonly",values=c.LIBRARY_KINDS,textvariable=self.category,width=13)
        category.pack(side="left",fill="x",expand=True,padx=(0,6));category.bind("<<ComboboxSelected>>",lambda e:self.refresh())
        order=ttk.Combobox(viewbar,state="readonly",values=c.LIBRARY_SORTS,textvariable=self.order,width=15)
        order.pack(side="left",fill="x",expand=True,padx=(0,6));order.bind("<<ComboboxSelected>>",lambda e:self.refresh())
        ttk.Button(viewbar,text="초기화",style="Compact.TButton",command=self.reset_filters).pack(side="right")
        ttk.Button(viewbar,text="정리",style="Compact.TButton",command=self.cleanup_library).pack(side="right",padx=(0,6))
        box=ttk.Frame(left);box.pack(fill="both",expand=True)
        self.tree=ttk.Treeview(box,columns=("arch","state"),show="tree headings",selectmode="browse")
        self.tree.heading("#0",text="프로그램",anchor="w");self.tree.heading("arch",text="형식",anchor="w");self.tree.heading("state",text="상태",anchor="w")
        self.tree.column("#0",width=220,minwidth=130);self.tree.column("arch",width=112,minwidth=80,stretch=False);self.tree.column("state",width=98,minwidth=70,stretch=False)
        self.tree.tag_configure("odd",background="#18212a");self.tree.tag_configure("even",background="#1b2530");self.tree.tag_configure("running",foreground=ACCENT);self.tree.tag_configure("missing",foreground="#dda6a3")
        scroll=ttk.Scrollbar(box,orient="vertical",command=self.tree.yview);self.tree.configure(yscrollcommand=scroll.set);scroll.pack(side="right",fill="y");self.tree.pack(fill="both",expand=True)
        self.tree.bind("<<TreeviewSelect>>",self.select);self.tree.bind("<Double-1>",self.run_row);self.tree.bind("<Return>",lambda e:self.run());self.tree.bind("<Button-3>",self.context_menu)
        leftbar=ttk.Frame(left);leftbar.pack(fill="x",pady=(8,0),before=box,side="bottom")
        ttk.Button(leftbar,text="EXE 바로 실행",command=self.quick_add).pack(side="left",fill="x",expand=True)
        ttk.Button(leftbar,text="외부 게임 연결",command=self.add_external).pack(side="left",padx=(6,0),fill="x",expand=True)
        ttk.Button(leftbar,text="설치 게임 찾기",command=self.discover_games).pack(side="left",padx=(6,0),fill="x",expand=True)
        tk.Label(right,text="선택한 프로그램",font=("Noto Sans CJK KR",11,"bold"),fg=MUTED,bg=BG).pack(anchor="w",pady=(0,4))
        card=tk.Frame(right,bg=PANEL,highlightbackground=BORDER,highlightthickness=1)
        card.pack(fill="x",pady=(0,5))
        tk.Frame(card,bg="#3b9c76",height=3).pack(fill="x")
        self.app_badge=tk.StringVar(value="선택 없음")
        tk.Label(card,textvariable=self.app_badge,font=("Noto Sans CJK KR",9,"bold"),fg=ACCENT,bg=PANEL,anchor="w").pack(fill="x",padx=10,pady=(4,0))
        self.name=tk.StringVar(value="앱을 선택하세요");self.description=tk.StringVar(value="프로그램을 등록하거나 목록에서 선택하세요.")
        name_label=tk.Label(card,textvariable=self.name,fg=FG,bg=PANEL,font=("Noto Sans CJK KR",14,"bold"),anchor="w",wraplength=310,justify="left")
        name_label.pack(fill="x",padx=10,pady=(1,0))
        desc_label=tk.Label(card,textvariable=self.description,fg=MUTED,bg=PANEL,anchor="w",wraplength=310,justify="left",font=("Noto Sans CJK KR",9))
        desc_label.pack(fill="x",padx=10,pady=(1,3))
        card.bind("<Configure>",lambda e:(name_label.configure(wraplength=max(140,e.width-30)),desc_label.configure(wraplength=max(140,e.width-30))))
        self.controls=[]
        run=ttk.Button(card,text="▶  실행 / 설치",style="Go.TButton",command=self.run);run.pack(fill="x",padx=10,pady=(1,5));self.controls.append(run)
        b=ttk.Frame(right);b.pack(fill="x",pady=(4,0))
        actions = [
            ("설치 앱 연결", self.choose_installed), ("앱 설정", self.edit),
            ("즐겨찾기", self.favorite), ("Wine 설정", self.winecfg),
            ("런타임 설치", self.runtime), ("중지", self.stop),
            ("목록에서 제거", self.remove), ("호환성 검사", self.compatibility),
            ("스마트 복구", self.smart_repair), ("실행 로그", self.show_log),
            ("파일 위치 열기", self.open_location), ("Wine 환경 복구", self.repair_prefix),
            ("실행 엔진 선택", self.compare_engines),
        ]
        primary = {2: (0, 0), 13: (0, 1), 6: (0, 2)}
        advanced = []
        for index, (label, command) in enumerate(actions, start=1):
            button = ttk.Button(b, text=label, command=command, style="Compact.TButton")
            self.controls.append(button)
            if index in primary:
                button.configure(text={2:"설정",13:"엔진 선택",6:"중지"}[index],width=6)
                row, column = primary[index]
                button.grid(row=row, column=column, sticky="ew", pady=1, padx=2)
            else:
                advanced.append(button)
        menu_button = ttk.Menubutton(b, text="고급 ▾", direction="below",width=5)
        def populate_actions():
            menu.delete(0, "end")
            for button in advanced:
                menu.add_command(label=button.cget("text"), command=button.invoke,
                                 state=button.cget("state"))
        menu = tk.Menu(menu_button,tearoff=False,postcommand=populate_actions,bg=PANEL,fg=FG,activebackground="#234b3f",activeforeground=FG,disabledforeground="#647482",borderwidth=1,relief="flat",font=("Noto Sans CJK KR",10))
        menu_button.configure(menu=menu)
        menu_button.grid(row=0, column=3, sticky="ew", padx=2, pady=1)
        for column in range(4):
            b.columnconfigure(column, weight=1, uniform="actions")
        # Compact live console beside the selected app controls; leave the full log tab available.
        live_card=ttk.Frame(right,padding=(0,2));live_card.pack(fill="both",expand=True,before=b,pady=(4,0))
        live_bar=ttk.Frame(live_card);live_bar.pack(fill="x")
        ttk.Label(live_bar,text="실시간 실행 로그",font=("Noto Sans CJK KR",10,"bold")).pack(side="left")
        self.inline_repair=ttk.Button(live_bar,text="오류 복구",width=8,style="Compact.TButton",command=self.smart_repair,state="disabled");self.inline_repair.pack(side="right",padx=(3,0))
        self.inline_full=ttk.Button(live_bar,text="전체",width=4,style="Compact.TButton",command=self.show_log,state="disabled");self.inline_full.pack(side="right")
        self.inline_status=tk.StringVar(value="앱을 선택하세요")
        self.inline_status_label=tk.Label(live_card,textvariable=self.inline_status,bg=BG,fg=ACCENT,font=("Noto Sans CJK KR",9),anchor="w",justify="left",width=1);self.inline_status_label.pack(fill="x")
        console=ttk.Frame(live_card);console.pack(fill="both",expand=True,pady=(3,0))
        self.inline_text=tk.Text(console,height=3,width=20,bg="#101820",fg=FG,insertbackground=FG,wrap="word",relief="flat",padx=7,pady=4,font=("Monospace",9),state="disabled")
        inner_scroll=ttk.Scrollbar(console,orient="vertical",command=self.inline_text.yview);self.inline_text.configure(yscrollcommand=inner_scroll.set)
        inner_scroll.pack(side="right",fill="y");self.inline_text.pack(side="left",fill="both",expand=True)
        resource_card=tk.Frame(self.diagnostic,bg=PANEL,highlightthickness=1,highlightbackground=BORDER)
        resource_card.pack(fill="x",pady=(0,10))
        self.resource_text=tk.StringVar(value="시스템 자원 확인 중…")
        tk.Label(resource_card,textvariable=self.resource_text,bg=PANEL,fg=FG,font=("Noto Sans CJK KR",10),justify="left",anchor="w").pack(side="left",padx=12,pady=12,fill="x",expand=True)
        ttk.Button(resource_card,text="Wisp RAM 정리",command=self.cleanup_memory,style="Go.TButton").pack(side="right",padx=12,pady=10)
        dbar=ttk.Frame(self.diagnostic);dbar.pack(fill="x",pady=(2,8))
        for index,(label,cmd) in enumerate([("시스템 재검사",self.scan),("HTTPS 검사",self.probe),("설치 안내",self.install_help),("이전 기록 가져오기",self.import_legacy),("설정 백업",self.export),("백업 복원",self.restore)]):
            ttk.Button(dbar,text=label,command=cmd).grid(row=index//3,column=index%3,sticky="ew",padx=(0,6),pady=3)
        ttk.Label(dbar,textvariable=self.engine_status).grid(row=2,column=0,columnspan=3,sticky="w",pady=(5,0))
        self.dtext=tk.Text(self.diagnostic,bg=PANEL,fg=FG,wrap="word",relief="flat",padx=16,pady=12,font=("Sans",11));self.dtext.pack(fill="both",expand=True)
        lbar=ttk.Frame(self.logs);lbar.pack(fill="x",pady=(2,8));ttk.Button(lbar,text="로그 업데이트",command=self.show_log).pack(side="left");ttk.Button(lbar,text="⚡ 스마트 복구",style="Go.TButton",command=self.smart_repair).pack(side="left",padx=6)
        self.ltext=tk.Text(self.logs,bg=PANEL,fg=FG,wrap="word",relief="flat",padx=12,pady=10);self.ltext.pack(fill="both",expand=True)
        self.nb=nb;root.protocol("WM_DELETE_WINDOW",self.close)
        root.bind("<Control-o>",self.keyboard_add);root.bind("<Control-f>",self.keyboard_search);self.search_entry.bind("<Escape>",lambda e:self.search.set(""))
        self.schedule_drain(120);self.refresh();self.resource_tick()
    def set_text(self,w,text):
        w.configure(state="normal");w.delete("1.0","end");w.insert("end",text);w.configure(state="disabled")
    def save(self):c.atomic_json(self.data/"library.json",self.apps)
    def selected_app(self):
        return next((a for a in self.apps if a["id"]==self.selected and c.visible_app(a)),None)
    def reset_filters(self):
        self.filter.set("전체");self.category.set(c.LIBRARY_KINDS[0]);self.order.set(c.LIBRARY_SORTS[0]);self.search.set("");self.refresh()
    def keyboard_add(self,event=None):
        if self.r.grab_current():return "break"
        self.nb.select(self.lib);self.add();return "break"
    def keyboard_search(self,event=None):
        if self.r.grab_current():return "break"
        self.nb.select(self.lib);self.search_entry.focus_set();self.search_entry.selection_range(0,"end");return "break"
    def run_row(self,event):
        row=self.tree.identify_row(event.y)
        if row and self.tree.identify_region(event.x,event.y) in ("tree","cell"):
            self.tree.selection_set(row);self.selected=row;self.details();self.controls[0].invoke()
        return "break"
    def context_menu(self,event):
        row=self.tree.identify_row(event.y)
        if not row:return
        self.tree.selection_set(row);self.selected=row;self.details()
        if getattr(self,"context_popup",None):self.context_popup.destroy()
        menu=tk.Menu(self.r,tearoff=False,bg=PANEL,fg=FG,activebackground="#234b3f",activeforeground=FG,disabledforeground="#647482");self.context_popup=menu
        for i in (0,2,13,3,8,9,10,11,7):
            button=self.controls[i];menu.add_command(label=button.cget("text"),state=button.cget("state"),command=button.invoke)
        try:menu.tk_popup(event.x_root,event.y_root)
        finally:menu.grab_release()
    def refresh(self):
        keep=self.selected
        self.stats.set(f"등록 {len([a for a in self.apps if c.visible_app(a)])}개  ·  실행 작업 {len(self.jobs)}개")
        rows=c.library_rows(self.apps,self.search.get(),self.filter.get(),self.category.get(),self.order.get(),self.jobs)
        wanted=tuple(a["id"] for a in rows);desired=set(wanted)
        existing=self.tree.get_children();existing_set=set(existing);order_changed=existing!=wanted
        new_records={}
        remove=[uid for uid in existing if uid not in desired]
        if remove:self.tree.delete(*remove)
        row=0
        for a in rows:
            running=a["id"] in self.jobs
            state="호출 중" if running else ("외부 런처" if a.get("kind")=="external" else (a["kind"] if a.get("kind") in (*f.LOCAL_KINDS, "deb") else ("환경 있음" if (c.prefix_for(a,self.data)/"system.reg").is_file() else "준비")))
            if c.library_missing(a):state="파일 없음"
            uid=a["id"];record={"text":("★ " if a.get("favorite") else "")+a["name"],"values":(a.get("arch","?"),state),"tags":(("odd" if row%2 else "even"),("running" if running else ("missing" if state=="파일 없음" else "normal")))}
            if uid in existing_set:
                if self._tree_records.get(uid)!=record:self.tree.item(uid,**record)
                if order_changed:self.tree.move(uid,"",row)
            else:self.tree.insert("",row,iid=uid,**record)
            new_records[uid]=record;row+=1
        self._tree_records=new_records
        self.library_count.set(f"{row}개 표시")
        if keep and self.tree.exists(keep):
            if self.tree.selection()!=(keep,):self.tree.selection_set(keep);self.tree.see(keep)
        else:
            if self.tree.selection():self.tree.selection_remove(*self.tree.selection())
            self.selected=None
        self.details()
    def cleanup_library(self):
        candidates=[a for a in self.apps if c.visible_app(a) and a["id"] not in self.jobs and c.library_missing(a)]
        if not candidates:
            messagebox.showinfo("목록 정리","없어진 파일의 등록 항목이 없습니다. 원본 파일과 환경은 유지됩니다.",parent=self.r);return
        w=tk.Toplevel(self.r);w.title("누락 파일 목록 정리");w.geometry("620x380");w.transient(self.r);w.grab_set()
        ttk.Label(w,text="파일이 없어 실행할 수 없는 항목입니다. 제거할 등록만 선택하세요.\nWine 환경·파일·다른 앱은 삭제하지 않으며 목록은 먼저 백업합니다.",wraplength=570).pack(padx=12,pady=10)
        box=ttk.Frame(w);box.pack(fill="both",expand=True)
        tree=ttk.Treeview(box,columns=("file",),selectmode="extended",show="tree headings")
        tree.heading("#0",text="프로그램");tree.heading("file",text="현재 파일 경로")
        tree.column("#0",width=170);tree.column("file",width=390);tree.pack(side="left",fill="both",expand=True,padx=(12,0))
        scrollbar=ttk.Scrollbar(box,orient="vertical",command=tree.yview);scrollbar.pack(side="right",fill="y",padx=(0,12));tree.configure(yscrollcommand=scrollbar.set)
        for a in candidates:tree.insert("","end",iid=a["id"],text=a["name"],values=(a["file"],))
        bar=ttk.Frame(w);bar.pack(fill="x",padx=12,pady=10)
        ttk.Button(bar,text="전체 선택",command=lambda:tree.selection_set(tree.get_children())).pack(side="left")
        def remove():
            ids=tree.selection()
            if not ids:return
            if not messagebox.askyesno("목록 정리",f"{len(ids)}개 누락 등록을 목록에서 제거할까요? 기존 Wine 환경과 파일은 유지됩니다.",parent=w):return
            try:
                updated,removed,backup=c.cleanup_missing_records(self.apps,ids,self.jobs,self.data)
                self.apps=updated
                if self.selected in {a["id"] for a in removed}:self.selected=None
                self.refresh();w.destroy()
                self.status.set(f"{len(removed)}개 등록 정리 · 백업 보존" if removed else "파일 상태가 바뀌어 제거하지 않았습니다.")
            except Exception as exc:self.error(exc)
        ttk.Button(bar,text="선택 등록 정리",style="Go.TButton",command=remove).pack(side="right")
    def render_resources(self,sample,state):
        def gib(n):return f"{n/1024**3:.2f} GiB" if n is not None else "확인 불가"
        def mib(n):return f"{n/c.MIB:.1f} MiB" if n is not None else "확인 불가"
        available,total=sample.get("available"),sample.get("total")
        self.ram_chip.set(("RAM 부족  " if state in ("low","critical") else "RAM 여유  ")+gib(available))
        self.ram_label.configure(fg="#e5a29a" if state=="critical" else ("#eac17a" if state=="low" else ACCENT))
        swap_total,swap_free=sample.get("swap_total"),sample.get("swap_free")
        swap_used=swap_total-swap_free if swap_total is not None and swap_free is not None and swap_free<=swap_total else None
        self.resource_text.set(f"RAM 여유 {gib(available)} / {gib(total)}  ·  스왑 사용 {gib(swap_used)}\nWisp 자체 RAM {mib(sample.get('self_rss'))}  ·  저장공간 여유 {gib(sample.get('disk_free'))}"+
            ("  ⚠ 메모리 부족" if state in ("low","critical") else ""))
    def notify_memory(self,state,sample):
        now=time.monotonic()
        if sample.get("available") is None or now-self.last_notice<300:return
        self.last_notice=now
        body=f"사용 가능한 RAM {sample['available']/c.MIB:.0f} MiB. 필요 없는 앱을 직접 닫고 저장되지 않은 작업을 보존하세요."
        self.status.set("RAM 부족 · "+body)
        tool=shutil.which("notify-send")
        if tool:
            try:self.notice_process=subprocess.Popen([tool,"Wisp · RAM 부족",body],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            except OSError:pass
    def cleanup_memory(self,automatic=False):
        # Wisp's own disposable display/cache and unreachable Python objects only.
        # Never clear the OS page cache, kill a process, alter swap, or remove files.
        before=c.resource_snapshot(self.data)
        if self.nb.select()!=str(self.logs) and self.ltext.get("1.0","end").strip():self.set_text(self.ltext,"")
        popup=getattr(self,"context_popup",None)
        if popup and not popup.winfo_ismapped():popup.destroy();self.context_popup=None
        objects=gc.collect()
        after=c.resource_snapshot(self.data);self.last_cleanup=time.monotonic()
        self.resource_sample=after
        self.render_resources(after,c.memory_pressure(after))
        if not automatic:
            b,a=before.get("self_rss"),after.get("self_rss")
            measured=f" · Wisp RSS {b/c.MIB:.1f}→{a/c.MIB:.1f} MiB" if b is not None and a is not None else ""
            self.status.set(f"Wisp 자체 캐시·객체 정리 ({objects}개 회수)"+measured+" · 다른 앱 변경 없음")
        return before,after,objects
    def resource_tick(self):
        sample=c.resource_snapshot(self.data);self.resource_sample=sample
        state,notify=self.memory_alert.observe(sample)
        self.render_resources(sample,state)
        if self.notice_process and self.notice_process.poll() is not None:self.notice_process=None
        if state in ("low","critical") and time.monotonic()-self.last_cleanup>120 and not self.r.grab_current():
            self.cleanup_memory(automatic=True)
        if notify:self.notify_memory(state,sample)
        self.r.after(12000,self.resource_tick)
    def select(self,e=None):
        sel=self.tree.selection();self.selected=sel[0] if sel else None;self.details()
    def shared_prefix_blocker(self,a):
        if a.get("kind") not in ("EXE","MSI installer"):return None
        if not self._job_prefixes and not self._stopping_prefixes:return None
        try:
            owner=c.shared_prefix_owner(c.prefix_for(a,self.data),self._job_prefixes,a["id"])
            stopping=c.prefix_key(c.prefix_for(a,self.data)) in self._stopping_prefixes
        except (OSError,ValueError,RuntimeError):return None
        if stopping:return "같은 Wine 환경의 종료 요청 처리 중"
        if owner is None:return None
        label=next((x["name"] for x in self.apps if x["id"]==owner),owner)
        return "공유 Wine 환경 사용 중: "+label
    def ensure_idle(self,a):
        if a["id"] in self.jobs:raise ValueError("앱 실행 작업이 진행 중입니다.")
        blocker=self.shared_prefix_blocker(a)
        if blocker:raise ValueError(blocker+" · 해당 앱의 작업이 끝난 후 다시 시도하세요.")
    def details(self):
        a=self.selected_app();self.update_inline_log()
        for b in self.controls:b.configure(state="normal" if a else "disabled")
        if not a:self.name.set("앱을 선택하세요");self.description.set("프로그램 파일 또는 Flatpak 앱을 등록하세요.");self.app_badge.set("선택 없음");return
        busy=a["id"] in self.jobs;blocked=self.shared_prefix_blocker(a)
        missing=c.library_missing(a)
        engine=c.engine_label(a.get("runner","wine")) if a.get("kind") in ("EXE","MSI installer") else ("Bottles" if a.get("bottles_target")=="file" else str(a.get("kind","EXE")).upper())
        self.app_badge.set(("실행 중" if busy else ("공유 환경 대기" if blocked else ("파일 없음" if missing else "준비됨")))+"  ·  "+engine[:45])
        for idx in (0,1,2,4,5,7,9,12,13):self.controls[idx].configure(state="disabled" if busy or blocked else "normal")
        self.controls[6].configure(state="normal" if busy and self._job_prefixes.get(a["id"]) not in self._stopping_prefixes else "disabled")
        self.controls[1].configure(text="설치 앱 연결")
        if busy and self.jobs[a["id"]][2]=="installer":
            self.controls[1].configure(text="설치 후보 미리보기",state="normal")
        if a.get("kind") in f.LOCAL_KINDS:
            for idx in (1,4,5,8,9,12,13):
                self.controls[idx].configure(state="disabled")
            if a["kind"] == "Flatpak":
                self.controls[11].configure(state="disabled")
            self.controls[0].configure(text="▶ 로컬 실행")
            self.name.set(a["name"])
            self.description.set(f"{a['kind']} · {a['file']}\n실행 {a.get('runs',0)}회 · 마지막 종료 {a.get('last_exit','—')}")
            return
        if a.get("kind")=="deb":
            for idx in (2,4,5,9,12,13):self.controls[idx].configure(state="disabled")
            self.controls[0].configure(text="▶ DEB 설치 관리자 열기")
            self.controls[1].configure(text="패키지 설치 상태")
            self.name.set(a["name"])
            self.description.set(f"{a['arch']} · {a['package']}\n호출 기록 {a.get('runs',0)}회 · 마지막 코드 {a.get('last_exit','—')}\n"+P(a["file"]).name)
            return
        if a.get("kind")=="external":
            for idx in (1,2,4,5,6,8,9,11,12,13):self.controls[idx].configure(state="disabled")
            self.name.set(a["name"])
            if a.get("bottles_target")=="file":
                self.controls[0].configure(text="▶ Bottles로 실행");self.controls[11].configure(state="normal")
                self.description.set(f"Bottle: {a.get('bottle','?')}\n파일: {P(a['file']).name}\n호출 기록 {a.get('runs',0)}회 · 외부 환경 관리")
            else:
                self.controls[0].configure(text="▶ 외부 게임 실행");self.description.set(f"{a['backend']} · 등록된 게임 / 프로그램 ID {a['file']}\n호출 기록 {a.get('runs',0)}회\n실행 및 종료 관리는 해당 런처에서 이루어집니다.")
            return
        self.name.set(a["name"]);self.controls[0].configure(text="▶ 다른 작업 종료 대기" if blocked else ("▶ 설치 / 다운로드" if c.installer_mode(a) else "▶ 실행 / 설치"));self.description.set(f"{a.get('kind','EXE')} · {a.get('arch','?')} · {a.get('graphics','Auto')}\n실행 {a.get('runs',0)}회 · 마지막 종료: {a.get('last_exit','—')}\n"+("이전 환경 · " if a.get("source")=="legacy" else "개별 환경 · ")+P(a["file"]).name)
    def error(self,e):messagebox.showerror("Wisp",str(e),parent=self.r)
    def register_files(self,paths):
        updated,last,added,existing,errors=c.plan_imports(self.apps,paths)
        if added:
            # One atomic write. Failed writes leave both memory and disk unchanged.
            c.atomic_json(self.data/"library.json",updated)
            self.apps=updated
        if last:
            self.filter.set("전체");self.category.set(c.LIBRARY_KINDS[0]);self.search.set("");self.selected=last["id"];self.refresh()
        self.status.set(f"새 등록 {added}개 · 기존 {existing}개 · 실패 {len(errors)}개")
        return last,added,existing,errors
    def register_file(self,path):
        last,_,_,errors=self.register_files([path])
        if errors:raise ValueError(errors[0]["error"])
        return last
    def import_dialog_result(self,paths):
        try:
            _,_,_,errors=self.register_files(paths)
            if errors:
                rows=[f"{x['file']}: {x['error']}" for x in errors[:12]]
                if len(errors)>12:rows.append(f"외 {len(errors)-12}개")
                messagebox.showwarning("일부 파일 등록 실패","\n".join(rows),parent=self.r)
        except Exception as e:self.error(e)
    def file_picker_options(self,title):
        # Reset the picker to EXE on every open, including after choosing another format.
        return {"parent":self.r,"title":title,"filetypes":FILE_TYPES,
                "typevariable":tk.StringVar(master=self.r,value=FILE_TYPES[0][0])}
    def add(self):
        paths=filedialog.askopenfilenames(**self.file_picker_options("Wisp · 실행 파일 등록"))
        if paths:self.import_dialog_result(paths)
    def add_flatpak(self):
        try:
            installed = f.installed_flatpaks()
            if not installed:
                raise ValueError("설치된 Flatpak 앱이 없습니다.")
            prompt = "\n".join(f"{name}: {ref}" for ref, name in installed.items())
            ref = simpledialog.askstring("Flatpak 등록", prompt + "\n\n앱 ID", parent=self.r)
            if not ref:
                return
            ref = ref.strip()
            if ref not in installed:
                raise ValueError("목록에 있는 앱 ID를 입력하세요.")
            app = next((a for a in self.apps if a.get("kind") == "Flatpak" and a["file"] == ref), None)
            if app is None:
                app = c.new_local("Flatpak", ref, installed[ref])
                self.apps.append(app)
                self.save()
            self.filter.set("전체")
            self.category.set(c.LIBRARY_KINDS[0])
            self.search.set("")
            self.selected = app["id"]
            self.refresh()
        except Exception as exc:
            self.error(exc)

    def quick_add(self):
        path=filedialog.askopenfilename(**self.file_picker_options("Wisp · 실행 파일 선택"))
        if not path:return
        try:self.register_file(path);self.run()
        except Exception as e:self.error(e)
    def open_location(self):
        a=self.selected_app()
        if not a or (a.get("kind")=="external" and a.get("bottles_target")!="file"):return
        target=P(a["file"]).parent
        if not target.is_dir():self.error("파일 또는 폴더를 찾을 수 없습니다.");return
        try:subprocess.Popen(["xdg-open",str(target)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        except OSError as e:self.error(e)
    def compatibility(self):
        a=self.selected_app()
        if not a or a.get("kind")=="external":return
        if a.get("kind")=="deb":
            try:
                meta=f.deb_metadata(a["file"]);msg=f"DEB 패키지: {meta['package']}\n버전: {meta['version']}\n아키텍처: {meta['arch']}\n현재 리눅스 아키텍처 지원: {f.deb_compatible(meta)}\n설치 상태: {f.deb_status(meta)}"
                messagebox.showinfo("패키지 호환성 검사",msg,parent=self.r)
            except Exception as e:self.error(e)
            return
        try:
            kind,arch=c.inspect_file(a["file"]);prefix=c.prefix_for(a,self.data);report=pecheck.analyze(a["file"],include_symbols=True,include_resources=True) if kind=="EXE" else None;dlls=sorted(set(report["imports"]+report["delay_imports"])) if report else [];plans=c.diagnose_log(" ".join(dlls))
            checks=[f"형식: {kind} / {arch}",f"파일 크기: {c.format_size(P(a['file']).stat().st_size)}",f"엔진: {c.runner(a)}",f"환경: {'기존 prefix' if (prefix/'system.reg').is_file() else '첫 실행 시 생성'}",f"그래픽: {a.get('graphics')}"]
            try:c.preflight(a,self.data);checks.append("저장 공간 사전 검사 통과")
            except ValueError as e:checks.append(str(e))
            checks+=["설치 모드: "+("설치기 / 자식 프로세스 대기" if c.installer_mode(a) else "일반 실행"),"Wine 환경: "+str(c.prefix_status(a,self.data)),"","직접 import DLL: "+(", ".join(dlls[:30]) if dlls else "확인된 목록 없음"),"","필요할 수 있는 런타임 (누락 판정은 아님): "+(", ".join(k for k,_ in plans if k in c.RUNTIMES) or "없음"),"","이 검사는 실제 실행 성공을 보장하지 않습니다."]
            if a.get("last_installer_result"):checks+=["","최근 설치 관찰: "+c.installer_result_summary(a["last_installer_result"])]
            checks+=["","게임 진단:"]+c.game_hints(a,dlls)+[f"가상 화면: {a.get('desktop','끔')}",f"GameMode: {bool(a.get('gamemode'))}"]
            if report:checks+=["","── Whisper PE 분석 ──"]+pecheck.korean_summary(report)
            w=tk.Toplevel(self.r);w.title("사전 호환성 검사");w.geometry("680x510");w.transient(self.r)
            pane=ttk.Frame(w,padding=12);pane.pack(fill="both",expand=True)
            scroll=ttk.Scrollbar(pane);scroll.pack(side="right",fill="y")
            view=tk.Text(pane,wrap="word",bg=PANEL,fg=FG,relief="flat",padx=10,pady=10,yscrollcommand=scroll.set)
            view.pack(side="left",fill="both",expand=True);scroll.configure(command=view.yview)
            view.insert("1.0","\n".join(checks));view.configure(state="disabled")
            bar=ttk.Frame(w);bar.pack(fill="x",padx=12,pady=(0,8))
            if report:ttk.Button(bar,text="설치된 Wine API 함수 비교",style="Go.TButton",command=lambda:self.compare_api_report(a["file"],report)).pack(side="left")
            ttk.Button(bar,text="닫기",command=w.destroy).pack(side="right")
        except Exception as e:self.error(e)
    def compare_api_report(self,path,report,parent=None,comparison=None):
        owner=parent or self.r
        w=tk.Toplevel(owner);w.title("Wisp · Wine API 함수 비교");w.geometry("720x520");w.transient(owner)
        restore_grab=parent is not None and owner.grab_current()==owner
        def close():
            w.destroy()
            if restore_grab and owner.winfo_exists():owner.grab_set()
        w.protocol("WM_DELETE_WINDOW",close)
        pane=ttk.Frame(w,padding=12);pane.pack(fill="both",expand=True)
        scrollbar=ttk.Scrollbar(pane);scrollbar.pack(side="right",fill="y")
        view=tk.Text(pane,wrap="word",bg=PANEL,fg=FG,relief="flat",padx=10,pady=10,yscrollcommand=scrollbar.set)
        view.pack(side="left",fill="both",expand=True);scrollbar.configure(command=view.yview)
        self.set_text(view,"설치된 Wine DLL의 export 선언을 읽고 있습니다… (실행하지 않습니다.)")
        ttk.Button(w,text="닫기",command=close).pack(pady=8)
        outcomes=queue.Queue(maxsize=1)
        def worker():
            try:outcomes.put(c.export_comparison_summary(c.compare_engine_exports(path,report)))
            except Exception as exc:outcomes.put("비교 실패: "+str(exc))
        def poll():
            if not w.winfo_exists():return
            try:result=outcomes.get_nowait()
            except queue.Empty:w.after(150,poll);return
            self.set_text(view,result)
        if comparison is not None:self.set_text(view,c.export_comparison_summary(comparison))
        else:threading.Thread(target=worker,daemon=True).start();w.after(150,poll)
        if restore_grab:
            # Tk may not have mapped a newly constructed transient yet.
            w.update_idletasks()
            try:
                if not w.winfo_viewable():w.wait_visibility()
                if w.winfo_exists():w.grab_set()
            except tk.TclError:pass
    def discover_games(self):
        self.status.set("Steam/Lutris 설치 기록 검색 중…")
        def worker():
            try:self.events.put(("external_found",c.discover_external()))
            except Exception as e:self.events.put(("external_error",str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def external_found(self,candidates):
        additions=c.merge_external(self.apps,candidates)
        if not additions:
            self.status.set("새로운 Steam/Lutris 설치 게임을 찾지 못했습니다.");return
        w=tk.Toplevel(self.r);w.title("설치 게임 찾기");w.geometry("480x360");w.transient(self.r);w.grab_set()
        ttk.Label(w,text=f"{len(additions)}개 이미 설치된 게임 발견 · 연결할 항목 선택",wraplength=450).pack(padx=12,pady=10)
        tree=ttk.Treeview(w,columns=("engine",),show="tree headings",selectmode="extended");tree.heading("#0",text="게임 이름");tree.heading("engine",text="런처");tree.column("engine",width=90,stretch=False);tree.pack(fill="both",expand=True,padx=12)
        for i,a in enumerate(additions):tree.insert("","end",iid=str(i),text=a["name"],values=(a["backend"],))
        tree.selection_set(tree.get_children())
        def apply():
            chosen=[additions[int(i)] for i in tree.selection()];new=c.merge_external(self.apps,chosen)
            if new:
                self.apps.extend(new);self.save();self.filter.set("전체");self.search.set("");self.selected=new[0]["id"];self.refresh();self.status.set(f"{len(new)}개 게임 연결 완료. 자동 실행하지 않았습니다.")
            w.destroy()
        ttk.Button(w,text="선택 게임 연결",style="Go.TButton",command=apply).pack(pady=10)
    def add_external(self):
        w=tk.Toplevel(self.r);w.title("외부 게임 등록");w.transient(self.r);w.configure(bg=BG);w.grab_set()
        b=tk.StringVar(value="Steam");name=tk.StringVar();ref=tk.StringVar();bottle=tk.StringVar()
        ttk.Label(w,text="이미 설정한 게임을 연결합니다. Steam은 자체 Proton 설정을 사용합니다.").pack(padx=12,pady=8)
        ttk.Combobox(w,state="readonly",values=["Steam","Lutris","Bottles"],textvariable=b).pack(padx=12)
        for label,var in [("표시 이름",name),("Steam 앱 ID / Lutris 게임 ID / Bottles 프로그램 이름",ref),("Bottle 이름 (Bottles만)",bottle)]:
            ttk.Label(w,text=label).pack(anchor="w",padx=12,pady=(8,2));ttk.Entry(w,textvariable=var,width=50).pack(padx=12)
        def add():
            try:
                a=c.new_external(name.get(),b.get(),ref.get(),bottle.get())
                # Availability is checked on launch; registration itself never starts the external program.
                self.apps.append(a);self.save();self.selected=a["id"];w.destroy();self.refresh()
            except Exception as e:self.error(e)
        ttk.Button(w,text="등록",command=add,style="Go.TButton").pack(pady=12)
    def import_legacy(self):
        old=c.migrate_legacy(self.legacy);new=c.merge_legacy(self.apps,old);count=len(new)-len(self.apps)
        if count and messagebox.askyesno("기존 Wisp 기록",f"{count}개 레코드를 가져옵니다. 원본 파일은 복사·삭제하지 않습니다. 이전 prefix는 실행 시에만 사용됩니다.",parent=self.r):
            self.apps=new;self.save();self.refresh();self.status.set(f"{count}개 기록 가져오기 완료")
        elif not count:self.status.set("새로 가져올 기록 없음")
    def edit(self):
        a=self.selected_app()
        if not a:return
        try:self.ensure_idle(a)
        except ValueError as exc:self.error(exc);return
        if a.get("kind") in f.LOCAL_KINDS:
            args = simpledialog.askstring("로컬 앱 설정", "실행 인자", initialvalue=a.get("args",""), parent=self.r)
            if args is None:
                return
            try:
                shlex.split(args)
                extract = a.get("appimage_extract", False)
                if a["kind"] == "AppImage":
                    extract = messagebox.askyesnocancel("AppImage", "FUSE 없이 압축을 풀어 실행할까요?", parent=self.r)
                    if extract is None:
                        return
                a.update(args=args, appimage_extract=extract)
                self.save()
                self.refresh()
            except ValueError as exc:
                self.error(exc)
            return
        w=tk.Toplevel(self.r);w.title("앱 설정");w.configure(bg=BG);w.transient(self.r);w.grab_set()
        profile=tk.StringVar(value=a.get("profile","기본"))
        row=ttk.Frame(w);row.pack(fill="x",padx=12,pady=4)
        ttk.Label(row,text="호환 설정  ").pack(side="left")
        ttk.Combobox(row,textvariable=profile,state="readonly",values=c.PROFILES,width=30).pack(side="left")
        vals={}
        for label,key in [("이름","name"),("파일 경로","file"),("실행 인자","args"),("Wine 실행 파일","runner")]:
            ttk.Label(w,text=label).pack(anchor="w",padx=12,pady=(7,1));v=tk.StringVar(value=a.get(key,""));(ttk.Combobox(w,textvariable=v,values=c.installed_runners(),width=62) if key=="runner" else ttk.Entry(w,textvariable=v,width=65)).pack(padx=12);vals[key]=v
        winargs=tk.BooleanVar(value=a.get("args_style")=="windows")
        ttk.Checkbutton(w,text=r"Windows 인자 형식 (예: C:\Tools\file.txt)",variable=winargs).pack(anchor="w",padx=12,pady=(4,0))
        ttk.Label(w,text="그래픽 설정").pack(anchor="w",padx=12,pady=5);g=tk.StringVar(value=a.get("graphics","Auto (Wine default)"));ttk.Combobox(w,textvariable=g,state="readonly",values=["Auto (Wine default)","OpenGL / WineD3D"],width=30).pack(padx=12,anchor="w")
        ttk.Label(w,text="실행 모드 (웹 설치 프로그램은 설치 모드 권장)").pack(anchor="w",padx=12,pady=5)
        mode=tk.StringVar(value=a.get("mode","auto"));ttk.Combobox(w,textvariable=mode,state="readonly",values=["auto","normal","installer"],width=30).pack(padx=12,anchor="w")
        ttk.Label(w,text="게임 가상 화면 (화면 전환 오류 시, 낮은 해상도 권장)").pack(anchor="w",padx=12,pady=5)
        desk=tk.StringVar(value=a.get("desktop","끔"));ttk.Combobox(w,textvariable=desk,state="readonly",values=c.DESKTOP_SIZES,width=30).pack(padx=12,anchor="w")
        gm=tk.BooleanVar(value=a.get("gamemode",False));ttk.Checkbutton(w,text="게임 실행 중 GameMode 요청 (설치된 경우)",variable=gm).pack(anchor="w",padx=12,pady=5)
        follow=tk.BooleanVar(value=a.get("wait_children") is True)
        ttk.Checkbutton(w,text="하위 실행 파일 추적 (런처 종료 후에도 동일 Wine 환경 대기)",variable=follow).pack(anchor="w",padx=12,pady=4)
        def apply():
            try:
                changed={k:v.get() for k,v in vals.items()};changed["args_style"]="windows" if winargs.get() else "posix";c.split_app_args(changed);kind,arch=c.inspect_file(changed["file"])
                if arch.startswith(("ARM","Unknown")):raise ValueError("지원되지 않는 아키텍처")
                if not changed["name"].strip():raise ValueError("이름을 입력하세요")
                candidate=dict(a,**changed);candidate.update(kind=kind,arch=arch,graphics=g.get(),profile=profile.get(),mode=mode.get(),desktop=desk.get(),gamemode=gm.get(),wait_children=follow.get())
                c.runner(candidate);c.game_options(candidate)
                if gm.get() and not shutil.which("gamemoderun"):raise ValueError("GameMode가 설치되어 있지 않습니다.")
                if changed["runner"]!=a.get("runner","wine"):
                    c.select_wine_engine(dict(a,file=changed["file"]),changed["runner"],self.data)
                a.update(candidate);self.save();w.destroy();self.refresh()
            except Exception as e:self.error(e)
        ttk.Button(w,text="저장",command=apply,style="Go.TButton").pack(pady=12)
    def compare_engines(self):
        a=self.selected_app()
        if not a or a["id"] in self.jobs or a.get("kind") not in ("EXE","MSI installer"):return
        self.status.set("설치된 호환 엔진 확인 중…")
        snapshot=dict(a);apps=[dict(x) for x in self.apps]
        def work():
            try:self.events.put(("engine_options",snapshot["id"],c.engine_choices(snapshot,c.engine_inventory(),apps,self.data),True,snapshot))
            except Exception as exc:self.events.put(("external_error",str(exc)))
        threading.Thread(target=work,daemon=True).start()
    def engine_dialog(self,a,options,primary=False):
        w=tk.Toplevel(self.r);w.title("Wisp 실행 엔진 선택" if primary else "Wisp 엔진 비교");w.geometry("780x570" if primary else "760x540");w.minsize(680,460);w.configure(bg=BG);w.transient(self.r);w.grab_set()
        ttk.Label(w,text="현재: "+c.engine_label(a.get("runner","wine"))+" · 기존 환경은 그대로 유지",wraplength=570).pack(padx=12,pady=(10,5))
        ttk.Label(w,text="첫 실행 전인 앱은 설치된 Wine 엔진을 직접 바꿀 수 있습니다. 이미 생성된 환경은 다른 엔진용 별도 환경을 만들며 기존 데이터를 유지합니다. 실행 전까지 설치·다운로드하지 않습니다.",wraplength=640).pack(padx=12,pady=5)
        recent=c.all_repairs(c.tail(c.log_path(a,self.data)))
        target=None;report=None;cached={};target_error=None
        try:target=c.engine_target(a,self.data)[0]
        except (OSError,ValueError) as exc:target_error=str(exc)
        if target_error:ttk.Label(w,text="별도 엔진 분석: "+target_error,wraplength=700).pack(padx=12,pady=2)
        if recent:ttk.Label(w,text="최근 로그 단서: "+", ".join(k for k,_ in recent),wraplength=650).pack(padx=12,pady=4)
        ttk.Label(w,text="같은 파일 메타데이터/설정의 기록을 우선 표시합니다. 종료 0은 설치 또는 호환성 성공을 보장하지 않습니다.",wraplength=650).pack(padx=12,pady=3)
        tree=ttk.Treeview(w,columns=("type","evidence","api"),show="tree headings",selectmode="browse",height=5)
        tree.heading("#0",text="설치된 엔진 / 런처");tree.heading("type",text="종류");tree.heading("evidence",text="일치 실행 기록");tree.heading("api",text="Whisper API (정적)")
        tree.column("#0",width=220,minwidth=140);tree.column("type",width=95,minwidth=70);tree.column("evidence",width=145,minwidth=90);tree.column("api",width=205,minwidth=120);tree.pack(fill="both",expand=True,padx=12,pady=8)
        tree.tag_configure("whisper-lead",foreground=ACCENT)
        action_bar=ttk.Frame(w);action_bar.pack(side="bottom",before=tree,fill="x",padx=12,pady=(4,8))
        selectable=[]
        for row in options:
            if not primary and row["kind"]=="wine" and row["value"]==a.get("runner","wine"):continue
            if row["kind"]=="external" and row["value"]!="Bottles":continue
            if row["kind"]=="info":continue
            index=len(selectable);selectable.append(row)
            current=row["kind"]=="wine" and row["value"]==a.get("runner","wine")
            plan="현재 엔진" if current else ("Wisp 직접 적용" if primary and row["kind"]=="wine" and c.engine_switchable(a,self.data) else ("기존 시험" if row.get("existing_id") else ("새 환경" if row["kind"]=="wine" else "기존 Bottle")))
            evidence=row.get("evidence","현재 파일 미검증")
            tree.insert("","end",iid=str(index),text=row["name"],values=(plan,evidence,"분석 대기" if primary and row["kind"]=="wine" and target and P(target).suffix.lower()==".exe" else "—"))
        if selectable:
            current=next((str(i) for i,r in enumerate(selectable) if r["kind"]=="wine" and r["value"]==a.get("runner","wine")),None)
            tree.selection_set(current if primary and current is not None else "0")
        else:ttk.Label(w,text="다른 설치된 엔진이 없습니다. 엔진 다운로드는 자동으로 하지 않습니다.").pack(side="bottom",before=tree,pady=3)
        separate=tk.BooleanVar(value=not primary or not c.engine_switchable(a,self.data))
        if primary:
            if not any(r["value"]=="Bottles" for r in options):
                ttk.Label(w,text="Bottles 미설치 · 설치된 기존 Bottle이 있을 때 연결 가능",wraplength=660).pack(side="bottom",before=tree,pady=2)
            if c.engine_switchable(a,self.data):
                ttk.Checkbutton(w,text="현재 등록 변경 대신 별도 시험 앱 만들기",variable=separate).pack(side="bottom",before=tree,pady=2)
        def finish(launch=False):
            w.destroy()
            if launch:self.run()
        def connect_bottle(names,launch):
            if not names:messagebox.showinfo("Bottles","기존 Bottle 목록이 비어 있습니다. Bottles에서 환경을 먼저 준비해야 합니다.",parent=w);return
            picker=tk.Toplevel(w);picker.title("기존 Bottle 선택");picker.transient(w);picker.grab_set()
            ttk.Label(picker,text="Bottles에서 이미 만든 환경을 선택하세요. 새 환경을 만들지 않습니다.",wraplength=470).pack(padx=12,pady=10)
            choice=tk.StringVar(value=names[0])
            ttk.Combobox(picker,state="readonly",values=names,textvariable=choice,width=45).pack(padx=12)
            def link():
                try:
                    new=c.new_bottles_file(a,choice.get(),self.data)
                    old=next((x for x in self.apps if x.get("bottles_target")=="file" and all(x.get(k)==new.get(k) for k in ("file","bottle","args")) and x.get("args_style","posix")==new.get("args_style","posix")),None)
                    if old:
                        self.selected=old["id"]
                    else:
                        if not messagebox.askyesno("Bottles 연결",f"{new['file']}\nBottle: {new['bottle']}\n등록만 할까요? 실행은 별도 승인합니다.",parent=picker):return
                        updated=self.apps+[new];c.atomic_json(self.data/"library.json",updated);self.apps=updated;self.selected=new["id"]
                    self.filter.set("전체");self.category.set(c.LIBRARY_KINDS[0]);self.search.set("");self.refresh();picker.destroy();finish(launch)
                except Exception as exc:self.error(exc)
            ttk.Button(picker,text="연결",style="Go.TButton",command=link).pack(pady=12)
        def add(launch=False):
            try:
                if a not in self.apps:raise ValueError("원본 앱 상태가 바뀌었습니다.")
                self.ensure_idle(a)
                if "source_stamp" in cached and fingerprint(target)!=cached["source_stamp"]:raise ValueError("원본 파일이 변경되었습니다. 엔진 선택 창을 다시 열어 분석하세요.")
                sel=tree.selection()
                if not sel:return
                row=selectable[int(sel[0])]
                if row["kind"]=="wine":
                    if primary and row["value"]==a.get("runner","wine"):
                        finish(launch);return
                    if primary and not separate.get():
                        candidate=c.select_wine_engine(a,row["value"],self.data)
                        if not messagebox.askyesno("실행 엔진 변경",f"{row['name']}을(를) 사용하도록 설정할까요? 아직 실행 환경은 생성하지 않습니다.",parent=w):return
                        updated=[candidate if x["id"]==a["id"] else x for x in self.apps]
                        c.atomic_json(self.data/"library.json",updated);self.apps=updated;self.selected=candidate["id"];self.refresh()
                        self.status.set("실행 엔진 적용 완료");finish(launch);return
                    # Re-check matching configuration in case a record changed while the dialog was open.
                    checked=c.engine_choices(a,[row],self.apps,self.data)[0]
                    existing=next((x for x in self.apps if x["id"]==checked.get("existing_id")),None)
                    if existing:
                        self.selected=existing["id"];self.filter.set("전체");self.category.set(c.LIBRARY_KINDS[0]);self.search.set("");self.refresh()
                        self.status.set("기존 시험 환경을 선택했습니다. 실행이나 새 데이터 생성은 하지 않았습니다.");finish(launch);return
                    new=c.engine_variant(a,row["value"],self.data)
                else:
                    if not messagebox.askyesno("Bottles 목록 조회","설치된 Bottles CLI에서 기존 Bottle 목록을 조회할까요? 새 환경/프로그램은 만들지 않습니다.",parent=w):return
                    status_var.set("기존 Bottle 목록 조회 중…");button.configure(state="disabled")
                    if primary:run_button.configure(state="disabled")
                    result=queue.Queue(maxsize=1)
                    def worker():
                        try:result.put((True,c.bottles_catalog()))
                        except Exception as exc:result.put((False,str(exc)))
                    def poll():
                        if not w.winfo_exists():return
                        try:ok,value=result.get_nowait()
                        except queue.Empty:w.after(150,poll);return
                        button.configure(state="normal")
                        if primary:run_button.configure(state="normal")
                        status_var.set("")
                        if ok:connect_bottle(value,launch)
                        else:messagebox.showerror("Bottles 목록",value,parent=w)
                    threading.Thread(target=worker,daemon=True).start();w.after(150,poll);return
                if not messagebox.askyesno("새 엔진 등록",f"{new['name']}\n파일: {new['file']}\n등록만 할까요? 자동 실행하지 않습니다.",parent=w):return
                updated=self.apps+[new];c.atomic_json(self.data/"library.json",updated);self.apps=updated
                self.selected=new["id"];self.filter.set("전체");self.category.set(c.LIBRARY_KINDS[0]);self.search.set("");self.refresh()
                self.status.set("새 엔진용 앱 등록 완료. 실행은 별도로 승인하세요.");finish(launch)
            except Exception as exc:self.error(exc)
        status_var=tk.StringVar(value="");ttk.Label(w,textvariable=status_var).pack(side="bottom",before=tree)
        if primary and target and P(target).suffix.lower()==".exe":
            whisper=tk.StringVar(value="Whisper: API 선언 확인 중… 프로그램을 실행하지 않습니다.")
            ttk.Label(w,textvariable=whisper,wraplength=650,justify="left").pack(side="bottom",before=tree,padx=12,pady=2)
            outcome=queue.Queue(maxsize=1)
            def open_cached():
                try:
                    if fingerprint(target)!=cached["source_stamp"]:raise ValueError("원본 파일 변경 · 엔진 선택 창을 다시 열어 분석하세요.")
                    self.compare_api_report(target,cached["report"],parent=w,comparison=cached["comparison"])
                except (OSError,ValueError) as exc:whisper.set(str(exc));api_button.configure(state="disabled")
            api_button=ttk.Button(action_bar,text="API 함수 비교",state="disabled",command=open_cached)
            api_button.pack(side="left",padx=(0,5))
            engines=[row["value"] for row in options if row["kind"]=="wine"]
            current_engine=a.get("runner","wine")
            runtime_errors=c.matching_runtime_api(a) if c.attempt_identity(a)==c.attempt_identity(dict(a,file=target)) else []
            def fingerprint(path):
                st=P(path).stat();return st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
            def inspect_engines():
                try:
                    before=fingerprint(target)
                    pe=pecheck.analyze(target,include_symbols=True,include_resources=True)
                    comparison=c.compare_engine_exports(target,pe,engines)
                    runtime=c.compare_runtime_api(target,pe,runtime_errors,engines,current_engine)
                    if runtime:comparison["runtime_api"]=runtime
                    if before!=fingerprint(target):raise ValueError("분석 중 원본 파일 변경")
                    outcome.put((before,pe,comparison,None))
                except Exception as exc:outcome.put((None,None,None,str(exc)))
            def poll_inspection():
                if not w.winfo_exists():return
                try:before,pe,comparison,err=outcome.get_nowait()
                except queue.Empty:w.after(150,poll_inspection);return
                try:
                    if err:raise ValueError(err)
                    if fingerprint(target)!=before:raise ValueError("분석 중 원본 파일 변경")
                    if pe["state"]=="invalid":raise ValueError("PE 헤더 확인 실패")
                except (OSError,ValueError) as exc:
                    whisper.set("Whisper: 정적 비교 불가 · "+str(exc)[:100])
                    for i,row in enumerate(selectable):
                        if row["kind"]=="wine":
                            values=tree.item(str(i),"values");tree.item(str(i),values=(*values[:2],"비교 불가"))
                    return
                cached.update(report=pe,comparison=comparison,source_stamp=before);api_button.configure(state="normal")
                by_engine={r["engine"]:r for r in comparison.get("engines",[])}
                leads=c.engine_inspection_leads(current_engine,options,comparison)
                runtime_leads=c.runtime_api_leads(options,comparison.get("runtime_api"))
                for i,row in enumerate(selectable):
                    if row["kind"]!="wine":continue
                    item=by_engine.get(row["value"]);lead=leads.get(row["value"])
                    api="비교 불가" if item is None else f"선언 {item['declared']} / 미선언 {item['not_declared']} / ? {item['unknown']}"
                    if row["value"] in runtime_leads:
                        runtime=runtime_leads[row["value"]]
                        api=(f"로그 +{runtime['extra']} · " if runtime["extra"] else "로그 검증 후보 · ")+api
                    elif lead:api=f"검토 +{lead['extra']} · "+api
                    values=tree.item(str(i),"values");tree.item(str(i),values=(*values[:2],api),tags=("whisper-lead",) if lead or row["value"] in runtime_leads else ())
                if runtime_leads:
                    best=max(runtime_leads.values(),key=lambda item:(item["measured"],item["extra"],item["declared"]))
                    whisper.set(f"Whisper 실행 오류 검토: {best['name']} · 로그 함수 {best['declared']}/{best['total']} 선언, 현재 대비 +{best['extra']}. 별도 시험 환경에서 확인하세요.")
                elif comparison.get("runtime_api"):
                    whisper.set("Whisper: 실행 로그의 API 오류는 확인했지만 선언 차이로 검증 후보를 찾지 못했습니다. 상세 비교를 확인하세요.")
                elif leads:
                    best=max(leads.values(),key=lambda item:item["extra"])
                    prefix="현재 종료 0 기록 우선 · 정적 참고: " if best["current_ok"] else "Whisper 정적 검토: "
                    whisper.set(prefix+best["name"]+f" · 현재 대비 추가 선언 {best['extra']}개 (동일 확인 {best['checked']}개). 실행·속도 보장 아님.")
                elif comparison.get("observed_symbols",0):
                    whisper.set("Whisper: 우선 검토 후보 없음 · 비교 범위와 실제 실행 이력을 확인하세요.")
                else:whisper.set("Whisper: 확인 가능한 API 함수 부족 · 실행 결과와 오류 확인 필요.")
                if comparison.get("partial_imports"):whisper.set(whisper.get()+" · 부분 분석")
            threading.Thread(target=inspect_engines,daemon=True).start();w.after(150,poll_inspection)
        button=ttk.Button(action_bar,text="선택 엔진 적용" if primary else "별도 앱 등록",style="Go.TButton",command=add);button.pack(side="right",padx=(5,0))
        if primary:
            run_button=ttk.Button(action_bar,text="선택 후 실행",command=lambda:add(True));run_button.pack(side="right",padx=(5,0))
            if not selectable:run_button.configure(state="disabled")
        if not selectable:button.configure(state="disabled")
    def favorite(self):
        a=self.selected_app()
        if a:a["favorite"]=not a.get("favorite");self.save();self.refresh()
    def remove(self):
        a=self.selected_app()
        if a and a["id"] not in self.jobs and messagebox.askyesno("등록 제거","목록에서만 제거할까요? EXE와 설치 데이터는 삭제하지 않습니다.",parent=self.r):
            self.apps.remove(a);self.save();self.selected=None;self.refresh()
    def choose_installed(self):
        a=self.selected_app()
        if not a or a.get("kind")=="external":return
        blocked=self.shared_prefix_blocker(a)
        if blocked:self.error(blocked);return
        if a.get("kind")=="deb":
            try:messagebox.showinfo("패키지 설치 상태",f.deb_status(f.deb_metadata(a["file"])),parent=self.r)
            except Exception as e:self.error(e)
            return
        uid=a["id"];snapshot=dict(a)
        job=self.jobs.get(uid)
        if job:
            if job[2]!="installer" or uid in self._installer_preview_pending:return
            baseline=self._installer_baselines.get(uid)
            if baseline is None:return
            self._installer_preview_pending[uid]=job[0]
            self.status.set("설치 진행 중 · EXE 후보 읽기…")
            def preview_worker():
                try:
                    found=c.installed_snapshot(snapshot,self.data)
                    paths,complete=c.changed_installed(baseline,found)
                    paths=c.rank_install_candidates(snapshot,paths,self.data)
                    self.events.put(("installer_preview",uid,job[0],paths,complete))
                except Exception as exc:self.events.put(("installer_preview_error",uid,job[0],str(exc)))
            threading.Thread(target=preview_worker,daemon=True).start();return
        self.status.set(f"{a['name']} · 설치 앱 찾는 중…")
        def worker():
            try:result=c.list_installed(snapshot,self.data);self.events.put(("installed",uid,result))
            except Exception as e:self.events.put(("installed_error",uid,str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def installer_preview_dialog(self,a,paths,complete):
        # Read-only preview: no modal grab, no linking/running partial files.
        w=tk.Toplevel(self.r);w.title("설치 진행 중 · EXE 후보 미리보기");w.geometry("620x385");w.transient(self.r);w.configure(bg=BG)
        ttk.Label(w,text=f"현재 발견된 EXE 후보 {len(paths)}개"+("" if complete else " (부분 검색)")+"\n설치 진행 중이거나 자동 실행된 앱이 열려 있을 수 있습니다. 설치 완료가 아닙니다. 파일 연결은 하위 작업 종료 후에만 가능합니다.",wraplength=575,justify="left").pack(anchor="w",padx=12,pady=10)
        tree=ttk.Treeview(w,columns=("path",),show="tree headings",selectmode="none")
        tree.heading("#0",text="후보");tree.heading("path",text="설치 경로");tree.column("#0",width=175);tree.column("path",width=400)
        for p in paths:tree.insert("","end",text=p.name,values=(str(p.relative_to(c.prefix_for(a,self.data)/"drive_c")),))
        tree.pack(fill="both",expand=True,padx=12)
        ttk.Button(w,text="닫기",command=w.destroy).pack(pady=10)
    def installed_dialog(self,a,paths,automatic=False,complete=True):
        w=tk.Toplevel(self.r);w.title("웹 설치 후 실행 파일 연결" if automatic else "설치된 프로그램 찾기");w.geometry("620x385");w.transient(self.r);w.configure(bg=BG);w.grab_set()
        result=a.get("last_installer_result")
        failed=c.installer_mode(a) and isinstance(result,dict) and bool(result.get("launcher_exit"))
        if failed:
            w.title("설치 실패 · 발견된 EXE 검토")
        warning=(f"\n⚠ 설치 종료 {result['launcher_exit']}: 일부 파일만 설치되었을 수 있습니다. 사용 가능 여부 미확인." if failed else "")
        ttk.Label(w,text=f"{a['name']} · {len(paths)}개 "+("새로 설치되거나 변경된 EXE 후보" if automatic and complete else "EXE 후보")+" 발견\n시작 메뉴에 연결된 EXE를 우선 표시합니다. 선택한 파일만 같은 환경에 연결하며 자동 실행하지 않습니다."+warning,wraplength=580).pack(anchor="w",padx=12,pady=10)
        tree=ttk.Treeview(w,columns=("path",),show="tree headings",selectmode="browse")
        tree.heading("#0",text="실행 파일");tree.heading("path",text="설치 경로");tree.column("#0",width=180);tree.column("path",width=400)
        for i,p in enumerate(paths):tree.insert("","end",iid=str(i),text=p.name,values=(str(p.relative_to(c.prefix_for(a,self.data)/"drive_c")),))
        tree.pack(fill="both",expand=True,padx=12)
        def set_file(path,inside=True):
            try:
                if not path:return
                self.ensure_idle(a)
                c.link_installed(a,path,self.data,inside=inside);self.save();w.destroy();self.refresh();self.status.set("같은 Wine 환경에 실행 파일 연결 완료")
            except Exception as e:self.error(e)
        def pick():
            selection=tree.selection()
            if selection:
                if failed and not messagebox.askyesno("부분 설치 후보 연결","설치가 실패한 상태입니다. 선택한 EXE를 시험용으로 연결할까요? 실행은 별도로 승인합니다.",parent=w):return
                set_file(paths[int(selection[0])])
        def manual():
            path=filedialog.askopenfilename(parent=w,initialdir=str(c.prefix_for(a,self.data)/"drive_c"),filetypes=[FILE_TYPES[0]]);
            if path and messagebox.askyesno("실행 파일 연결","선택한 EXE를 같은 Wine 환경에 연결할까요? 실제 실행은 별도로 확인합니다.",parent=w):set_file(path,inside=False)
        bar=ttk.Frame(w);bar.pack(fill="x",padx=12,pady=10)
        btn=ttk.Button(bar,text="선택한 EXE 연결",style="Go.TButton",command=pick);btn.pack(side="left");btn.configure(state="disabled")
        tree.bind("<<TreeviewSelect>>",lambda e:btn.configure(state="normal" if tree.selection() else "disabled"))
        tree.bind("<Double-1>",lambda e:pick());ttk.Button(bar,text="직접 파일 선택",command=manual).pack(side="left",padx=8)
        if a.get("installer_file") and P(a["installer_file"]).is_file():
            def original():
                try:
                    self.ensure_idle(a)
                    if messagebox.askyesno("원본 설치기 연결","원본 설치기를 다시 연결합니다. 실행이나 재설치는 자동으로 시작하지 않습니다.",parent=w):
                        c.reconnect_installer(a);self.save();w.destroy();self.refresh()
                except Exception as e:self.error(e)
            ttk.Button(bar,text="원본 설치기 연결",command=original).pack(side="left",padx=4)
        ttk.Button(bar,text="닫기",command=w.destroy).pack(side="right")
    def smart_repair(self,app=None):
        a=app or self.selected_app()
        if not a or a["id"] in self.jobs or a.get("kind") not in ("EXE","MSI installer"):return
        try:self.ensure_idle(a)
        except ValueError as exc:self.error(exc);return
        text=c.tail(c.log_path(a,self.data));choices=c.all_repairs(text)
        if not choices:
            self.show_log()
            messagebox.showinfo("스마트 복구","최근 실행 로그에서 신뢰할 수 있는 자동 복구 항목을 찾지 못했습니다. 직접 런타임을 선택하거나 호환성 검사를 실행하세요.",parent=self.r);return
        w=tk.Toplevel(self.r);w.title("스마트 복구");w.configure(bg=BG);w.transient(self.r);w.grab_set()
        ttk.Label(w,text="최근 실패 로그 기반 추천",font=("Sans",13,"bold")).pack(anchor="w",padx=15,pady=(12,5))
        ttk.Label(w,text="\n".join(reason for _,reason in choices),wraplength=440,justify="left").pack(anchor="w",padx=15,pady=6)
        actionable=[k for k,_ in choices if k in c.RUNTIMES or k in ("OpenGL / WineD3D","Prefix update")]
        if any(k in ("Wine API","Architecture","Runner mismatch","TLS") for k,_ in choices):
            def compare():
                w.destroy()
                self.compare_engines()
            ttk.Button(w,text="다른 엔진 검토",command=compare).pack(pady=5)
        if not actionable:
            ttk.Label(w,text="수동 확인이 필요합니다. 환경이나 시스템 패키지는 자동 변경하지 않습니다.",wraplength=400).pack(padx=15,pady=10);ttk.Button(w,text="닫기",command=w.destroy).pack(pady=10);return
        v=tk.StringVar(value=actionable[0]);ttk.Combobox(w,state="readonly",values=actionable,textvariable=v,width=34).pack(padx=14,pady=6)
        retry=tk.BooleanVar(value=False)
        ttk.Checkbutton(w,text="복구 성공 후 이 프로그램 한 번만 다시 실행",variable=retry).pack(padx=12,pady=6,anchor="w")
        def apply():
            choice=v.get()
            try:
                self.ensure_idle(a)
                cmd=c.command_for_mode(a);c.preflight(a,self.data)
                redo=retry.get()
                if choice=="OpenGL / WineD3D":
                    if not messagebox.askyesno("복구 적용",f"{a['name']}에 WineD3D 설정 적용"+(" 및 한 번 재실행" if redo else "")+"?",parent=w):return
                    candidate=dict(a,graphics=choice);new_cmd=c.command_for_mode(candidate);c.preflight(candidate,self.data)
                    a["graphics"]=choice;self.save();w.destroy();self.refresh()
                    if redo:self.start(a,new_cmd,c.job_kind(a))
                elif choice=="Prefix update":
                    if not messagebox.askyesno("Wine 환경 복구",f"{a['name']}의 기존 Wine 환경 레지스트리를 백업한 뒤 구성 업데이트"+(" 및 한 번 재실행" if redo else "")+"할까요? 해당 prefix의 모든 프로그램을 닫아 주세요. Wine이 필요한 추가 구성 설치를 요청할 수 있습니다.",parent=w):return
                    self.ensure_idle(a)
                    repair_cmd,backup=c.prefix_repair(a,self.data)
                    if redo:self.repair_retry[a["id"]]=(dict(a),cmd)
                    w.destroy();self.start(a,repair_cmd,"prefix-repair")
                else:
                    if shutil.disk_usage(self.data).free<c.MIN_FREE:raise ValueError("런타임 다운로드 및 설치 전 디스크 여유 공간이 필요합니다 (최소 2 GiB).")
                    runtime_cmd=c.runtime_cmd(a,choice)
                    if not messagebox.askyesno("복구 적용",f"{choice}를 {a['name']}의 환경에 설치"+("하고 성공 시 한 번 재실행" if redo else "")+"할까요? 다운로드 및 prefix 변경이 발생할 수 있습니다.",parent=w):return
                    if redo:self.repair_retry[a["id"]]=(dict(a),cmd)
                    w.destroy();self.start(a,runtime_cmd,"runtime")
            except Exception as e:self.error(e)
        ttk.Button(w,text="복구 적용",style="Go.TButton",command=apply).pack(pady=12)
    def run(self):
        a=self.selected_app()
        if not a or a["id"] in self.jobs:return
        self._inline_errors.pop(a["id"],None)
        try:
            self.ensure_idle(a)
            if not c.visible_app(a):raise ValueError("지원하지 않는 파일")
            sample=c.resource_snapshot(self.data)
            advisory=("\n⚠ 사용 가능한 RAM "+f"{sample['available']/c.MIB:.0f} MiB · 메모리 부족, 필요 없는 앱을 닫아주세요." if c.memory_pressure(sample) in ("low","critical") else "")
            if a.get("kind") in f.LOCAL_KINDS:
                cmd = f.local_command(a)
                if messagebox.askyesno("로컬 실행", f"{a['name']}\n{a['file']}\n실행할까요?"+advisory, parent=self.r):
                    self.start(a, cmd, "local")
                return
            if a.get("kind")=="deb":
                meta=f.deb_metadata(a["file"]);cmd=f.deb_command(a["file"])
                if messagebox.askyesno("DEB 설치 관리자",f"{meta['package']} · {meta['version']} · {meta['arch']}\n리눅스 설치 관리자에서 패키지를 검토하고 설치를 결정하세요. 시스템 변경 및 관리자 권한 요청이 발생할 수 있습니다."+advisory,parent=self.r):
                    self.start(a,cmd,"deb-open")
                return
            if a.get("kind")=="external":
                cmd=c.external_cmd(a)
                extra=(f"\nBottle: {a.get('bottle')}\n{a['file']}" if a.get("backend")=="Bottles" else "")
                if messagebox.askyesno("외부 게임 실행",f"{a['name']}을 {a['backend']}로 실행할까요?"+extra+"\n해당 런처의 설정에 따라 다운로드가 발생할 수 있습니다."+advisory,parent=self.r):self.start(a,cmd,"external")
                return
            cmd=c.command_for_mode(a);prefix=c.preflight(a,self.data);installer=c.installer_mode(a)
            free=shutil.disk_usage(self.data).free
            if installer and free<c.MIN_REPAIR_FREE:raise ValueError("설치 전 디스크 여유 공간을 더 확보하세요 (최소 512 MiB).")
            extra="\n설치 모드: 추가 다운로드/하위 EXE는 같은 Wine 환경에서 실행됩니다. Windows 전체 OS/드라이버 설치는 지원하지 않습니다. 설치 후 앱이 자동으로 열리면 사용을 마친 뒤 정상 종료해 주세요. 모든 하위 작업 종료 후 EXE 후보를 연결합니다." if installer else ""
            hints=c.game_hints(a)
            profile=c.profile_for(a)
            hints.append("호환 설정 · "+profile)
            if profile==c.PROFILES[2] and a.get("desktop","끔")=="끔":hints.append("게임 창 800×600")
            if profile in c.PROFILES[2:4]:hints.append("그래픽 초기화 실패 시 소프트웨어 렌더링으로 1회 재시도")
            if hints:extra+="\n"+"\n".join(hints)
            if not installer and P(a["file"]).suffix.lower()==".exe":
                desktop,gm=c.game_options(a)
                if desktop!="끔":extra+="\n가상 화면: "+desktop
                if gm:extra+="\nGameMode 요청: 켜짐"
            if c.job_kind(a)=="chain":extra+="\n하위 실행 추적: 초기 EXE가 닫혀도 같은 Wine 환경의 작업이 끝날 때까지 대기합니다. 종료 코드는 초기 EXE 기준입니다."
            if installer and free<c.MIN_FREE:extra+=f"\n⚠ 디스크 여유 {free/1024**3:.2f} GiB. 큰 설치는 실패할 수 있습니다."
            if messagebox.askyesno("프로그램 실행",f"{a['name']}\n{a['file']}\n\n신뢰할 수 있는 파일인지 확인하세요. 실행할까요?"+extra+advisory,parent=self.r):self.start(a,cmd,c.job_kind(a))
        except Exception as e:self.record_launch_error(a,e);self.error(e)
    def repair_prefix(self):
        a=self.selected_app()
        if not a or a["id"] in self.jobs or a.get("kind") in ("external","deb"):return
        try:
            self.ensure_idle(a)
            state=c.prefix_status(a,self.data)
            if not state["exists"]:raise ValueError("아직 Wine 환경이 생성되지 않았습니다. 실행 버튼을 눌러 생성하세요.")
            if not messagebox.askyesno("Wine 환경 복구","기존 레지스트리를 백업하고 Wine 구성을 업데이트합니다. 이 환경의 모든 앱을 먼저 닫았는지 확인하세요. 전체 Wine 환경 백업은 아니며 업데이트 과정에서 추가 구성 다운로드를 요청할 수 있습니다. 진행할까요?",parent=self.r):return
            self.ensure_idle(a)
            cmd,backup=c.prefix_repair(a,self.data);self.status.set("레지스트리 백업 완료 · Wine 환경 복구 시작");self.start(a,cmd,"prefix-repair")
        except Exception as e:self.error(e)
    def winecfg(self):
        a=self.selected_app()
        if not a or a["id"] in self.jobs:return
        try:
            self.ensure_idle(a)
            c.preflight(a,self.data);cmd=[c.runner(a),"winecfg"]
            if messagebox.askyesno("Wine 설정","선택한 앱의 Wine 설정을 열까요?",parent=self.r):self.start(a,cmd,"config")
        except Exception as e:self.error(e)
    def runtime(self):
        a=self.selected_app()
        if not a or a["id"] in self.jobs:return
        try:self.ensure_idle(a)
        except ValueError as exc:self.error(exc);return
        w=tk.Toplevel(self.r);w.title("런타임 복구");w.transient(self.r);w.configure(bg=BG);w.grab_set()
        choices=c.all_repairs(c.tail(c.log_path(a,self.data)));recommended=next((v for v,_ in choices if v in c.RUNTIMES),next(iter(c.RUNTIMES)))
        v=tk.StringVar(value=recommended)
        ttk.Label(w,text="로그 진단 기반 추천 (추정):\n"+"\n".join(reason for _,reason in choices) if choices else "로그만으로 특정 런타임을 판별하지 못했습니다.",wraplength=420).pack(padx=14,pady=14)
        ttk.Combobox(w,state="readonly",values=list(c.RUNTIMES),textvariable=v,width=30).pack(padx=14)
        def install():
            try:
                self.ensure_idle(a)
                c.preflight(a,self.data);cmd=c.runtime_cmd(a,v.get())
                if shutil.disk_usage(self.data).free<c.MIN_FREE:raise ValueError("런타임 설치 전에 디스크 여유 공간을 확보하세요 (최소 2 GiB).")
                if messagebox.askyesno("런타임 설치",f"{a['name']} 환경에 {v.get()} 설치? 네트워크 및 prefix 변경이 발생할 수 있습니다.",parent=w):
                    w.destroy();self.start(a,cmd,"runtime")
            except Exception as e:self.error(e)
        ttk.Button(w,text="선택 런타임 설치",command=install,style="Go.TButton").pack(pady=14)
    def start(self,a,cmd,kind):
        uid=a["id"]
        try:self.ensure_idle(a)
        except ValueError as exc:self.status.set(str(exc));self.error(exc);return
        env=os.environ.copy() if kind in ("external","deb-open","local") else c.env_for(a,self.data);log=c.log_path(a,self.data);log.parent.mkdir(parents=True,exist_ok=True)
        if kind == "local" and a.get("kind") == "AppImage" and a.get("appimage_extract"):
            env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        try:
            if kind not in ("external","deb-open","local"):
                # Some standalone runners require the prefix directory itself to exist.
                # Create it only after the user approved launch/repair.
                c.prefix_for(a,self.data).mkdir(parents=True,exist_ok=True)
                prefix_key=c.prefix_key(env["WINEPREFIX"]);env["WINEPREFIX"]=prefix_key
            # Keep a bounded private per-app log; a misbehaving program cannot flood this file.
            if log.exists() and log.stat().st_size>2*1024**2:
                previous=log.with_suffix(".previous.log");os.replace(log,previous)
            cwd=str(P(a["file"]).parent) if a.get("kind") not in ("external","Flatpak") and P(a["file"]).parent.is_dir() else str(P.home())
            # Bounded baseline; do not execute any installed candidates.
            baseline=c.installed_snapshot(a,self.data,seconds=.5) if kind=="installer" else None
            snapshot=dict(a)
            snapshot["_attempt_identity"]=c.attempt_identity(a) if kind in ("launch","game","chain","installer") else None
            self._inline_baselines[uid]=self.log_stamp(log);self._inline_errors.pop(uid,None);self._inline_results.pop(uid,None)
            p=subprocess.Popen(cmd,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
            self.jobs[uid]=(p,env,kind)
            if kind not in ("external","deb-open","local"):self._job_prefixes[uid]=prefix_key
            if kind=="installer":self._installer_baselines[uid]=baseline
            self.schedule_drain(100)
            start_notice=f"{a['name']} · {kind} 시작"
            if kind in ("launch","game","chain","external","installer","deb-open","local"):
                record=next((x for x in self.apps if x["id"]==uid),a)
                record["runs"]=record.get("runs",0)+1;record["last_run"]=time.strftime("%Y-%m-%d %H:%M:%S")
                record.pop("last_attempt",None)
                if kind=="installer":record.pop("last_installer_result",None)
                try:self.save()
                except OSError as exc:start_notice+=" · 시작 기록 저장 실패: "+str(exc)[:80]
            self.status.set(start_notice);self.refresh()
            def wait():
                budget=2*1024**2;written=0;truncated=False;api_tail=b""
                try:
                    with log.open("ab") as f:
                        f.write(("\n--- "+time.strftime("%Y-%m-%d %H:%M:%S")+" "+kind+" ---\n").encode());f.flush()
                        if kind in ("game","launch","chain"):
                            f.write(("[Wisp] "+c.profile_for(snapshot)+" · "+snapshot.get("runner","wine")+"\n").encode())
                            f.flush()
                        while True:
                            chunk=p.stdout.read1(8192)
                            if not chunk:break
                            api_tail=(api_tail+chunk)[-100*1024:]
                            if written<budget:
                                piece=chunk[:budget-written];f.write(piece);f.flush();written+=len(piece)
                            elif not truncated:
                                f.write(b"\n[Wisp: output limit reached]\n");f.flush();truncated=True
                except OSError:
                    while p.stdout.read(8192):pass
                finally:
                    p.stdout.close()
                rc=p.wait();snapshot["_api_errors"]=c.runtime_api_errors(api_tail.decode("utf-8","replace")) if rc and kind in ("launch","game","chain","installer") else [];wait_confirmed=False;wait_state="not-applicable"
                if kind in ("installer","game","chain") and uid not in self.stopped:
                    wait_state="unavailable"
                    try:
                        waitcmd=[c.wineserver_for(a),"-w"]
                        self.events.put(("waiting",uid))
                        waiter=subprocess.Popen(waitcmd,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                        self.waiters[uid]=waiter
                        if uid in self.stopped and waiter.poll() is None:waiter.terminate()
                        try:
                            wait_confirmed=waiter.wait(timeout=43200 if kind in ("game","chain") else 1800)==0
                            wait_state="confirmed" if wait_confirmed else "failed"
                        except subprocess.TimeoutExpired:
                            wait_state="timeout";waiter.terminate();waiter.wait(timeout=5)
                            self.events.put(("wait_timeout",uid))
                        finally:self.waiters.pop(uid,None)
                    except Exception:self.events.put(("wait_unavailable",uid))
                candidates=None;scan_error=None
                if kind=="installer" and wait_confirmed and uid not in self.stopped:
                    try:
                        candidates=c.recovery_candidates(baseline,c.installed_snapshot(snapshot,self.data),rc)
                        candidates=(c.rank_install_candidates(snapshot,candidates[0],self.data),candidates[1])
                    except Exception as exc:scan_error=str(exc)
                # Keep the record busy until the bounded post-install scan finishes.
                if kind=="installer":
                    if uid in self.stopped:wait_state="cancelled"
                    snapshot["_installer_result"]=c.installer_result(rc,wait_state,candidates,scan_error)
                    try:
                        with log.open("ab") as output:output.write(("\n[Wisp installer] "+json.dumps(snapshot["_installer_result"],ensure_ascii=False)+"\n").encode())
                    except OSError:pass
                if kind=="chain":
                    if uid in self.stopped:wait_state="cancelled"
                    snapshot["_child_wait"]=wait_state
                    try:
                        with log.open("ab") as output:output.write(("\n[Wisp] "+c.chain_result_summary(rc,wait_state)+"\n").encode())
                    except OSError:pass
                self.events.put(("done",uid,kind,rc,snapshot,candidates,scan_error))
            threading.Thread(target=wait,daemon=True).start()
        except Exception as e:self.repair_retry.pop(uid,None);self.record_launch_error(a,e);self.error(e)
    def stop(self):
        a=self.selected_app()
        if not a or a["id"] not in self.jobs:return
        p,env,kind=self.jobs[a["id"]];uid=a["id"]
        if kind in ("installer","game","chain"):
            key=self._job_prefixes.get(uid)
            if key in self._stopping_prefixes:return
            if not messagebox.askyesno("Wine 실행 종료",f"{a['name']}의 같은 Wine 환경에 있는 모든 작업을 종료할까요? 저장되지 않은 내용과 설치 작업이 손실될 수 있습니다. 다른 prefix는 건드리지 않습니다.",parent=self.r):return
            try:
                server=c.wineserver_for(a)
                w=self.waiters.get(uid)
                killer=subprocess.Popen([server,"-k"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                key=self._job_prefixes.get(uid) or c.prefix_key(env["WINEPREFIX"])
                self._stopping_prefixes[key]=killer
                self.stopped.add(uid);self.repair_retry.pop(uid,None)
                def collect_stop():
                    rc=killer.wait()
                    self.events.put(("prefix_stop_done",key,killer,rc))
                threading.Thread(target=collect_stop,daemon=True).start()
                if w and w.poll() is None:w.terminate()
                self.refresh()
                if p.poll() is None:p.terminate()
            except Exception as e:self.error(e)
        else:
            if not messagebox.askyesno("종료",f"{a['name']}의 실행 작업을 종료할까요? 저장하지 않은 작업이 손실될 수 있습니다.",parent=self.r):return
            try:self.stopped.add(uid);self.repair_retry.pop(uid,None);p.terminate()
            except OSError as e:self.error(e)
    @staticmethod
    def log_stamp(path):
        try:
            st=path.stat();return st.st_ino,st.st_size,st.st_mtime_ns
        except OSError:return None
    def record_launch_error(self,a,error):
        self._inline_baselines.pop(a["id"],None);self._inline_errors[a["id"]]=str(error)[:1600];self.update_inline_log()
    def update_inline_log(self):
        a=self.selected_app();uid=a["id"] if a else None
        if not a:
            key=(None,)
            if key!=self._inline_key:
                self._inline_key=key;self._inline_uid=None;self.inline_status.set("앱을 선택하세요");self.inline_status_label.configure(fg=MUTED);self.set_text(self.inline_text,"실행하면 여기에 최근 출력이 나타납니다.")
                self.inline_repair.configure(state="disabled");self.inline_full.configure(state="disabled")
            return
        path=c.log_path(a,self.data);stamp=self.log_stamp(path);busy=uid in self.jobs;blocked=self.shared_prefix_blocker(a)
        error=self._inline_errors.get(uid);result=self._inline_results.get(uid)
        job=self.jobs.get(uid)
        following=bool(job and job[2] in ("installer","game","chain") and job[0].poll() is not None)
        key=(uid,stamp,busy,following,blocked,error,result,a.get("last_exit"),a.get("kind"),self._inline_baselines.get(uid))
        if key==self._inline_key:return
        changed_app=uid!=self._inline_uid;self._inline_uid=uid;self._inline_key=key
        pending=busy and stamp==self._inline_baselines.get(uid)
        raw="" if pending or error else c.latest_log(c.tail(path,24*1024 if busy else 100*1024))
        reasons=c.all_repairs(raw) if raw and a.get("kind") in ("EXE","MSI installer") else []
        detail=" · ".join(name for name,_ in reasons[:3])
        rc=result[1] if result else a.get("last_exit")
        if error:status="실행 준비 실패 · 아래 원인 확인"
        elif busy:status=("하위 작업 대기 중" if following else "실행 중") + (" · 오류 단서: "+detail if detail else " · 출력 수신 중")
        elif blocked:status=blocked
        elif result and result[2]:status="사용자 중지"
        elif result and result[0]=="chain":status=c.chain_result_summary(rc,result[3] if len(result)>3 else "unavailable")
        elif not result and rc is not None and c.matching_chain_summary(a):status=c.matching_chain_summary(a)
        elif rc is not None:
            status=f"종료 코드 {rc}"+(" · 오류 단서: "+detail if detail else (" · 자동 복구 근거 없음" if rc else ""))
        else:status="실행 전" + (" · 로그 단서: "+detail if detail else "")
        # Avoid oversized labels at minimum width. The full log and repair dialog preserve detail.
        self.inline_status.set(status[:72]);self.inline_status_label.configure(fg=("#f48b88" if error or (not busy and rc not in (None,0) and not (result and result[2])) else ("#e8be78" if detail else ACCENT)))
        shown=error or raw[-12000:] or ("작업 시작 · 출력 대기 중…" if busy else "아직 실행 출력이 없습니다.")
        pos=self.inline_text.yview();self.set_text(self.inline_text,shown)
        if changed_app or pos[1]>=.99:self.inline_text.see("end")
        else:self.inline_text.yview_moveto(pos[0])
        self.inline_full.configure(state="normal" if stamp is not None else "disabled")
        self.inline_repair.configure(state="normal" if reasons and not busy and not blocked and not error else "disabled")
    def show_log(self):
        a=self.selected_app()
        if a:
            self.log_id=a["id"];self.set_text(self.ltext,c.tail(c.log_path(a,self.data)) or "아직 Wisp 5 실행 로그가 없습니다.");self.nb.select(self.logs)
    def suggest(self):
        a=self.selected_app()
        if not a:return
        res=c.all_repairs(c.tail(c.log_path(a,self.data)))
        messagebox.showinfo("진단 결과","\n".join(reason for _,reason in res) if res else "자동으로 확인 가능한 오류가 없습니다. 종료 코드와 로그를 확인하세요.",parent=self.r)
        if a.get("kind")!="external" and any(k=="OpenGL / WineD3D" for k,_ in res) and messagebox.askyesno("그래픽 복구","이 앱을 WineD3D(OpenGL)로 변경할까요? 재실행은 직접 해주세요.",parent=self.r):
            a["graphics"]="OpenGL / WineD3D";self.save();self.refresh()
    def scan(self):
        if self._scan_pending:return
        self._diag_scanned=True;self._scan_pending=True
        self.set_text(self.dtext,"시스템 검사 중…")
        def work():
            try:
                d=c.diagnostics();d.update(c.engine_health());self.events.put(("diag",d))
            except Exception as exc:self.events.put(("diag_error",str(exc)))
        threading.Thread(target=work,daemon=True).start()
    def probe(self):
        url=simpledialog.askstring("HTTPS 연결 검사","신뢰하는 공식 다운로드 주소를 입력하세요. HTTPS HEAD 요청만 하고 파일은 받지 않습니다.",parent=self.r)
        if not url:return
        self.status.set("HTTPS 검사 중…")
        def work():
            try:self.events.put(("probe",c.https_probe(url)))
            except Exception as exc:self.events.put(("probe",str(exc)))
        threading.Thread(target=work,daemon=True).start()
    def install_help(self):
        messagebox.showinfo("설치 안내","배포판에 맞는 누락된 구성만 설치하세요.\nDebian/Ubuntu/Mint: sudo apt install wine python3-tk xdg-utils\nFedora: sudo dnf install wine python3-tkinter xdg-utils\nArch/Manjaro: sudo pacman -S wine tk python xdg-utils\n그 외: 배포판의 Wine 및 Python Tk 패키지를 확인하세요.\nWisp는 자동 sudo를 하지 않습니다.\nBottles/Lutris/Steam은 별도 설치 및 설정 필요.\n환경에 맞는 엔진 설치 후 다시 검사하세요.",parent=self.r)
    def export(self):
        path=filedialog.asksaveasfilename(defaultextension=".json",initialfile="wisp5-library-backup.json",filetypes=[("JSON","*.json")])
        if path:
            try:c.atomic_json(P(path),self.apps);self.status.set("설정 백업 완료 (Wine 설치 파일 미포함)")
            except Exception as e:self.error(e)
    def restore(self):
        path=filedialog.askopenfilename(filetypes=[("Wisp JSON backup","*.json")])
        if not path:return
        try:
            source=c.read_json(P(path),[])
            if not isinstance(source,list):raise ValueError("백업 형식이 아닙니다.")
            recovered=[]
            for row in source:
                if not isinstance(row,dict) or not c.visible_app(row):continue
                try:
                    if row.get("kind")=="external":
                        a=c.new_external(row["name"],row["backend"],row["file"],row.get("bottle",""))
                    elif row.get("kind")=="Flatpak":
                        ref = row["file"]
                        if ref not in f.installed_flatpaks():
                            continue
                        a = c.new_local("Flatpak", ref, row["name"])
                        a["args"] = row.get("args", "") if isinstance(row.get("args"), str) else ""
                        shlex.split(a["args"])
                    else:
                        a=c.new_app(row["file"],row["name"])
                        if a["kind"] == "AppImage":
                            a["appimage_extract"] = row.get("appimage_extract") is True
                        # Preserve safe metadata only; never adopt arbitrary paths/runner/prefix from a backup.
                        a["args"]=row.get("args","") if isinstance(row.get("args"),str) else ""
                        if a["kind"] in ("EXE","MSI installer") and row.get("args_style")=="windows":a["args_style"]="windows"
                        c.split_app_args(a)
                        if row.get("graphics") in ("OpenGL / WineD3D","Auto (Wine default)"):a["graphics"]=row["graphics"]
                        if row.get("desktop") in c.DESKTOP_SIZES:a["desktop"]=row["desktop"]
                        if isinstance(row.get("gamemode"),bool):a["gamemode"]=row["gamemode"]
                        if row.get("mode") in ("auto","normal","installer"):a["mode"]=row["mode"]
                    a["favorite"]=bool(row.get("favorite"))
                    if not any(x["file"]==a["file"] and x.get("kind")==a.get("kind") for x in self.apps+recovered):recovered.append(a)
                except (ValueError,KeyError,OSError,TypeError):continue
            if recovered and messagebox.askyesno("설정 복원",f"{len(recovered)}개 앱을 추가합니다. 기존 데이터나 Wine prefix는 변경하지 않습니다.",parent=self.r):
                self.apps.extend(recovered);self.save();self.refresh();self.status.set(f"{len(recovered)}개 백업 레코드 복원 완료")
            elif not recovered:self.status.set("복원 가능한 신규 항목 없음 (존재하지 않는 파일은 건너뜀)")
        except Exception as e:self.error(e)
    def close(self):
        if self.jobs and not messagebox.askyesno("Wisp 종료","진행 중인 실행 작업이 계속될 수 있습니다. 런처만 닫을까요?",parent=self.r):return
        if self._drain_after is not None:
            self.r.after_cancel(self._drain_after);self._drain_after=None
        self.r.destroy()
    def receive_local_import(self,req):
        if not req.valid():return
        if self.r.grab_current():
            req.answer({"error":"Wisp에서 대화창을 사용 중입니다. 해당 창을 닫고 다시 등록하세요."});return
        try:
            if req.paths:
                _,added,existing,errors=self.register_files(req.paths)
            else:added=existing=0;errors=[]
            if req.focus:
                self.nb.select(self.lib);self.r.deiconify();self.r.lift()
            req.answer({"added":added,"existing":existing,"errors":errors})
        except Exception as exc:
            req.answer({"error":str(exc)})
    def schedule_drain(self,delay):
        # Starting a job cancels the slow idle callback, keeping short launches responsive.
        # Idle polling remains low-frequency. Tk scheduling stays on the GUI thread.
        if self._drain_after is not None:
            try:self.r.after_cancel(self._drain_after)
            except tk.TclError:pass
        self._drain_after=self.r.after(delay,self.drain)
    def drain(self):
        self._drain_after=None
        try:
            while True:
                event=self.events.get_nowait()
                if event[0]=="diag":
                    self._scan_pending=False;self.diag=event[1];d=self.diag;self.engine_status.set(("Wine 연결됨" if d.get("wine")!="없음" else "Wine 없음")+f"  ·  여유 {d.get('free_gib',0):.2f} GiB");self.set_text(self.dtext,"\n".join(f"{k}: {v}" for k,v in d.items())+"\n\n새 prefix와 런타임 설치 전 디스크 2 GiB 이상을 확인합니다.\nVulkan 장치가 없거나 소프트웨어 렌더러만 있으면 WineD3D를 권장합니다.\nBottles/Lutris/Steam은 이미 설정된 게임 ID 또는 프로그램 이름으로 연결합니다. 해당 런처가 설치되어 있어야 합니다.")
                elif event[0]=="local_import":self.receive_local_import(event[1])
                elif event[0]=="diag_error":self._scan_pending=False;self.set_text(self.dtext,"시스템 검사 실패: "+event[1])
                elif event[0]=="probe":self.status.set("HTTPS 검사 완료");messagebox.showinfo("HTTPS 검사 결과",event[1],parent=self.r)
                elif event[0]=="waiting":
                    job=self.jobs.get(event[1])
                    self.status.set("하위 작업 대기 중… 설치 후 자동으로 열린 앱은 사용 후 종료하세요." if job and job[2]=="installer" else "같은 Wine 환경의 하위 작업 대기 중…")
                elif event[0]=="wait_timeout":self.status.set("Wine 환경 대기 시간 초과. 프로그램의 실제 실행 상태를 확인하세요.")
                elif event[0]=="wait_unavailable":self.status.set("동일 wineserver를 찾을 수 없어 하위 작업 대기는 확인되지 않았습니다.")
                elif event[0]=="engine_options":
                    _,uid,options,*extra=event
                    a=self.selected_app()
                    if a and a["id"]==uid and uid not in self.jobs and not self.r.grab_current():
                        if len(extra)>1 and a!=extra[1]:self.status.set("앱 설정이 변경되었습니다. 엔진 선택을 다시 열어 주세요.")
                        else:self.engine_dialog(a,options,bool(extra and extra[0]))
                elif event[0]=="external_found":self.external_found(event[1])
                elif event[0]=="external_error":self.error(event[1])
                elif event[0] in ("installer_preview","installer_preview_error"):
                    _,uid,process,*values=event
                    if self._installer_preview_pending.get(uid) is process:self._installer_preview_pending.pop(uid,None)
                    job=self.jobs.get(uid);a=self.selected_app()
                    if job and job[0] is process and a and a["id"]==uid and not self.r.grab_current():
                        if event[0]=="installer_preview":
                            self.installer_preview_dialog(a,*values)
                        else:self.status.set("설치 후보 미리보기 실패: "+values[0][:100])
                elif event[0]=="installed":
                    _,uid,paths=event
                    a=next((x for x in self.apps if x["id"]==uid),None)
                    if a and uid==self.selected and uid not in self.jobs:self.installed_dialog(a,paths);self.status.set(f"{len(paths)}개 설치 후보 발견")
                elif event[0]=="prefix_stop_done":
                    _,key,killer,rc=event
                    if self._stopping_prefixes.get(key) is killer:self._stopping_prefixes.pop(key,None)
                    if rc:self.status.set("Wine 환경 종료 요청 실패 · 프로그램의 종료 상태를 확인하세요.")
                    self.refresh()
                elif event[0]=="done":
                    _,uid,kind,rc,original,candidates,scan_error=event;self.jobs.pop(uid,None);self._job_prefixes.pop(uid,None);self._installer_baselines.pop(uid,None);self._installer_preview_pending.pop(uid,None);a=next((x for x in self.apps if x["id"]==uid),None)
                    if a:
                        save_error=None
                        if kind in ("launch","game","chain","external","installer","deb-open","local"):
                            a["last_exit"]=rc
                            identity=original.get("_attempt_identity")
                            if kind in ("launch","game","chain","installer") and identity is not None and uid not in self.stopped and c.attempt_identity(original)==identity:
                                a["last_attempt"]={"identity":identity,"runner":original.get("runner","wine"),"exit":rc,"at":time.strftime("%Y-%m-%d %H:%M:%S"),"api_errors":original.get("_api_errors",[])}
                                if kind=="chain":a["last_attempt"]["child_wait"]=original.get("_child_wait","unavailable")
                            if kind=="installer" and original.get("_installer_result"):
                                a["last_installer_result"]=original["_installer_result"]
                                if "last_attempt" in a:a["last_attempt"]["installer_result"]=original["_installer_result"]
                            try:self.save()
                            except OSError as exc:save_error=str(exc)
                        self.status.set(f"{a['name']} · {kind} 종료 코드 {rc}"+(" · 설치 완료 여부 별도 확인" if kind in ("installer","deb-open") else ""))
                        if kind=="installer":self.status.set(c.installer_result_summary(a.get("last_installer_result")) or self.status.get())
                        if kind=="chain":self.status.set(c.chain_result_summary(rc,original.get("_child_wait","unavailable")))
                        if save_error:self.status.set(f"실행 종료 {rc} · 기록 저장 실패: "+save_error[:80])
                        cancelled=uid in self.stopped;self._inline_baselines.pop(uid,None);self._inline_results[uid]=(kind,rc,cancelled,original.get("_child_wait"))
                        self.refresh()
                        if self.log_id==uid and self.nb.select()==str(self.logs):self.set_text(self.ltext,c.tail(c.log_path(a,self.data)) or "아직 Wisp 5 실행 로그가 없습니다.")
                        self.stopped.discard(uid)
                        pending=self.repair_retry.pop(uid,None)
                        if kind=="installer" and not cancelled:
                            if scan_error:self.status.set("설치 후보 검사 실패 · 설치 앱 연결에서 다시 검사하세요.")
                            elif candidates:
                                paths,complete=candidates
                                if paths and all(a.get(k)==original.get(k) for k in ("file","prefix","runner","mode")):
                                    self.status.set(c.installer_result_summary(a.get("last_installer_result")))
                                    if self.selected==uid and not self.r.grab_current():
                                        self.installed_dialog(a,paths,automatic=True,complete=complete)
                        if (kind in ("launch","game","chain") and rc and not cancelled and self.selected==uid and
                            all(a.get(k)==original.get(k) for k in ("file","args","args_style","runner","profile","mode","graphics","desktop","gamemode","wait_children","prefix")) and
                            c.graphics_retry(a,c.tail(c.log_path(a,self.data)))):
                            retry=dict(a,profile=c.PROFILES[4])
                            try:
                                c.preflight(retry,self.data)
                                self.start(retry,c.command_for_mode(retry),kind)
                                self.status.set("그래픽 오류 · 소프트웨어 렌더링으로 1회 재시도")
                            except Exception as exc:self.error(exc)
                            continue
                        if kind in ("runtime","prefix-repair") and rc==0 and pending and not cancelled:
                            snapshot,cmd=pending
                            if a==snapshot:
                                try:c.preflight(a,self.data);self.start(a,cmd,c.job_kind(a))
                                except Exception as exc:self.error(exc)
                            else:self.status.set("앱 설정이 바뀌어 자동 재실행하지 않습니다.")
                        elif kind in ("launch","game","chain","installer","prefix-repair") and rc!=0 and not cancelled and self.selected==uid and c.all_repairs(c.tail(c.log_path(a,self.data))):
                            self.status.set("복구 가능한 오류 후보 발견 · 스마트 복구 버튼을 눌러 확인")
        except queue.Empty:pass
        now=time.monotonic()
        if now-self._last_live_log>=.35 and self.nb.select()==str(self.lib):
            self._last_live_log=now;self.update_inline_log()
        if self.log_id and self.nb.select()==str(self.logs) and now-self._last_live_log>=.35:
            self._last_live_log=now
            a=next((x for x in self.apps if x["id"]==self.log_id),None)
            if a and a["id"] in self.jobs:
                # Retain scroll position if reviewing older lines.
                pos=self.ltext.yview()
                self.set_text(self.ltext,c.tail(c.log_path(a,self.data)) or "로그 대기 중")
                if pos[1]>=.99:self.ltext.see("end")
                else:self.ltext.yview_moveto(pos[0])
        self.schedule_drain(100 if self.jobs else 1100)
def main():
    p=argparse.ArgumentParser(description="Wisp local compatibility launcher")
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--doctor",action="store_true")
    mode.add_argument("--inspect",action="store_true",help="Inspect one Windows PE file without running it")
    mode.add_argument("--compare-engines",action="store_true",help="Compare PE import declarations with installed Wine DLL exports")
    mode.add_argument("--ui-smoke",action="store_true")
    mode.add_argument("--import-only",action="store_true",help="Register files without executing them or opening the GUI")
    p.add_argument("files",nargs="*",help="Files to register; never executed automatically")
    a=p.parse_args()
    if a.compare_engines:
        if len(a.files)!=1:p.error("--compare-engines requires exactly one PE file")
        report=c.compare_engine_exports(a.files[0])
        print(json.dumps(report,ensure_ascii=False,indent=2))
        return int(report["pe_state"]=="invalid")
    if a.inspect:
        if len(a.files)!=1:p.error("--inspect requires exactly one PE file")
        report=pecheck.analyze(a.files[0],include_symbols=True,include_resources=True)
        print(json.dumps(report,ensure_ascii=False,indent=2))
        return int(report["state"]=="invalid")
    if a.doctor:
        if a.files:p.error("--doctor does not accept file arguments")
        print(json.dumps(c.diagnostics(),ensure_ascii=False,indent=2));return
    if a.import_only:
        if not a.files:p.error("--import-only requires one or more file paths")
        fd=None
        try:
            try:fd=c.acquire_library_lock()
            except c.LibraryBusyError:
                result=instance_ipc.forward(c.DATA,a.files,False)
            else:
                updated,_,added,existing,errors=c.plan_imports(c.load_apps(),a.files)
                if added:c.atomic_json(c.DATA/"library.json",updated)
                result={"added":added,"existing":existing,"errors":errors}
            print(json.dumps(result,ensure_ascii=False))
            return int(bool(result["errors"]))
        except (ValueError,OSError) as exc:
            print(str(exc),file=__import__("sys").stderr);return 1
        finally:
            if fd is not None:os.close(fd)
    if a.ui_smoke:
        import tempfile
        root=tk.Tk()
        try:
            with tempfile.TemporaryDirectory(prefix="wisp5-ui-") as tmp:
                app=App(root,P(tmp),P(tmp)/"legacy")
                if a.files:app.import_dialog_result(a.files)
                root.update_idletasks();root.update()
                assert len(app.controls)==14 and len(app.nb.tabs())==3
                root.after(300,root.destroy);root.mainloop();print("UI smoke PASS")
        except BaseException:
            try:root.destroy()
            except tk.TclError:pass
            raise
        return 0
    fd=None;root=None;server=None
    try:
        try:fd=c.acquire_library_lock()
        except c.LibraryBusyError:
            result=instance_ipc.forward(c.DATA,a.files,True)
            if result["errors"]:
                root=tk.Tk();root.withdraw()
                messages=[f"{x['file']}: {x['error']}" for x in result["errors"][:12]]
                if len(result["errors"])>12:messages.append(f"외 {len(result['errors'])-12}개")
                messagebox.showwarning("Wisp · 일부 파일 등록 실패","\n".join(messages),parent=root)
            return int(bool(result["errors"]))
        root=tk.Tk();app=App(root)
        try:server=instance_ipc.ImportServer(c.DATA,app.events)
        except OSError:app.status.set("로컬 등록 전달 사용 불가 · 기존 창의 파일 등록을 사용하세요.")
        if a.files:app.import_dialog_result(a.files)
        root.mainloop()
        return 0
    except (ValueError,OSError) as exc:
        try:
            if root is None:root=tk.Tk()
            root.withdraw();messagebox.showerror("Wisp",str(exc),parent=root)
        except tk.TclError:print(str(exc),file=__import__("sys").stderr)
        return 1
    finally:
        if server:server.close()
        if root is not None:
            try:root.destroy()
            except tk.TclError:pass
        if fd is not None:os.close(fd)
if __name__=="__main__":raise SystemExit(main())
