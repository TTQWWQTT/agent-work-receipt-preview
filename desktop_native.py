import argparse,csv,ctypes,json,os,queue,threading,time,tempfile,traceback
from datetime import datetime
from pathlib import Path
from collections import deque
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,font as tkfont
from native_monitor import Monitor,DATA,ASSETS
import receipt
from writer_evidence import LIVE_WRITER_AVAILABLE

BG='#171a22'; NAV='#1b1f29'; CARD='#222735'; LINE='#343d51'; FG='#eef2fc'; MUT='#a9b4c9'; BLUE='#b8c3ff'; ANCHOR='#384467'; WARN='#efc78e'; GOOD='#9dd4c1'
FAMILY='Microsoft JhengHei UI'
FONT=(FAMILY,12)
TABLE_FONT=(FAMILY,13)
HEADING_FONT=(FAMILY,12,'bold')
SECTION_FONT=(FAMILY,13,'bold')
CHART_FONT=('Consolas',11)
NATIVE_TITLE='Agent 工作收據｜Windows 獨立視窗'
STATES={'idle':'待機','recording':'正在錄製','starting':'準備中','finishing':'整理中','complete':'收據已建立','error':'需注意'}
def moment(t):
    try:return datetime.fromisoformat(t).timestamp()
    except (ValueError,TypeError):return 0
def ts(s):
    return datetime.fromtimestamp(s).strftime('%H:%M:%S')
def amount(v,signed=False):
    return '未量到' if v is None else ('+' if signed and v>0 else '')+receipt.human(v)
def label(parent,text='',color=FG,bg=CARD,font=FONT,**kw):
    return tk.Label(parent,text=text,fg=color,bg=bg,font=font,anchor='w',**kw)
def button(parent,text,call,primary=False):
    return tk.Button(parent,text=text,command=call,relief='flat',bd=0,padx=12,pady=6,font=FONT,fg='#141b34' if primary else FG,bg=BLUE if primary else ANCHOR,activebackground='#d3daff' if primary else '#4c5d88',activeforeground='#151b30' if primary else FG,disabledforeground='#8190ae',cursor='hand2',highlightthickness=0)
def layout_scale(widget):
    return max(1.0,float(widget.tk.call('tk','scaling'))/(96/72))

def layout_px(widget,value):
    return round(value*layout_scale(widget))

def size_window(window,width,height,min_width,min_height):
    # Tk geometry uses physical pixels in per-monitor aware mode.
    # Scale the layout along with the point-sized fonts, bounded to the screen.
    maximum=(max(1,window.winfo_screenwidth()-layout_px(window,70)),
             max(1,window.winfo_screenheight()-layout_px(window,115)))
    def fit(w,h):
        return tuple(min(bound,layout_px(window,n)) for bound,n in zip(maximum,(w,h)))
    w,h=fit(width,height)
    window.geometry(f'{w}x{h}')
    window.minsize(*fit(min_width,min_height))

def table(parent,columns):
    box=tk.Frame(parent,bg=CARD);box.pack(fill='both',expand=True)
    tree=ttk.Treeview(box,columns=tuple(str(i) for i in range(len(columns))),show='headings',selectmode='browse',style='Receipt.Treeview',height=9)
    scale=layout_scale(parent)
    header=tkfont.Font(root=parent,font=HEADING_FONT)
    cell=tkfont.Font(root=parent,font=TABLE_FONT)
    for i,(name,width,stretch,sample) in enumerate(columns):
        minimum=max(header.measure(name),cell.measure(sample))+18
        tree.heading(str(i),text=name);tree.column(str(i),width=max(minimum,round(width*scale)),minwidth=minimum,stretch=stretch,anchor='w')
    vs=ttk.Scrollbar(box,orient='vertical',command=tree.yview)
    hs=ttk.Scrollbar(box,orient='horizontal',command=tree.xview)
    tree.configure(yscrollcommand=vs.set,xscrollcommand=hs.set)
    box.columnconfigure(0,weight=1);box.rowconfigure(0,weight=1)
    tree.grid(row=0,column=0,sticky='nsew');vs.grid(row=0,column=1,sticky='ns');hs.grid(row=1,column=0,sticky='ew')
    return tree
class Window:
    def __init__(self,root):
        self.root=root;self.monitor=Monitor();self.work=queue.Queue();self.busy=False;self.result=None
        self.data=self.monitor.state();self.sig=None;self.bounds=None;self.drag=None;self.chart_model=None;self.index={};self.selected=None
        self.folder=tk.StringVar();self.query=tk.StringVar();self.trace_enabled=tk.BooleanVar(value=False);self.exit_after=False;self.status=tk.StringVar(value='待機');self.cover=tk.StringVar(value='等待開始')
        self.message=tk.StringVar(value='選取一個本機資料夾才會開始監看。')
        root.title(NATIVE_TITLE);size_window(root,1320,850,1040,720);root.configure(bg=BG)
        root.protocol('WM_DELETE_WINDOW',self.close)
        icon=ASSETS/'receipt.ico'
        if icon.is_file():root.iconbitmap(default=str(icon))
        try:
            hwnd=ctypes.windll.user32.GetParent(root.winfo_id())
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd,20,ctypes.byref(ctypes.c_int(1)),4)
        except OSError:pass
        style=ttk.Style(root);style.theme_use('clam')
        style.configure('Receipt.Treeview',background=CARD,fieldbackground=CARD,foreground=FG,borderwidth=0,font=TABLE_FONT,rowheight=tkfont.Font(root=root,font=TABLE_FONT).metrics('linespace')+12)
        style.configure('Receipt.Treeview.Heading',background=NAV,foreground=MUT,font=HEADING_FONT,relief='flat',padding=(7,7))
        style.map('Receipt.Treeview',background=[('selected',ANCHOR)],foreground=[('selected',FG)])
        top=tk.Frame(root,bg=NAV,padx=15,pady=9);top.pack(fill='x')
        label(top,'≋   Agent 工作收據',BLUE,NAV,SECTION_FONT).pack(side='left')
        label(top,'獨立視窗測試版 · 本機紀錄',MUT,NAV).pack(side='right')
        base=tk.Frame(root,bg=BG);base.pack(fill='both',expand=True)
        nav=tk.Frame(base,bg=NAV,width=layout_px(root,162),padx=12,pady=14);nav.pack(side='left',fill='y');nav.pack_propagate(False)
        button(nav,'即時監看',self.show_main).pack(fill='x',pady=4)
        button(nav,'本機收據',self.history).pack(fill='x',pady=4)
        button(nav,'背景監看',self.background).pack(fill='x',pady=4)
        label(nav,'僅本機\n不會上傳',MUT,NAV,justify='left').pack(side='bottom',anchor='w',pady=9)
        main=tk.Frame(base,bg=BG,padx=20,pady=13);main.pack(side='left',fill='both',expand=True);self.main=main
        row=tk.Frame(main,bg=BG);row.pack(fill='x')
        label(row,'任務收據',FG,BG,('Microsoft JhengHei UI',22,'bold')).pack(side='left')
        label(row,color=GOOD,bg=BG,textvariable=self.status).pack(side='left',padx=13)
        form=tk.Frame(main,bg=BG);form.pack(fill='x',pady=(8,3))
        self.path=tk.Entry(form,textvariable=self.folder,font=FONT,bg=CARD,fg=FG,insertbackground=FG,relief='flat',highlightthickness=1,highlightbackground=LINE,highlightcolor=BLUE)
        self.path.pack(side='left',fill='x',expand=True,ipady=6)
        self.browse=button(form,'選資料夾',self.pick);self.browse.pack(side='left',padx=7)
        self.start=button(form,'開始監看',self.begin,True);self.start.pack(side='left')
        self.stop=button(form,'結束並產出收據',self.end);self.stop.pack(side='left',padx=(7,0))
        trace_row=tk.Frame(main,bg=BG);trace_row.pack(fill='x',pady=(1,2))
        self.trace_toggle=tk.Checkbutton(trace_row,text='追蹤寫入程式（需 Windows 授權，最多 10 分鐘）',
            variable=self.trace_enabled,bg=BG,fg=FG,activebackground=BG,activeforeground=FG,
            selectcolor=CARD,disabledforeground=MUT,font=FONT,highlightthickness=0)
        if LIVE_WRITER_AVAILABLE:
            self.trace_toggle.pack(side='left')
            label(trace_row,'錄製結束後核對，不用猜寫入者。',MUT,BG).pack(side='left',padx=10)
        else:
            label(trace_row,'一般權限版｜記錄檔案變動，不辨認寫入者。',MUT,BG).pack(side='left')
        label(main,color=MUT,bg=BG,textvariable=self.message,wraplength=layout_px(root,975)).pack(fill='x',pady=(2,7))
        stats=tk.Frame(main,bg=LINE);stats.pack(fill='x')
        self.values=[]
        for i,(title,hint) in enumerate([
             ('檔案淨變化','快照邏輯大小，不是磁碟配置量'),
             ('暫存最大觀測值','由本輪採樣判定'),
             ('檔案通知','可能有重複通知或遺漏'),
             ('寫入證據','獨立證據列，不替目錄通知填程式')]):
            stats.columnconfigure(i,weight=1,uniform='stats')
            f=tk.Frame(stats,bg=CARD,padx=10,pady=7);f.grid(row=0,column=i,padx=1,pady=1,sticky='nsew')
            label(f,title,MUT).pack(fill='x');val=label(f,'—',BLUE if i==0 else WARN if i==3 else FG,CARD,('Microsoft JhengHei UI',16,'bold'));val.pack(fill='x');self.values.append(val)
            label(f,hint,MUT,CARD,FONT,wraplength=layout_px(root,175)).pack(fill='x')
        lens=tk.Frame(main,bg=CARD,padx=11,pady=7);lens.pack(fill='x',pady=10)
        tools=tk.Frame(lens,bg=CARD);tools.pack(fill='x')
        label(tools,'空間時間軸',FG,CARD,SECTION_FONT).pack(side='left')
        label(tools,'拖曳可篩選事件',MUT).pack(side='left',padx=9)
        button(tools,'完整時段',lambda:self.set_range(None)).pack(side='right')
        self.recent=button(tools,'最近 5 秒',self.last);self.recent.pack(side='right',padx=6)
        self.canvas=tk.Canvas(lens,height=105,bg=CARD,highlightthickness=0,cursor='crosshair');self.canvas.pack(fill='x')
        self.canvas.bind('<Configure>',lambda e:self.draw_chart())
        self.canvas.bind('<ButtonPress-1>',self.down);self.canvas.bind('<B1-Motion>',self.move);self.canvas.bind('<ButtonRelease-1>',self.up)
        self.times=label(lens,'等待快照',MUT,CARD,FONT);self.times.pack(fill='x')
        foot=tk.Frame(main,bg=BG);foot.pack(side='bottom',fill='x',pady=(7,0))
        label(foot,color=MUT,bg=BG,textvariable=self.cover,wraplength=layout_px(root,470)).pack(side='left')
        self.view_report=button(foot,'在視窗內查看收據',self.latest);self.view_report.pack(side='right')
        area=tk.Frame(main,bg=BG);area.pack(fill='both',expand=True)
        left=tk.Frame(area,bg=CARD,padx=10,pady=8);left.pack(side='left',fill='both',expand=True)
        title=tk.Frame(left,bg=CARD);title.pack(fill='x')
        self.num=label(title,'檔案變動',FG,CARD,SECTION_FONT);self.num.pack(side='left')
        query=tk.Entry(title,textvariable=self.query,width=18,bg=NAV,fg=FG,insertbackground=FG,font=FONT,relief='flat',highlightthickness=1,highlightbackground=LINE)
        query.pack(side='right',ipady=4);label(title,'搜尋',MUT).pack(side='right',padx=6)
        self.tree=table(left,[('時間',90,False,'23:59:59'),('操作',112,False,'寫入（ETW）'),('檔案',220,True,'catalog-live.bin'),('寫入程式',225,False,'powershell.exe · PID 1234567')])
        self.tree.bind('<<TreeviewSelect>>',lambda e:self.proof());self.query.trace_add('write',lambda *args:self.draw_rows())
        right=tk.Frame(area,bg=CARD,width=layout_px(root,272),padx=10,pady=8);right.pack(side='left',fill='y',padx=(9,0));right.pack_propagate(False)
        label(right,'事件證據',FG,CARD,SECTION_FONT).pack(fill='x')
        self.detail=label(right,'選擇左側事件查看證據。',MUT,CARD,wraplength=layout_px(root,246),justify='left')
        self.detail.pack(fill='x',pady=10)
        self.refresh();root.after(280,self.tick)
    def pick(self):
        p=filedialog.askdirectory(parent=self.root,title='選擇要監看的本機資料夾')
        if p:self.folder.set(p)
    def show_main(self):self.path.focus_set()
    def background(self):messagebox.showinfo('背景監看','整機監看仍在規劃，這個版本不會掃描整台電腦，也不會自動常駐。',parent=self.root)
    def blocked(self):return self.busy or self.data['status'] in ('recording','starting','finishing')
    def close(self):
        if self.busy:
            return
        if self.data['status']=='recording':
            if messagebox.askyesno('結束監看並離開','先停止監看、儲存這輪收據，再關閉程式？',parent=self.root):
                self.exit_after=True;self.end()
            return
        self.root.destroy()
    def job(self,fn,*args):
        if self.busy:return
        self.busy=True;self.refresh()
        def run():
            try:fn(*args);self.work.put(None)
            except Exception as e:self.work.put(str(e))
        threading.Thread(target=run,daemon=True).start()
    def begin(self):
        self.bounds=None;self.selected=None;self.query.set('');self.job(self.monitor.start,self.folder.get().strip(),self.trace_enabled.get())
    def end(self):self.job(self.monitor.finish)
    def tick(self):
        try:
            err=self.work.get_nowait();self.busy=False
            if err:self.result=err
            else:self.result=None
        except queue.Empty:pass
        try:
            fresh=self.monitor.state()
            sig=(fresh['revision'],fresh['total'],fresh['gaps'],fresh['capped'],fresh['skips'],fresh['problem'],fresh['samples'][-1]['at'] if fresh['samples'] else '',self.busy,self.result)
            self.data=fresh
            if self.exit_after and not self.busy:
                self.exit_after=False
                if fresh['status']=='complete':
                    self.root.destroy();return
            if sig!=self.sig:self.sig=sig;self.refresh()
        except Exception as e:self.message.set(str(e))
        self.root.after(560 if self.blocked() else 1250,self.tick)
    def refresh(self):
        d=self.data;state=d['status'];active=self.blocked()
        self.status.set(STATES.get(state,state));self.message.set(self.result or d['error'] or d['problem'] or d['scope'] or '選取一個本機資料夾才會開始監看。')
        trace=d.get('trace') or {}
        if trace.get('error'):
            self.message.set('程式追蹤未能驗證：'+trace['error']+' 一般監看紀錄仍可使用。')
        self.trace_toggle.config(state='disabled' if active else 'normal')
        self.path.config(state='disabled' if active else 'normal')
        self.start.config(state='disabled' if active else 'normal')
        self.browse.config(state='disabled' if active else 'normal')
        self.stop.config(state='normal' if state=='recording' and not self.busy else 'disabled')
        self.view_report.config(state='normal' if d['report'] else 'disabled')
        n=d['net'] if state=='complete' else d['samples'][-1]['delta'] if d['samples'] else None
        for w,v in zip(self.values,(amount(n,True),amount(d['largest_temp']) if state=='complete' else '結束後統計',str(d['notification_count']) if d['scope'] else '—',
                            ('未確認' if trace.get('error') else
                             f"{trace['verified_events']} 筆" if trace.get('verified_events') is not None else
                             '結束後核對' if trace else '不支援' if not LIVE_WRITER_AVAILABLE else '未啟用'))):w.config(text=v)
        self.cover.set((('通知或快照紀錄不完整  ｜  ' if (d['gaps'] or d['capped'] or d['skips'] or d['problem']) else '')+'Windows 通知缺口 '+str(d['gaps'])+'  ｜  超量捨棄 '+str(d['capped'])+'  ｜  快照略過 '+str(d['skips'])) if d['scope'] else '等待開始 · 不會自動監看')
        self.draw_chart();self.draw_rows()
    def set_range(self,limits):
        self.bounds=limits;self.draw_chart();self.draw_rows()
    def last(self):
        if self.chart_model:
            a,b,*_=self.chart_model;self.set_range((max(a,b-5),b))
    def cx(self,t):
        a,b,w,_=self.chart_model;return 8+(t-a)/(b-a)*w
    def when(self,x):
        a,b,w,_=self.chart_model;return a+max(0,min(1,(x-8)/w))*(b-a)
    def down(self,e):
        if self.chart_model:self.drag=self.when(e.x)
    def move(self,e):
        if self.drag is not None and self.chart_model:self.shade((self.drag,self.when(e.x)))
    def up(self,e):
        if self.drag is not None and self.chart_model:
            z=self.when(e.x);a=self.drag;self.drag=None;self.set_range((a-.5,z+.5) if a==z else tuple(sorted((a,z))))
    def shade(self,b):
        c=self.canvas;c.delete('brush')
        if b and self.chart_model:
            first,last,w,h=self.chart_model;l=max(first,min(b));r=min(last,max(b))
            if r>=l:c.create_rectangle(self.cx(l),8,max(self.cx(l)+2,self.cx(r)),h-17,fill=ANCHOR,outline=BLUE,stipple='gray50',tags='brush')
    def draw_chart(self):
        c=self.canvas;c.delete('all');data=self.data
        points=[(moment(s['at']),s['delta']) for s in data['samples']]
        times=[t for t,n in points]+[moment(e['at']) for e in data['events']]
        if not times:
            self.chart_model=None;self.times.config(text='等待快照')
            c.create_text(10,39,text='尚無資料',anchor='w',fill=MUT,font=FONT);return
        first=min(times);last=max(first+1,max(times));w=max(80,c.winfo_width()-114);h=max(100,c.winfo_height())
        self.chart_model=(first,last,w,h)
        low=min([0]+[n for t,n in points]);high=max([0]+[n for t,n in points])
        def yy(n):return (h-23)-(n-low)*(h-39)/max(1,high-low)
        for n in dict.fromkeys((low,0,high)):
            y=yy(n);c.create_line(8,y,w+8,y,fill=LINE);c.create_text(w+14,y,text=amount(n,True),anchor='w',fill=MUT,font=CHART_FONT)
        for t,n in points:
            x=self.cx(t);y=yy(n);c.create_oval(x-3,y-3,x+3,y+3,fill=BLUE,outline='')
        self.shade(self.bounds)
        c.create_text(8,h-6,text=ts(first),anchor='w',fill=MUT,font=CHART_FONT)
        c.create_text(w+8,h-6,text=ts(last),anchor='e',fill=MUT,font=CHART_FONT)
        description='完整時段' if not self.bounds else '篩選 '+ts(self.bounds[0])+' 至 '+ts(self.bounds[1])
        self.times.config(text=description+'　｜　圓點為實際快照，不猜測中間數值')
    def draw_rows(self):
        q=self.query.get().strip().casefold()
        items=[e for e in reversed(self.data.get('events',[])) if (not self.bounds or self.bounds[0]<=moment(e['at'])<=self.bounds[1]) and q in (e['kind']+' '+e['path']+' '+(e['program'] or '')).casefold()]
        self.tree.delete(*self.tree.get_children());self.index={}
        total=self.data.get('total',0)
        self.num.config(text=f'事件與證據　{len(items)} / {total} 筆'+(' · 僅列最近 500 筆' if total>500 else ''))
        for e in items:
            i=self.tree.insert('','end',values=(ts(moment(e['at'])),e['kind'],e['path'],e['program'] or '來源不明'))
            self.index[i]=e
            if self.selected==e:self.tree.selection_set(i)
        if self.selected not in items:self.selected=None;self.proof()
    def proof(self):
        picked=self.tree.selection()
        if picked and picked[0] in self.index:self.selected=self.index[picked[0]]
        e=self.selected
        if not e:self.detail.config(text='選擇左側事件查看證據。');return
        retained=next((r for r in self.data.get('landed',[]) if r['path']==e['path']),None)
        p=str(self.data['scope'])+'\\'+e['path']
        self.detail.config(text=f"{e['kind']}　{ts(moment(e['at']))}\n\n{p}\n\n證據：{e['proof']}\n寫入程式：{e['program'] or '來源不明'}\n\n整輪檔案前後變化（不歸因到這一筆）：{amount(retained['delta'],True) if retained else '此通知沒有附大小差'}")
    def latest(self):
        if self.monitor.final_path:return self.report(self.monitor.final_path.parent)
    def report(self,folder):
        meta=json.loads((folder/'summary.json').read_text(encoding='utf8'))
        w=tk.Toplevel(self.root,bg=BG);w.title('本機收據｜Agent 工作收據');size_window(w,1040,640,720,400)
        p=tk.Frame(w,bg=CARD,padx=15,pady=12);p.pack(fill='both',expand=True,padx=12,pady=12)
        label(p,'本次收據',FG,CARD,('Microsoft JhengHei UI',17,'bold')).pack(fill='x')
        label(p,meta['scope'],MUT,wraplength=layout_px(w,850)).pack(fill='x')
        tr=meta.get('writer_trace') or {}
        detail=tr.get('status','未啟用程式追蹤')
        if tr.get('enabled'):
            if tr.get('error'):detail+='｜寫入證據未確認｜'+tr['error']
            elif tr.get('verified_events') is not None:detail+=f"｜寫入證據 {tr['verified_events']} 筆"
            else:detail+='｜寫入證據未確認'
            c=tr.get('coverage') or {}
            if c.get('started_utc') and c.get('stopped_utc'):
                detail+='｜'+ts(moment(c['started_utc']))+'–'+ts(moment(c['stopped_utc']))+'（本機時間）'
        label(p,'淨變化 '+amount(meta.get('net_bytes'),True)+'　｜　通知 '+str(meta.get('event_count','—'))+' 筆　｜　最近 500 筆',BLUE,wraplength=layout_px(w,850)).pack(fill='x',pady=(9,3))
        folder_coverage=meta.get('folders') or [meta]
        if any(x.get('event_gaps') or x.get('event_cap_dropped') or x.get('snapshot_skips') or x.get('errors') for x in folder_coverage):
            label(p,'通知或快照紀錄不完整；期末對帳無法補回中途事件。',WARN,wraplength=layout_px(w,850)).pack(fill='x')
        label(p,detail,WARN,wraplength=layout_px(w,850)).pack(fill='x',pady=(0,8))
        tree=table(p,[('時間',95,False,'23:59:59'),('事件',125,False,'寫入（ETW）'),('檔案',265,True,'catalog-live.bin'),('證據／備註',360,True,'powershell.exe · PID 1234567')])
        with (folder/'timeline.csv').open(encoding='utf-8-sig',newline='') as f:
            reader=csv.reader(f);next(reader,None)
            for at,_root,kind,fn,info in deque(reader,maxlen=500):tree.insert('','end',values=(ts(moment(at)),kind,fn,info or 'Windows 目錄通知｜來源不明'))
        button(p,'在檔案總管開啟完整輸出',lambda:os.startfile(str(folder))).pack(anchor='e',pady=(10,0))
        return w,tree
    def history(self):
        w=tk.Toplevel(self.root,bg=BG);w.title('歷史收據｜Agent 工作收據');size_window(w,950,520,620,370)
        p=tk.Frame(w,bg=CARD,padx=14,pady=11);p.pack(fill='both',expand=True,padx=12,pady=12)
        label(p,'這個可攜版的本機收據',FG,CARD,('Microsoft JhengHei UI',16,'bold')).pack(fill='x',pady=(0,8))
        tree=table(p,[('開始時間',195,False,'2026-12-16 23:59:59'),('範圍',430,True,'E:\\Receipt-Test'),('淨變化',120,False,'+100.00 GiB')])
        rows={}
        if receipt.REPORTS.exists():
            for f in sorted(receipt.REPORTS.glob('*/summary.json'),reverse=True)[:250]:
                if f.is_symlink():continue
                try:
                    m=json.loads(f.read_text(encoding='utf8'));key=tree.insert('','end',values=(m['start'][:19].replace('T',' '),m['scope'],amount(m.get('net_bytes'),True)));rows[key]=f.parent
                except (OSError,ValueError,TypeError,KeyError):continue
        def open_selected():
            selected=tree.selection()
            if selected and selected[0] in rows:self.report(rows[selected[0]])
        tree.bind('<Double-1>',lambda e:open_selected());button(p,'在視窗內開啟',open_selected).pack(anchor='e',pady=(9,0))

def trial(ui,dest,png=None):
    from tkinter import TclError
    path=Path(tempfile.mkdtemp(prefix='receipt-native-fixture-'))
    state={'step':0,'since':time.monotonic()}
    def check():
      try:
        if time.monotonic()-state['since']>32:raise TimeoutError(str(state['step']))
        s=state['step']
        if s==0:
            assert ui.root.wm_title()==NATIVE_TITLE and ui.root.winfo_ismapped() and ui.root.winfo_viewable()
            hwnd=ctypes.windll.user32.GetParent(ui.root.winfo_id());assert hwnd and ctypes.windll.user32.IsWindowVisible(hwnd)
            ui.folder.set(str(path));ui.start.invoke();state.update(step=1)
        elif s==1 and ui.data['status']=='recording':
            (path/'early-note.txt').write_bytes(b'12345');state.update(step=2,wrote=time.monotonic())
        elif s==2 and time.monotonic()-state['wrote']>5.5:
            (path/'catalog-live.bin').write_bytes(b'A'*(256*1024));state.update(step=3)
        elif s==3 and any(e['path']=='catalog-live.bin' for e in ui.data['events']):
            ui.recent.invoke()
            assert all(x['path']!='early-note.txt' for x in ui.index.values())
            lead=next(k for k,v in ui.index.items() if v['path']=='catalog-live.bin')
            ui.tree.selection_set(lead);ui.tree.event_generate('<<TreeviewSelect>>');ui.root.update_idletasks()
            assert '來源不明' in ui.detail.cget('text')
            ui.stop.invoke();state.update(step=4)
        elif s==4 and ui.data['report'] and ui.data['status']=='complete':
            assert ui.data['net']==262149 and ui.data['total']>=2
            assert any(x['path']=='catalog-live.bin' and x['delta']==262144 for x in ui.data['landed'])
            if png:
                try:
                    from PIL import ImageGrab
                    ui.root.lift();ui.root.update();hwnd=ctypes.windll.user32.GetParent(ui.root.winfo_id())
                    ImageGrab.grab(window=hwnd).save(png)
                except Exception as e:state['screenshot_error']=str(e)
            w,t=ui.latest()
            w.update_idletasks()
            assert w.winfo_viewable() and len(t.get_children())==ui.data['total']
            assert ui.monitor.final_path.is_file() and (ui.monitor.final_path.parent/'timeline.csv').is_file()
            admin=bool(ctypes.windll.shell32.IsUserAnAdmin())
            dest.write_text(json.dumps({'ok':True,'window':NATIVE_TITLE,'no_browser_path':True,'non_admin':not admin,
                'frozen':bool(getattr(__import__('sys'),'frozen',False)), 'native_report':True,'net_bytes':ui.data['net'],
                'notifications':ui.data['total'],'samples':len(ui.data['samples']),'screenshot_error':state.get('screenshot_error')},ensure_ascii=False),encoding='utf8')
            w.destroy();ui.root.destroy();return
        ui.root.after(120,check)
      except Exception:
        dest.write_text(json.dumps({'ok':False,'error':traceback.format_exc()},ensure_ascii=False),encoding='utf8')
        ui.root.destroy()
    ui.root.after(350,check)
def exit_trial(ui,dest,watch):
    prev=messagebox.askyesno
    messagebox.askyesno=lambda *a,**kw:True
    state={'deadline':time.monotonic()+22,'step':0,'mark':None}
    def step():
        try:
            assert time.monotonic()<state['deadline'],state
            if state['step']==0:
                ui.folder.set(str(watch));ui.start.invoke();state['step']=1
            elif state['step']==1 and ui.data['status']=='recording':
                (watch/'clean-exit-marker.txt').write_bytes(b'record on exit');state['step']=2
            elif state['step']==2 and any(e['path']=='clean-exit-marker.txt' for e in ui.data['events']):
                state['step']=3
                ui.close()
                assert ui.exit_after
            ui.root.after(100,step)
        except Exception:
            dest.write_text(json.dumps({'ok':False,'error':traceback.format_exc()}),encoding='utf8')
            messagebox.askyesno=prev;ui.root.destroy()
    ui.root.after(300,step)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--self-test',type=Path);parser.add_argument('--screenshot',type=Path)
    parser.add_argument('--self-test-exit',nargs=2,type=Path,metavar=('RESULT','EMPTY_FOLDER'))
    a=parser.parse_args()
    try:ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except AttributeError:pass
    root=tk.Tk()
    # Keep Windows DPI scaling; a fixed cap made text smaller on high-DPI displays.
    ui=Window(root)
    if a.self_test:trial(ui,a.self_test,a.screenshot)
    if a.self_test_exit:exit_trial(ui,*a.self_test_exit)
    root.mainloop()
    if a.self_test_exit:
        dest,_=a.self_test_exit
        if not dest.is_file():
            report=ui.monitor.final_path
            assert report and report.is_file()
            meta=json.loads((report.parent/'summary.json').read_text(encoding='utf8'))
            assert meta['net_bytes']==14 and meta['event_count']>=1 and not meta['writer_trace']['enabled']
            dest.write_text(json.dumps({'ok':True,'receipt':report.parent.name,'net_bytes':14,
                'frozen':bool(getattr(__import__('sys'),'frozen',False)),
                'non_admin':not bool(ctypes.windll.shell32.IsUserAnAdmin())}),encoding='utf8')
if __name__=='__main__':main()

