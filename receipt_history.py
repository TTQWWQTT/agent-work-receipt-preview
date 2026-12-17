"""Read-only catalog and history window for local desktop receipts."""
import csv
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from receipt_compare import build, key, size

@dataclass(frozen=True)
class Row:
    page: Path
    start: datetime | None
    end: datetime | None
    roots: tuple[str, ...]
    net: int | None
    version: str
    quality: str
    comparable: bool

    @property
    def time_text(self):
        return self.start.astimezone().strftime('%Y-%m-%d %H:%M:%S') if self.start else self.page.parent.name

def timestamp(value):
    try:
        t=datetime.fromisoformat(value)
        return t if t.tzinfo is not None else None
    except (ValueError,TypeError):
        return None

def row(page):
    try:
        with page.with_name('summary.json').open(encoding='utf-8') as f:m=json.load(f)
        if not isinstance(m,dict):raise ValueError('Report object required')
    except (OSError,ValueError):
        return Row(page,None,None,(),None,'','摘要無法讀取',False)
    start,end=timestamp(m.get('start')),timestamp(m.get('end'))
    version=m.get('version') if isinstance(m.get('version'),str) else ''
    folders=m.get('folders')
    if not folders or not isinstance(folders,list):
        scope=m.get('scope')
        roots=(scope,) if isinstance(scope,str) and scope else ()
        net=m.get('net_bytes')
        net=net if type(net) is int and not m.get('snapshot_skips') else None
        return Row(page,start,end,roots,net,version,'舊版摘要｜僅能開原始收據',False)
    roots=tuple(f['scope'] for f in folders if isinstance(f,dict) and isinstance(f.get('scope'),str) and f['scope'])
    net=None; complete=False
    if len(roots)==len(folders) and len({key(x) for x in roots})==len(roots):
        complete=all(all(type(f.get(k)) is int for k in ('net_bytes','before_bytes','after_bytes'))
                    and not f.get('errors') and not f.get('snapshot_skips')
                    and f['after_bytes']-f['before_bytes']==f['net_bytes'] for f in folders)
        if complete:net=sum(f['net_bytes'] for f in folders)
    sidecar='all-changes.csv' if len(folders)>1 else 'changes.csv'
    comparable=bool(complete and start and end and end>=start and page.with_name(sidecar).is_file())
    if not complete:quality='快照不完整'
    elif not comparable:quality='缺時間或檔案明細'
    elif any(f.get('event_gaps') or f.get('event_cap_dropped') for f in folders):quality='通知有缺口'
    else:quality='可比對'
    return Row(page,start,end,roots,net,version,quality,comparable)

def records(reports):
    found=[row(p) for p in reports.glob('*/receipt.html') if p.is_file()]
    return sorted(found,key=lambda it:(it.start.timestamp() if it.start else float('-inf'),it.page.parent.name),reverse=True)

def matching(rows,query):
    terms=query.casefold().split()
    if not terms:return rows
    def searchable(r):
        return ' '.join((r.time_text,r.page.parent.name,r.version,r.quality,*r.roots)).casefold()
    return [r for r in rows if all(term in searchable(r) for term in terms)]

def pair_problem(rows):
    if len(rows)!=2:return '請選兩份收據（可按住 Ctrl 多選）。'
    if not all(r.comparable for r in rows):
        return '有一份缺快照或檔案明細，仍可開原始收據。'
    a,b=sorted(rows,key=lambda r:r.start)
    if {key(x) for x in a.roots}!={key(x) for x in b.roots}:
        return '兩份監看範圍不同，不能直接比對。'
    if a.end>b.start:
        return '兩份的記錄時間重疊，不能直接比對。'
    return ''

def dialog(app,reports,destination,open_page):
    import tkinter as tk
    from tkinter import ttk
    win=tk.Toplevel(app)
    win.title('歷史收據')
    win.geometry('980x535')
    win.minsize(720,420)
    frame=ttk.Frame(win,padding=14);frame.pack(fill='both',expand=True)
    ttk.Label(frame,text='歷史收據',style='Title.TLabel').pack(anchor='w')
    bar=ttk.Frame(frame);bar.pack(fill='x',pady=(6,8))
    query=tk.StringVar(master=win)
    ttk.Label(bar,text='依日期、監看資料夾或狀態搜尋').pack(side='left',padx=(0,8))
    search=ttk.Entry(bar,textvariable=query);search.pack(side='left',fill='x',expand=True)
    tbody=ttk.Frame(frame);tbody.pack(fill='both',expand=True)
    columns=('time','path','net','quality','version')
    grid=ttk.Treeview(tbody,columns=columns,show='headings',selectmode='extended')
    for col,label,w in zip(columns,('開始時間','監看範圍','邏輯淨變動','證據狀態','版本'),(172,320,110,176,70)):
        grid.heading(col,text=label)
        grid.column(col,width=w,minwidth=60,stretch=col=='path')
    scroll=ttk.Scrollbar(tbody,orient='vertical',command=grid.yview)
    xscroll=ttk.Scrollbar(tbody,orient='horizontal',command=grid.xview)
    grid.configure(yscrollcommand=scroll.set,xscrollcommand=xscroll.set)
    tbody.columnconfigure(0,weight=1);tbody.rowconfigure(0,weight=1)
    grid.grid(row=0,column=0,sticky='nsew');scroll.grid(row=0,column=1,sticky='ns');xscroll.grid(row=1,column=0,sticky='ew')
    checks=tk.StringVar(master=win)
    detail=tk.StringVar(master=win)
    note=tk.StringVar(master=win)
    ttk.Label(frame,textvariable=checks,wraplength=690).pack(anchor='w',pady=(7,1))
    ttk.Label(frame,textvariable=detail,wraplength=690).pack(anchor='w')
    ttk.Label(frame,textvariable=note,wraplength=690).pack(anchor='w')
    actions=ttk.Frame(frame);actions.pack(anchor='w',pady=(8,0))
    rows={};catalog=[]
    def selected():return [rows[i] for i in grid.selection() if i in rows]
    def sync(*_):
        picks=selected()
        single.configure(state='normal' if len(picks)==1 else 'disabled')
        problem=pair_problem(picks) if len(picks)==2 else ''
        compare.configure(state='normal' if len(picks)==2 and not problem else 'disabled')
        checks.set(problem or (f'已選 {len(picks)} 份｜可按 Ctrl 多選兩份' if picks else '選一份開原始收據，或按 Ctrl 選兩份比對。'))
        detail.set('監看：'+'；'.join(picks[0].roots) if len(picks)==1 and picks[0].roots else '')
        note.set('')
    def repaint(*_):
        keep={r.page for r in selected()}
        grid.delete(*grid.get_children());rows.clear()
        chosen=matching(catalog,query.get())
        for index,r in enumerate(chosen):
            rowid=str(index);rows[rowid]=r
            scope=r.roots[0] if r.roots else '未取得'
            if len(r.roots)>1:scope+=f' ＋ {len(r.roots)-1} 個'
            grid.insert('','end',iid=rowid,values=(r.time_text,scope,size(r.net) if r.net is not None else '未取得',r.quality,r.version or '—'))
            if r.page in keep:grid.selection_add(rowid)
        sync()
        if not chosen:
            note.set('沒有符合的收據。' if catalog else '還沒有歷史收據。先在主畫面完成一次記錄。')
    def refresh():
        nonlocal catalog
        catalog=records(reports);repaint()
    def show(*_):
        picks=selected()
        if len(picks)!=1:return
        if not picks[0].page.is_file():
            note.set('原始收據不在原位置，請重新整理。');return
        try:ok=open_page(picks[0].page.as_uri())
        except OSError:ok=False
        note.set('已開啟原始收據。' if ok else '無法開啟瀏覽器：'+str(picks[0].page))
    def compare_selected():
        picks=selected()
        problem=pair_problem(picks)
        if problem:note.set(problem);return
        a,b=sorted(picks,key=lambda r:r.start)
        try:report=build(a.page.parent,b.page.parent,destination)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,csv.Error,StopIteration) as e:
            note.set('無法比對：'+(str(e) if isinstance(e,ValueError) else '收據缺少可讀明細。'));return
        try:ok=open_page(report.as_uri())
        except OSError:ok=False
        note.set('已開啟比對報告。' if ok else '已儲存比對報告：'+str(report))
    single=ttk.Button(actions,text='開啟原始收據',command=show);single.pack(side='left')
    compare=ttk.Button(actions,text='比對選取兩份',command=compare_selected);compare.pack(side='left',padx=8)
    ttk.Button(actions,text='重新整理',command=refresh).pack(side='left')
    grid.bind('<<TreeviewSelect>>',sync)
    grid.bind('<Double-1>',show)
    query.trace_add('write',repaint)
    refresh()
    win.transient(app);win.grab_set();search.focus_set()
    return win
