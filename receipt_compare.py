import csv, html, json, ntpath, os, uuid
from datetime import datetime
from pathlib import Path

def key(s):
    return ntpath.normcase(ntpath.normpath(s))

def read_csv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        yield from csv.reader(f)

def metadata(folder):
    meta=json.loads((folder/'summary.json').read_text(encoding='utf-8'))
    scopes={}
    for f in meta['folders']:
        k=key(f['scope'])
        if k in scopes or any(type(f[n]) is not int for n in ('before_bytes','after_bytes','net_bytes')) or f.get('snapshot_skips') or f.get('errors'):
            raise ValueError('快照不完整，不計算比對')
        if f['after_bytes']-f['before_bytes']!=f['net_bytes']:
            raise ValueError('快照淨增對帳失敗')
        scopes[k]=f
    if not scopes:
        raise ValueError('沒有監看範圍')
    return meta, scopes

def load(folder):
    meta, scopes=metadata(folder)
    multi=len(scopes)>1
    items={}
    classified={label:[] for label in CHANGE_LABELS}
    totals=dict.fromkeys(scopes,0)
    stream=read_csv(folder/('all-changes.csv' if multi else 'changes.csv'))
    header=next(stream)
    if header != ((['監看範圍'] if multi else [])+['變動','舊路徑','新路徑','原大小 bytes','結束大小 bytes','差額 bytes']):
        raise ValueError('不支援的收據格式')
    for r in stream:
        scope=key(r.pop(0)) if multi else next(iter(scopes))
        action,old,new,before,after,delta=r
        before,after,delta=map(int,(before,after,delta))
        if scope not in scopes or min(before,after)<0 or after-before!=delta:
            raise ValueError('檔案大小對帳失敗')
        totals[scope]+=delta
        label=change_label(action,old,new,before,delta)
        if label:
            classified[label].append((scopes[scope]['scope'],old,new,before,after,delta))

        if new and delta>0:
            k=(scope,key(new))
            if k in items:
                raise ValueError('路徑重複，不合併')
            items[k]=(new,delta,after)
    if any(totals[k]!=f['net_bytes'] for k,f in scopes.items()):
        raise ValueError('明細與總額不符')
    evidence={}
    if (folder/'writers.csv').exists():
        records=read_csv(folder/'writers.csv')
        next(records)
        for _,scope,path,pid,program,_,_ in records:
            k=(key(scope),key(path))
            if k in items and int(pid)>4 and program.strip() and program.casefold()!='system':
                evidence.setdefault(k,set()).add(program+'（PID '+pid+'）')
    for rows in classified.values():
        rows.sort(key=lambda row:(-abs(row[5]),-row[4],row[0].casefold(),row[2].casefold()))
    return meta,scopes,items,evidence,classified

CHANGE_LABELS=('新出現的路徑','既有路徑變大','可能改名／移動','其他未分類的正增量')

def change_label(action,old,new,before,delta):
    if action in ('可能更名／移動','更名／移動') and old and new:
        return CHANGE_LABELS[2]
    if action=='新增' and not old and new and before==0:
        return CHANGE_LABELS[0]
    if action=='修改／替換' and old and new and key(old)==key(new) and delta>0:
        return CHANGE_LABELS[1]
    if new and delta>0:
        return CHANGE_LABELS[3]
    return None

def compare(a,b):
    nets,groups,_=collect_comparison(a,b)
    return nets,groups

def collect_comparison(a,b):
    ma,sa=metadata(a); mb,sb=metadata(b)
    if sa.keys()!=sb.keys():
        raise ValueError('監看範圍不同，不能直接比較')
    if datetime.fromisoformat(ma['end'])>datetime.fromisoformat(mb['start']):
        raise ValueError('時間重疊或順序顛倒')
    _,_,ia,ea,_=load(a); _,_,ib,eb,classified=load(b)
    def row(k):
        return (sb[k[0]]['scope'],ia.get(k),ib.get(k),sorted(ea.get(k,())),sorted(eb.get(k,())))
    groups={name:[] for name in ('只在第二輪有正增量','兩輪都有正增量','只在第一輪有正增量')}
    for k in sorted(ia.keys()|ib.keys(),key=lambda k:(-max(ia.get(k,('',0))[1],ib.get(k,('',0))[1]),k)):
        group='兩輪都有正增量' if k in ia and k in ib else '只在第二輪有正增量' if k in ib else '只在第一輪有正增量'
        groups[group].append(row(k))
    nets=[sum(f['net_bytes'] for f in d.values()) for d in (sa,sb)]
    return nets,groups,classified

def size(n):
    return f'{n/1048576:+.2f} MiB' if abs(n)>=1048576 else f'{n:+,} B'


def temporary_evidence(folder):
    """Optional side evidence. A missing export is not zero observations."""
    try:
        meta,scopes=metadata(folder)
        stream=read_csv(folder/'temporaries.csv')
        if next(stream)!=['監看資料夾','相對路徑','建立時間','刪除時間','最高觀測 bytes（空白＝未量到）','大小取樣時間']:
            return None
        items=[]
        for scope,path,born,ended,amount,measured in stream:
            if key(scope) not in scopes or not path or not born or not ended:
                return None
            before,after=map(datetime.fromisoformat,(born,ended))
            if not before.tzinfo or not after.tzinfo or after<before:
                return None
            n=int(amount) if amount else None
            if n is not None:
                if n<0 or not measured or not before<=datetime.fromisoformat(measured)<=after:
                    return None
            items.append((scope,path,born,ended,n))
        count=meta.get('observed_temporary_count',len(items))
        measured_count=meta.get('observed_temporary_measured_count',sum(row[4] is not None for row in items))
        if count!=len(items) or measured_count!=sum(row[4] is not None for row in items):
            return None
        items.sort(key=lambda r:(r[4] is None,-(r[4] or 0),r[3],r[0],r[1]))
        gaps=any(scope.get('event_gaps') or scope.get('event_cap_dropped') for scope in scopes.values())
        return items,gaps
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error, StopIteration):
        return None

def render_temporaries(left,right):
    out=['<section aria-label="兩輪暫存證據"><h2>兩輪暫存證據</h2>',
         '<p>以下是記錄期間曾建立又刪除的檔案，不計入期末淨增。檔案大小是取樣時看到的最大值，不是精確峰值或總寫入量；也不能用來判定由誰建立。</p>',
         '<div class="rounds">']
    def esc(v):return html.escape(str(v))
    for title,data in (('第一輪',left),('第二輪',right)):
        out.append('<section><h3>'+title+'</h3>')
        if data is None:
            out.append('<p>暫存證據未提供或無法讀取，不代表沒有暫存檔。</p></section>')
            continue
        rows,gaps=data
        measured=sum(row[4] is not None for row in rows)
        out.append(f'<p>觀測到 {len(rows):,} 筆；量到大小 {measured:,} 筆，大小未量到 {len(rows)-measured:,} 筆。</p>')
        if gaps:
            out.append('<p>這輪有通知缺口或略過事件，清單可能不完整。</p>')
        if not rows:
            out.append('<p>沒有觀測到符合條件的暫存檔，不代表一定沒有。</p></section>')
            continue
        if len(rows)>150:
            out.append('<p>僅顯示前 150 筆；完整證據請開原始收據。</p>')
        out.append('<table><thead><tr><th>檔案／監看資料夾</th><th>最高觀測大小</th><th>建立 → 刪除</th></tr></thead><tbody>')
        for scope,path,born,ended,n in rows[:150]:
            amount='大小未量到' if n is None else f'{n/1048576:.2f} MiB' if n>=1048576 else f'{n:,} B'
            out.append(f'<tr><th>{esc(path)}<br><small>{esc(scope)}</small></th><td>{amount}</td>'
                       f'<td><time datetime="{esc(born)}">{esc(born[11:23])}</time> → '
                       f'<time datetime="{esc(ended)}">{esc(ended[11:23])}</time></td></tr>')
        out.append('</tbody></table></section>')
    out.append('</div></section>')
    return ''.join(out)


def render_classified(groups):
    if groups is None:
        return ''
    out=['<section aria-label="第二輪檔案變動"><h2>第二輪檔案變動</h2>',
         '<p>這是第二輪的起訖快照差異。「新出現」是指起點沒看到該路徑，不等於確認由程式新建；未配對的搬移也可能出現在這裡。既有路徑變大也可能是同名檔遭替換。</p>']
    for title,rows in groups.items():
        if not rows and title==CHANGE_LABELS[3]:
            continue
        out.append(f'<section><h3>{title} <small>（{len(rows):,} 筆）</small></h3>')
        if not rows:
            out.append('<p>沒有符合的快照紀錄。</p></section>')
            continue
        out.append('<table><thead><tr><th>檔案／監看資料夾</th><th>開始大小</th><th>結束大小</th><th>大小差額</th></tr></thead><tbody>')
        for scope,old,new,before,after,delta in rows[:50]:
            shown=(old+' → '+new) if title==CHANGE_LABELS[2] else new
            out.append(f'<tr><th>{html.escape(shown)}<br><small>{html.escape(scope)}</small></th>'
                       f'<td>{before:,} B</td><td>{after:,} B</td><td>{size(delta)}</td></tr>')
        out.append('</tbody></table>')
        if len(rows)>50:
            out.append('<p>只顯示前 50 筆，完整明細在第二輪原始收據。</p>')
        out.append('</section>')
    out.append('</section>')
    return ''.join(out)

def page(nets,groups,a_link,b_link,temporaries=(None,None),classified=None):
    def cell(item,seen):
        if not item:return '無正增量紀錄'
        return f'{size(item[1])}；期末 {item[2]:,} B<br>' + (html.escape('、'.join(seen)) if seen else '來源不明')
    out=['<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>兩份工作收據比對</title>',
         '<style>body{background:#15171c;color:#e8edf4;font:16px system-ui;margin:28px auto;padding:0 16px;max-width:880px}small,p{color:#b9c4d1} strong{color:#9dc5f6}table{width:100%;border-collapse:collapse}th,td{padding:10px;text-align:left;border-bottom:1px solid #424952;overflow-wrap:anywhere}.rounds{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}@media(max-width:720px){.rounds{grid-template-columns:1fr}}</style>',
         '<h1>兩份工作收據比對</h1>',
         f'<h2>第二輪較第一輪的淨增差額 <strong>{size(nets[1]-nets[0])}</strong></h2><p>第一輪淨增 {size(nets[0])}；第二輪淨增 {size(nets[1])}。這是監看範圍的邏輯大小，不等於磁碟實際用量。</p>',
         '<p>兩輪正增量對照只列各輪期末仍在、且該輪有增加大小的路徑。「無正增量紀錄」不代表檔案不存在或被刪除。具名證據只證明有觀測到寫入，不能把整筆增量歸給該程式。</p>']
    out.append(render_classified(classified))
    out.append(render_temporaries(*temporaries))
    out.append('<h2>兩輪正增量對照</h2>')
    for label,rows in groups.items():
        out.append('<h2>'+label+'</h2>')
        if not rows:
            out.append('<p>沒有符合的路徑。</p>'); continue
        if len(rows)>500:
            out.append('<p>此組只顯示按增量排序的前 500 筆；完整明細請查兩輪原始收據。</p>')
        out.append('<table><thead><tr><th>檔案</th><th>第一輪</th><th>第二輪</th></tr></thead><tbody>')
        for scope,a,b,ea,eb in rows[:500]:
            out.append(f'<tr><th>{html.escape((b or a)[0])}<br><small>{html.escape(scope)}</small></th><td>{cell(a,ea)}</td><td>{cell(b,eb)}</td></tr>')
        out.append('</tbody></table>')
    out.append(f'<p><a style="color:#9dc5f6" href="{html.escape(a_link, quote=True)}">第一輪原始收據</a> · <a style="color:#9dc5f6" href="{html.escape(b_link, quote=True)}">第二輪原始收據</a></p></html>')
    return '\n'.join(out)


def list_receipts(reports):
    choices=[]
    for folder in sorted(reports.iterdir(),reverse=True) if reports.is_dir() else ():
        if not (folder/'receipt.html').is_file() or not (folder/'summary.json').is_file():
            continue
        try:
            m,scopes=metadata(folder)
            start,end=[datetime.fromisoformat(m[k]) for k in ('start','end')]
            if not start.tzinfo or not end.tzinfo or end<start:
                raise ValueError('無效的收據時間')
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            choices.append((folder,None,None,None))
        else:
            choices.append((folder,start,end,frozenset(scopes)))
    # A random report suffix cannot order two recordings made in the same second.
    return sorted(choices,key=lambda item:(item[1].timestamp() if item[1] else float("-inf"),item[0].name),reverse=True)

def default_pair(choices):
    for j,(_,start,_,scope) in enumerate(choices):
        if scope is None:continue
        for i in range(j+1,len(choices)):
            _,_,end,other=choices[i]
            if scope==other and end<=start:
                return i,j
    return (1,0) if len(choices)>1 else None

def build(a,b,destination):
    nets,groups,classified=collect_comparison(a,b)
    destination.mkdir(exist_ok=True)
    output=destination/(datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]+'.html')
    from urllib.parse import quote
    links=[quote(Path(os.path.relpath(folder/'receipt.html',destination)).as_posix(),safe='/') for folder in (a,b)]
    with output.open('x',encoding='utf-8') as f:f.write(page(nets,groups,*links,temporaries=(temporary_evidence(a),temporary_evidence(b)),classified=classified))
    return output

def dialog(app,reports,destination,open_page):
    import tkinter as tk
    from tkinter import ttk
    choices=list_receipts(reports)
    dialog=tk.Toplevel(app)
    dialog.title('比對兩份收據')
    frame=ttk.Frame(dialog,padding=18);frame.grid(sticky='nsew')
    ttk.Label(frame,text='選擇同一監看範圍的兩份收據（先舊後新）').grid(sticky='w')
    a,b=[ttk.Combobox(frame,state='readonly',width=54,values=[p.name for p,*_ in choices]) for _ in range(2)]
    for label,widget in (('第一輪（較早）',a),('第二輪（較晚）',b)):
        ttk.Label(frame,text=label).grid(sticky='w',pady=(10,0));widget.grid(sticky='ew')
    note=tk.StringVar(master=dialog)
    def submit():
        i,j=a.current(),b.current()
        if min(i,j)<0:
            note.set('請先選兩份收據。');return
        if i==j:
            note.set('請選不同的兩份收據。');return
        try:
            result=build(choices[i][0],choices[j][0],destination)
        except (ValueError,KeyError,TypeError,AttributeError,OSError,csv.Error,StopIteration) as exc:
            note.set('無法比對：'+(str(exc) if isinstance(exc,ValueError) else '收據缺少有效的摘要或檔案明細。'))
            return
        if open_page(result.as_uri()):
            note.set('已開啟比對報告：'+result.name)
        else:
            note.set('比對報告已儲存：'+str(result))
    btn=ttk.Button(frame,text='產生並開啟比對',command=submit)
    btn.grid(sticky='w',pady=12)
    ttk.Label(frame,textvariable=note,wraplength=480).grid(sticky='w')
    selected=default_pair(choices)
    if selected is None:
        btn.configure(state='disabled')
        note.set('至少需要兩份已儲存的收據。')
    else:
        a.current(selected[0]);b.current(selected[1])
    dialog.transient(app)
    dialog.grab_set()
    a.focus_set()
    return dialog
