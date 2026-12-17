
import bisect, json, ntpath, time
from datetime import datetime, timezone
from pathlib import Path
from ctypes import wintypes as w

LIVE_WRITER_AVAILABLE=False

def case(p):return ntpath.normcase(ntpath.normpath(p))
def to_local(p,mapping):
    if not isinstance(p,str) or not p:return None
    if p[:4] in ('\\??\\','\\\\?\\'):p=p[4:]
    if len(p)>=3 and p[1:3]==':\\':return p
    for device,letter in mapping:
        if p.casefold().startswith(device.casefold()+'\\'):return letter+p[len(device):]
    return None

def scope_path(raw,roots,devices):
    p=to_local(raw,devices)
    if not p:return None
    if '..' in p.replace('/','\\').split('\\'):return None
    v=case(p)
    for root in roots:
        name=case(root)
        if v.startswith(name+'\\'):return root,p[len(root.rstrip('\\'))+1:]
    return None

def unix_100ns(stamp):
    try:return int(datetime.fromisoformat(stamp.replace('Z','+00:00')).timestamp()*10000000)+116444736000000000
    except (ValueError,AttributeError,OverflowError):return None
def num(v):
    try:return int(v,0) if isinstance(v,str) else int(v)
    except (ValueError,TypeError,OverflowError):return None
def ident(x):
    n=num(x)
    return n if n and n>0 else None

def process_name(pid,ticks,process_history,lifetimes=None):
    if pid==4:return 'System（原始寫入程式未證實）'
    if ticks is None:return ''
    snapshots={}
    for start,name in process_history.get(pid,[]):
        if start<=ticks:snapshots.setdefault(start,set()).add(name)
    lives=(lifetimes or {}).get(pid,{})
    starts=[t for t in lives if t<=ticks]
    if starts:
        start=max(starts)
        life=lives[start]
        if not life or (life[0] and ticks>=life[0]):return ''
        # A snapshot must not supersede stronger evidence of a lifetime.
        if life[1]:return life[1]
        names=snapshots.get(start,set())
    elif snapshots:
        names=snapshots[max(snapshots)]
    else:return ''
    return next(iter(names)) if len(names)==1 else ''

def identity_rows(rows):
    out={}
    for d in rows:
        if d.get('id')!=101:continue
        pid,start,end=ident(d.get('pid')),ident(d.get('start')),num(d.get('end'))
        name=d.get('name') or ''
        if not pid or not start:continue
        recorded=out.setdefault(pid,{})
        if end is None or end<0 or (end and end<start) or not isinstance(name,str) or len(name)>260 or ntpath.basename(name)!=name:
            recorded[start]=None;continue
        life=(end,name)
        if start in recorded and recorded[start]!=life:recorded[start]=None
        else:recorded[start]=life
    return out

def evidence(source, history, healthy=True, operations=None):
    """Input is a scoped, monotonically emitted stream of Windows ETW records.
       ETW needs matching create, write, issuing thread, and a successful completion."""
    handles={};pending={};late_renames={};result=[];omissions=0
    if not healthy:return [],0
    rows=list(source);lifetimes=identity_rows(rows)
    def remember(kind,irp,row):
        nonlocal omissions
        if not irp:return
        if len(pending)>=5000 and irp not in pending:
            pending.pop(next(iter(pending)));omissions+=1
        pending[irp]=(kind,row)
    def invalidate_path(location):
        for key,v in list(handles.items()):
            if v==location:handles.pop(key,None)
    def metadata(kind,row):
        if operations is None:return
        stamp,root,path,new_root,new_path,pid=row
        if len(operations)>=50000:return
        operations.append((stamp,kind,root,path,new_root,new_path,pid,
                           process_name(pid,unix_100ns(stamp),history,lifetimes)))
    for d in rows:
        event=num(d.get('id'))
        if event not in (12,14,16,18,19,24,26,27):continue
        obj=ident(d.get('object'));irp=ident(d.get('irp'))
        if event in (12,14,16,18,19):
            pending.pop(irp,None)
            late_renames.pop(irp,None)
        if event in (12,14) and obj is not None:
            # Short-lived file objects cannot carry pending rename evidence into a reuse.
            for k in [k for k,v in late_renames.items() if v[0]==obj]:
                late_renames.pop(k,None)
        if event==12:
            if obj is not None:handles.pop(obj,None)
            if obj is not None and d.get('scope') and d.get('path'):
                remember('open',irp,(obj,d['scope'],d['path']))
        elif event==14:
            if obj is not None:handles.pop(obj,None)
        elif event==16:
            pid=ident(d.get('pid'));tid=ident(d.get('tid'));iss=ident(d.get('issue'))
            path=handles.get(obj)
            if path and pid and tid and tid==iss and (num(d.get('size')) or 0)>0 and d.get('time'):
                remember('write',irp,(path,pid,d['time'],num(d.get('size'))))
        elif event in (18,19,26,27):
            pid=ident(d.get('pid'));tid=ident(d.get('tid'));issue=ident(d.get('issue'))
            previous=late_renames.get(irp) if event==27 else None
            location=handles.get(obj) or (previous[3:5] if previous and previous[0]==obj else None)
            stamp=d.get('time');cls=num(d.get('class'))
            if not (location and irp and pid and pid!=4 and tid and tid==issue and stamp):
                pending.pop(irp,None);late_renames.pop(irp,None)
                continue
            root,name=location
            dest=(d.get('scope'),d.get('path'))
            if event in (19,27) and cls in (10,65):
                # A rename is only shown with both selected paths, not a guess
                # from a closely timed pair of directory notifications.
                if event==27 and all(dest) and dest!=(root,name):
                    prior=late_renames.pop(irp,None)
                    if prior and prior[:3]==(obj,pid,tid) and prior[3:5]==(root,name):
                        delta=(unix_100ns(stamp) or 0)-(unix_100ns(prior[5]) or 0)
                        if 0<=delta<=20_000_000:
                            invalidate_path((root,name))
                            handles[obj]=dest
                            metadata('改名／移動',(prior[5],root,name,*dest,pid))
                            continue
                    remember('rename',irp,(obj,pid,tid,root,name,stamp,*dest))
                elif event==19:
                    remember('rename',irp,(obj,pid,tid,root,name,stamp,'',''))
                else:
                    pending.pop(irp,None);late_renames.pop(irp,None)
                    handles.pop(obj,None)
            elif (event==26 and cls in (13,64) and dest==(root,name)) or (event==18 and cls==13 and num(d.get('extra'))==1):
                remember('delete',irp,(obj,pid,tid,root,name,stamp,'',''))
            else:
                pending.pop(irp,None);late_renames.pop(irp,None)
        elif event==24 and irp in pending:
            kind,row=pending.pop(irp)
            if num(d.get('status'))!=0:continue
            if kind=='open':
                obj,root,name=row
                if len(handles)<60000:handles[obj]=(root,name)
                else:omissions+=1
            elif kind in ('rename','delete'):
                obj,pid,tid,root,name,stamp,new_root,new_path=row
                if handles.get(obj)!=(root,name):continue
                if kind=='rename':
                    invalidate_path((root,name))
                    if new_root and new_path:
                        handles[obj]=(new_root,new_path)
                        metadata('改名／移動',(stamp,root,name,new_root,new_path,pid))
                    elif len(late_renames)<5000:
                        late_renames[irp]=row
                    else:
                        omissions+=1
                else:
                    invalidate_path((root,name))
                    metadata('刪除請求成功',(stamp,root,name,'','',pid))
            else:
                (root,name),pid,stamp,size=row
                if len(result)>=50000:omissions+=1;continue
                who=process_name(pid,unix_100ns(stamp),history,lifetimes)
                result.append((stamp,root,name,pid,who,'Windows ETW：寫入要求及成功完成',size))
    return result,omissions

class WriterTrace:
    def __init__(self,roots, proc_inventory, creation_time, open_process, close_handle):
        self.roots=[str(r).rstrip('\\') for r in roots]; self.error=None;self.history={};self.data=[];self.operations=[];self.metadata_events={};self.trace_file_bytes=None;self.coverage={}
        self.directory=None;self.helper_launched=False;self.status='未啟動';self.notes=[];self.proc_inventory=proc_inventory
        self.creation_time=creation_time;self.open_process=open_process;self.close_handle=close_handle
    def read_status(self,name):
        if not self.directory:return None
        try:return json.loads((self.directory/name).read_text(encoding='utf-8-sig'))
        except PermissionError:
            self.status='追蹤結果無法讀取'
            self.error='一般權限的主程式讀不到 Windows 追蹤狀態。'
            return None
        except (OSError,ValueError):return None
    def scan(self):
        if not self.directory:return
        result=self.proc_inventory()
        if len(self.history)>=16000:return
        for pid,(_,name) in result.items():
            if pid in (0,4):continue
            h=self.open_process(0x1000,False,pid)
            if not h:continue
            try:created=self.creation_time(h)
            finally:self.close_handle(h)
            if created:
                hist=self.history.setdefault(pid,[])
                row=(created,name)
                if row not in hist and len(hist)<16:bisect.insort(hist,row)
    def start(self):
        self.status='此版本不提供寫入程式追蹤'
        self.error=self.status
    def finish(self):
        if not self.directory:return
        try:
            (self.directory/'stop.signal').touch()
            final=None
            if self.error:
                return
            for _ in range(60):
                final=self.read_status('final.json')
                if final:break
                time.sleep(.20)
            if not final:raise ValueError('等待 ETW 停止逾時；本次不採用寫入證據。')
            self.coverage={key:final.get(key) for key in ('started_utc','stopped_utc','lost','log_buffers_lost','realtime_buffers_lost','scoped_bytes','rows','capped','process_identity_status','process_identity_incomplete')}
            if not final.get('ok'):raise ValueError(final.get('error') or 'ETW 停止失敗')
            self.status='追蹤已結束（'+final.get('reason','')+'）'
            if final.get('capped'):
                self.notes.append('即時追蹤到 10 分鐘後停止；截止後的目錄變動沒有程式歸因，請看追蹤時間段。')
            if any(final.get(k) for k in ('lost','log_buffers_lost','realtime_buffers_lost')):
                raise ValueError('Windows 回報事件或緩衝區遺失；本次不確認程式歸因。')
            scoped=self.directory/'scoped.jsonl'
            if not scoped.is_file() or scoped.stat().st_size>8*1024**2:
                raise ValueError('缺少有效的監看範圍證據。')
            self.coverage['scoped_bytes']=scoped.stat().st_size
            with scoped.open(encoding='utf-8') as stream:
                rows=[json.loads(line) for line in stream]
            if len(rows)!=final.get('rows'):
                raise ValueError('即時追蹤筆數與結束摘要不符；本次不確認歸因。')
            self.metadata_events={str(k):sum(row.get('id')==k for row in rows)
                                  for k in (18,19,26,27)}
            if final.get('process_identity_status') or final.get('process_identity_incomplete'):
                self.notes.append('程式生命週期資料不完整；名稱只採用可核對的既有資料。')
                rows=[row for row in rows if row.get('id')!=101]
            self.data,failed=evidence(rows,self.history,operations=self.operations)
            if failed:self.notes.append(f'比對達上限，略過 {failed} 筆不完整證據。')
            if not self.data:self.notes.append('沒有可核對為成功完成的檔案寫入；未填寫入者。')
        except (OSError,ValueError) as e:
            self.error=str(e);self.status='不完整或無法使用';self.data=[];self.operations=[]
        finally:
            # Do not remove a file while the elevated recorder may still be using it.
            if not self.helper_launched or self.read_status('final.json') or (self.read_status('ready.json') or {}).get('ok') is False:
                for name in ('scoped.jsonl','ready.json','final.json','stop.signal','scopes.json','status.tmp'):
                    f=self.directory/name
                    try:
                        if f.is_file():f.unlink()
                    except OSError:self.notes.append('暫存追蹤檔未能立即清理：'+name)
                try:self.directory.rmdir()
                except OSError:pass



