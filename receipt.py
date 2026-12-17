import argparse, csv, ctypes, html, json, os, queue, shutil, stat, struct, subprocess, sys, threading, time, uuid, webbrowser
from ctypes import wintypes as w
from writer_evidence import WriterTrace, LIVE_WRITER_AVAILABLE
from receipt_compare import dialog as comparison_dialog
from receipt_history import dialog as history_dialog, records as history_records
from datetime import datetime
from pathlib import Path

APP=Path(__file__).resolve().parent
REPORTS=APP/'Reports'
LIMIT=120000
EVENT_LIMIT=50000
INTERVAL=2
VERSION='0.4.7-public-preview'
K=ctypes.WinDLL('kernel32',use_last_error=True)
class OV(ctypes.Structure):
    _fields_=[('Internal',ctypes.c_size_t),('InternalHigh',ctypes.c_size_t),('Offset',w.DWORD),('OffsetHigh',w.DWORD),('hEvent',w.HANDLE)]
def api(name, restype, args):
    f=getattr(K,name); f.restype=restype; f.argtypes=args; return f
create=api('CreateFileW',w.HANDLE,[w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE])
make_event=api('CreateEventW',w.HANDLE,[w.LPVOID,w.BOOL,w.BOOL,w.LPCWSTR])
read_changes=api('ReadDirectoryChangesW',w.BOOL,[w.HANDLE,w.LPVOID,w.DWORD,w.BOOL,w.DWORD,ctypes.POINTER(w.DWORD),ctypes.POINTER(OV),w.LPVOID])
over_result=api('GetOverlappedResult',w.BOOL,[w.HANDLE,ctypes.POINTER(OV),ctypes.POINTER(w.DWORD),w.BOOL])
wait=api('WaitForSingleObject',w.DWORD,[w.HANDLE,w.DWORD])
reset=api('ResetEvent',w.BOOL,[w.HANDLE])
close=api('CloseHandle',w.BOOL,[w.HANDLE])
cancel=api('CancelIoEx',w.BOOL,[w.HANDLE,ctypes.POINTER(OV)])
ACT={1:'建立',2:'刪除',3:'修改',4:'更名前',5:'更名後'}
def stamp(): return datetime.now().astimezone().isoformat(timespec='milliseconds')
def human(n):
    for unit in ('B','KiB','MiB','GiB','TiB'):
        if abs(n)<1024 or unit=='TiB': return (f'{n:.0f}' if unit=='B' else f'{n:.2f}')+' '+unit
        n/=1024
def relative(p,child):
    try: child.relative_to(p); return True
    except ValueError: return False
def snapshot(root, *, identity=True):
    if not root.is_dir(): raise ValueError('監測資料夾不存在或已移除。')
    files={}; skips=0; stack=[root]
    while stack:
        d=stack.pop()
        try:
            with os.scandir(d) as listing:
                for e in listing:
                    try:
                        # On Windows DirectoryEntry can obtain size/type from enumeration.
                        # Keep os.stat for endpoint identity; periodic sizes never use inode/device.
                        s=os.stat(e.path,follow_symlinks=False) if identity else e.stat(follow_symlinks=False)
                        if getattr(s,'st_file_attributes',0)&stat.FILE_ATTRIBUTE_REPARSE_POINT:
                            skips+=1;continue
                        if stat.S_ISDIR(s.st_mode): stack.append(Path(e.path)); continue
                        if stat.S_ISREG(s.st_mode):
                            files[os.path.relpath(e.path,root)]=(s.st_size,s.st_mtime_ns,s.st_ino,s.st_dev)
                            if len(files)>LIMIT: raise ValueError(f'超過 {LIMIT:,} 個檔案，請縮小監看範圍。')
                    except OSError: skips+=1
        except OSError: skips+=1
    return files,skips

class Watch:
    def __init__(self,root):
        self.root=root;self.entries=[];self.loss=0;self.cap=0;self.error=None
        self.ready=threading.Event();self.stop=threading.Event()
        self.thread=threading.Thread(target=self.run,daemon=True)
    def run(self):
        h=None;evt=None;pending=False
        ov=OV();b=ctypes.create_string_buffer(65536);n=w.DWORD()
        try:
            h=create(str(self.root),1,7,None,3,0x42000000,None)
            if h==ctypes.c_void_p(-1).value: h=None;raise ctypes.WinError(ctypes.get_last_error())
            evt=make_event(None,True,False,None)
            if not evt: raise ctypes.WinError(ctypes.get_last_error())
            while not self.stop.is_set():
                reset(evt);ov=OV();ov.hEvent=evt
                if not read_changes(h,b,len(b),True,1|2|8|16,None,ctypes.byref(ov),None):
                    err=ctypes.get_last_error()
                    if err!=997: raise ctypes.WinError(err)
                pending=True;self.ready.set()
                while not self.stop.is_set():
                    v=wait(evt,100)
                    if v==0:break
                    if v!=258:raise ctypes.WinError(ctypes.get_last_error())
                if self.stop.is_set() and wait(evt,0)!=0:break
                pending=False
                if not over_result(h,ctypes.byref(ov),ctypes.byref(n),False):
                    err=ctypes.get_last_error()
                    if err==1022:self.loss+=1;continue
                    raise ctypes.WinError(err)
                if not n.value:self.loss+=1;continue
                raw=b.raw[:n.value];off=0;t=stamp()
                while off+12<=len(raw):
                    step,action,size=struct.unpack_from('<III',raw,off)
                    name=raw[off+12:off+12+size].decode('utf-16-le',errors='replace')
                    if len(self.entries)<EVENT_LIMIT:self.entries.append((t,ACT.get(action,str(action)),name))
                    else:self.cap+=1
                    if not step:break
                    off+=step
        except Exception as e:self.error=str(e)
        finally:
            if h and pending:
                cancel(h,ctypes.byref(ov));over_result(h,ctypes.byref(ov),ctypes.byref(n),True)
            if evt:close(evt)
            if h:close(h)
            self.ready.set()
    def start(self):
        self.thread.start()
        if not self.ready.wait(5): self.error='目錄通知啟動逾時';self.stop.set()
    def finish(self):
        self.stop.set();self.thread.join(5)
        if self.thread.is_alive():self.error='目錄通知未在期限內停止'

def compare(before,after):
    taken=set(before)-set(after); added=set(after)-set(before)
    left={};right={}
    for names,src,dst in ((taken,before,left),(added,after,right)):
        for p in names:
            ident=src[p][2:]
            if ident[0]:dst.setdefault(ident,[]).append(p)
    rows=[]
    for fid,lpaths in left.items():
        rpaths=right.get(fid,[])
        if len(lpaths)==len(rpaths)==1:
            a,d=lpaths[0],rpaths[0]
            if before[a][1]==after[d][1]:
                rows.append(('可能更名／移動',a,d,before[a][0],after[d][0]));taken.remove(a);added.remove(d)
    for p in sorted(taken):rows.append(('刪除',p,'',before[p][0],0))
    for p in sorted(added):rows.append(('新增','',p,0,after[p][0]))
    for p in before.keys()&after.keys():
        if before[p]!=after[p]:rows.append(('修改／替換',p,p,before[p][0],after[p][0]))
    return sorted(rows,key=lambda r:(-abs(r[4]-r[3]),r[2] or r[1]))

SHELL=ctypes.WinDLL('shell32',use_last_error=True)
argvwin=SHELL.CommandLineToArgvW
argvwin.argtypes=[w.LPCWSTR,ctypes.POINTER(ctypes.c_int)]
argvwin.restype=ctypes.POINTER(w.LPWSTR)
free=api('LocalFree',w.HLOCAL,[w.HLOCAL])
def argv(line):
    n=ctypes.c_int();p=argvwin(line.strip(),ctypes.byref(n))
    if not p: raise ctypes.WinError(ctypes.get_last_error())
    try:return [p[i] for i in range(n.value)]
    finally:free(ctypes.cast(p,w.HLOCAL))


class PROC(ctypes.Structure):
    _fields_=[('dwSize',w.DWORD),('cntUsage',w.DWORD),('pid',w.DWORD),('heap',ctypes.c_size_t),
              ('module',w.DWORD),('threads',w.DWORD),('parent',w.DWORD),('priority',w.LONG),
              ('flags',w.DWORD),('name',w.WCHAR*260)]
class IOCOUNTS(ctypes.Structure):
    _fields_=[(n,ctypes.c_uint64) for n in ('reads','writes','other','readbytes','writebytes','otherbytes')]
tool_snap=api('CreateToolhelp32Snapshot',w.HANDLE,[w.DWORD,w.DWORD])
tool_first=api('Process32FirstW',w.BOOL,[w.HANDLE,ctypes.POINTER(PROC)])
tool_next=api('Process32NextW',w.BOOL,[w.HANDLE,ctypes.POINTER(PROC)])
open_proc=api('OpenProcess',w.HANDLE,[w.DWORD,w.BOOL,w.DWORD])
proc_times=api('GetProcessTimes',w.BOOL,[w.HANDLE,*[ctypes.POINTER(w.FILETIME)]*4])
proc_io=api('GetProcessIoCounters',w.BOOL,[w.HANDLE,ctypes.POINTER(IOCOUNTS)])
def created(h):
    x=[w.FILETIME() for _ in range(4)]
    if proc_times(h,*map(ctypes.byref,x)):return x[0].dwHighDateTime<<32|x[0].dwLowDateTime
def io_bytes(h):
    x=IOCOUNTS()
    if proc_io(h,ctypes.byref(x)):return x.writebytes
def get_processes():
    h=tool_snap(2,0)
    if h==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    result={}
    try:
        e=PROC();e.dwSize=ctypes.sizeof(e)
        ok=tool_first(h,ctypes.byref(e))
        if not ok:raise ctypes.WinError(ctypes.get_last_error())
        while ok:
            result[e.pid]=(e.parent,e.name)
            ok=tool_next(h,ctypes.byref(e))
    finally:close(h)
    return result

def collect_tree(root_pid,root_time,known):
    entries=get_processes();all_times={}
    def ct(pid):
        if pid not in all_times:
            h=open_proc(0x1000,False,pid)
            if not h:return None
            try:all_times[pid]=created(h)
            finally:close(h)
        return all_times[pid]
    # Existing observed descendants remain detectable after the parent exits.
    # New membership needs a presently observable parent and matching creation identity.
    now={p:t for p,t in known if p in entries and ct(p)==t}
    if root_pid in entries and ct(root_pid)==root_time:now[root_pid]=root_time
    while True:
        changed=False
        for p,(parent,name) in entries.items():
            if p in now or parent not in now:continue
            t=ct(p)
            if t and t>=now[parent]:
                now[p]=t;key=(p,t)
                if key not in known and len(known)<2000:known[key]=(stamp(),p,parent,name)
                changed=True
        if not changed:break


drive_mask=api('GetLogicalDrives',w.DWORD,[])
drive_type=api('GetDriveTypeW',w.UINT,[w.LPCWSTR])
dos_device=api('QueryDosDeviceW',w.DWORD,[w.LPCWSTR,w.LPWSTR,w.DWORD])
disk_free=api('GetDiskFreeSpaceExW',w.BOOL,[w.LPCWSTR,*[ctypes.POINTER(ctypes.c_ulonglong)]*3])

def local_fixed_volumes():
    mask=drive_mask()
    if not mask:raise ctypes.WinError(ctypes.get_last_error())
    matched=[];excluded=[]
    for i in range(26):
        d=chr(65+i)+':\\'
        if not (mask & (1<<i)) or drive_type(d)!=3:continue
        target=ctypes.create_unicode_buffer(2048)
        present=dos_device(d[:2],target,len(target))
        device_prefix='\\device\\harddiskvolume'
        device=target.value.casefold()
        if present and device.startswith(device_prefix) and device[len(device_prefix):].isdigit():
            matched.append(d)
        else:excluded.append(d)
    return matched,excluded

def volume_free(root):
    available,total,free=(ctypes.c_ulonglong() for _ in range(3))
    if not disk_free(root,ctypes.byref(available),ctypes.byref(total),ctypes.byref(free)):
        raise ctypes.WinError(ctypes.get_last_error())
    return free.value

def select_roots(paths):
    roots=[]
    if not paths or len(paths)>8:raise ValueError('請選擇 1 到 8 個監看資料夾。')
    for raw in paths:
        if not str(raw).strip():raise ValueError('請先選擇資料夾。')
        root=Path(raw).expanduser().resolve(strict=True)
        if not root.is_dir() or root==Path(root.anchor):
            raise ValueError(f'不能監看整顆磁碟或非資料夾：{root}')
        for code in (APP, APP.parent/'AgentWorkReceipt',APP.parent/'AgentWorkReceipt-0.2'):
            if relative(root,code) or relative(code,root):
                raise ValueError(f'不能監看工具／收據所在資料夾或其上層：{root}。請選一個獨立資料夾。')
        roots.append(root)
    for i,a in enumerate(roots):
        for b in roots[i+1:]:
            if relative(a,b) or relative(b,a):
                raise ValueError(f'資料夾重複或互相包含：{a}、{b}。請只保留一個，避免重複計算。')
    return roots


class FileEvidence:
    """A measured size belongs to one observed create/delete lifecycle, not just a reused name."""
    def __init__(self):
        self.cursor=0
        self.active={}
        self.closed=[]
    def advance(self,events,stop):
        for index in range(self.cursor,stop):
            at,action,path=events[index]
            if action=='建立':
                self.active[path]=[at,None,None]
            elif action in ('更名前','更名後'):
                self.active.pop(path,None)
            elif action=='刪除':
                life=self.active.pop(path,None)
                if life is not None:
                    born,peak,peak_at=life
                    self.closed.append((index,born,at,path,peak,peak_at))
        self.cursor=stop
    def measure(self,files,events,begin,stop,at):
        self.advance(events,begin)
        touched={events[i][2] for i in range(begin,stop)}
        for path,life in self.active.items():
            if path not in touched and path in files:
                n=files[path][0]
                if life[1] is None or n>life[1]:life[1:]=[n,at]
        self.advance(events,stop)
    def finish(self,watch):
        self.advance(watch.entries,len(watch.entries))
        # On a detected notification gap, name lifecycles may have been spliced.
        # Keep observed create/delete evidence but never join a sampled size to it.
        if watch.loss or watch.cap or watch.error:
            return [(i,b,d,p,None,None) for i,b,d,p,_,_ in self.closed]
        return self.closed


class ExtraScope:
    def __init__(self,root):
        self.root=root;self.before=None;self.final=None;self.samples=[];self.skips=0;self.errors=[]
        self.watch=None;self.file_evidence=FileEvidence()
    def prepare(self):
        self.before,self.skips=snapshot(self.root)
        self.samples.append((stamp(),sum(v[0] for v in self.before.values())))
    def start(self):
        self.watch=Watch(self.root);self.watch.start()
    def capture(self,final=False):
        try:
            begin=len(self.watch.entries)
            files,skips=snapshot(self.root,identity=final);self.skips+=skips
            t=stamp()
            self.file_evidence.measure(files,self.watch.entries,begin,len(self.watch.entries),t)
            self.samples.append((t,sum(v[0] for v in files.values())))
            if final:self.final=files
        except Exception as e:
            err=('終點' if final else '取樣')+'：'+str(e)
            if err not in self.errors and len(self.errors)<20:self.errors.append(err)
    def capture_end(self):
        try:self.capture(final=True)
        finally:self.watch.finish()
    def summary(self):
        begin=self.samples[0][1]
        end=sum(v[0] for v in self.final.values()) if self.final is not None else None
        w=self.watch
        return {'scope':str(self.root),'before_bytes':begin,'after_bytes':end,
                'net_bytes':end-begin if end is not None else None,
                'sample_peak_bytes':max(v for _,v in self.samples),
                'event_count':len(w.entries),'event_gaps':w.loss,'event_cap_dropped':w.cap,
                'snapshot_skips':self.skips,'errors':self.errors+([w.error] if w.error else [])}

def record_volumes(sess):
    t=stamp()
    for d in sess.volumes:
        try:sess.volume_samples[d].append((t,volume_free(d),None))
        except OSError as e:sess.volume_samples[d].append((t,None,str(e)))

def volume_summary(sess):
    results=[]
    for d,data in sess.volume_samples.items():
        ok=[v for _,v,e in data if e is None]
        results.append({'volume':d,'start_free_bytes':data[0][1] if data else None,
                        'min_observed_free_bytes':min(ok) if ok else None,
                        'end_free_bytes':data[-1][1] if data else None,
                        'valid_samples':len(ok),'failed_samples':len(data)-len(ok)})
    return results

class Session:
    def __init__(self,root,line='',on_update=lambda _:None,new_console=False,extra_roots=(),track_volumes=False,track_writers=False):
        selected=select_roots([root,*extra_roots])
        self.root=selected[0]
        self.extras=[ExtraScope(r) for r in selected[1:]]
        self.volumes,self.excluded_volumes=local_fixed_volumes() if track_volumes else ([],[])
        self.writer=WriterTrace(selected,get_processes,created,open_proc,close) if track_writers else None
        self.writer_thread=None
        self.volume_samples={d:[] for d in self.volumes}
        self.new_console=new_console;self.line=line.strip();self.on_update=on_update;self.proc=None;self.program=None;self.launch_error=None
        self.stop=threading.Event();self.closed=threading.Event();self.sample_error=None;self.observed={};self.tree_error=None;self.tree_thread=None;self.file_evidence=FileEvidence()
    def begin(self):
        self.before,self.skips=snapshot(self.root)
        self.initial=sum(v[0] for v in self.before.values())
        self.samples=[(stamp(),self.initial)]
        for extra in self.extras:extra.prepare()
        record_volumes(self)
        self.watch=Watch(self.root);self.watch.start()
        for extra in self.extras:extra.start()
        self.started=stamp()
        if self.writer:
            try:self.writer.start()
            except Exception as e:
                self.writer.error=str(e); self.writer.status='未啟動'
            if not self.writer.error:
                self.writer_thread=threading.Thread(target=self.sample_writers,daemon=True);self.writer_thread.start()
        if self.line:
            try:
                args=argv(self.line);self.program=Path(args[0]).name
                found=shutil.which(args[0]) or (args[0] if Path(args[0]).is_file() else None)
                if not found:raise ValueError('找不到執行程式；請確認 PATH 或用引號包住完整路徑。')
                if Path(found).suffix.lower() in ('.bat','.cmd') and any(any(c in a for c in '&|<>^%!') for a in args[1:]):
                    raise ValueError('批次檔參數包含 shell 特殊符號；請改從外部啟動，再用純監看。')
                self.proc=subprocess.Popen([found,*args[1:]], cwd=self.root,creationflags=subprocess.CREATE_NEW_CONSOLE if self.new_console else 0)
            except (OSError,ValueError) as e:self.launch_error=str(e)
        self.sampler=threading.Thread(target=self.sample,daemon=True);self.sampler.start()
        if self.proc:
            self.tree_thread=threading.Thread(target=self.sample_tree,daemon=True);self.tree_thread.start()
    def sample_writers(self):
        try:
            while not self.stop.wait(.5):self.writer.scan()
        except Exception:
            self.writer.notes.append('程序名稱的輔助取樣有缺口：無法確認名稱時只顯示 PID。')
    def sample_tree(self):
        try:
            rt=created(int(self.proc._handle))
            if not rt:raise RuntimeError('找不到根程序建立時間')
            while not self.stop.is_set():
                collect_tree(self.proc.pid,rt,self.observed)
                self.stop.wait(.25)
        except Exception as e:self.tree_error=str(e)
    def sample(self):
        try:
            while not self.stop.wait(INTERVAL):
                try:
                    begin=len(self.watch.entries)
                    f,s=snapshot(self.root,identity=False);self.skips+=s
                    t=stamp()
                    self.file_evidence.measure(f,self.watch.entries,begin,len(self.watch.entries),t)
                    self.samples.append((t,sum(v[0] for v in f.values())))
                except Exception as e:self.sample_error=str(e)
                for extra in self.extras:extra.capture()
                record_volumes(self)
                self.on_update(len(self.watch.entries)+sum(len(x.watch.entries) for x in self.extras))
        except Exception as e:self.sample_error=str(e)
        finally:self.closed.set()
    def finish(self):
        self.stop.set()
        if not self.closed.wait(30):
            self.watch.finish()
            if self.writer:
                self.writer.finish()
            raise RuntimeError('取樣尚未停止，請縮小範圍。')
        if self.tree_thread:self.tree_thread.join(5)
        try:after,s=snapshot(self.root)
        except Exception as e:
            after=None;s=0;self.sample_error='終點無法取得：'+str(e)
        finally:self.watch.finish()
        for extra in self.extras:extra.capture_end()
        record_volumes(self)
        self.skips+=s
        final=sum(v[0] for v in after.values()) if after is not None else None
        ended=stamp()
        if final is not None:self.samples.append((ended,final))
        if self.writer_thread:self.writer_thread.join(3)
        if self.writer:self.writer.finish()
        return export(self,after,ended,final)


def receipt_overview(meta, changed, notifications, writes, operations):
    """Join scope-relative paths for display, never infer a notification's actor."""
    entries={}
    def row(scope, path):
        if not scope or not path:return None
        return entries.setdefault((scope.casefold(),path.casefold()),
            {'scope':scope,'path':path,'delta':None,'actors':set()})
    for scope,_action,old,new,before,after in changed:
        item=row(scope,new or old)
        if item is not None:item['delta']=after-before
        if old and new and old.casefold()!=new.casefold():row(scope,old)
    for scope,path in notifications:row(scope,path)
    def evidence(scope,path,kind,pid,program):
        item=row(scope,path)
        if item is not None:
            item['actors'].add((kind, str(pid), program or ''))
    for _ts,scope,path,pid,program,*_ in writes:
        evidence(scope,path,'寫入',pid,program)
    for _ts,kind,scope,old,dest,new,pid,program in operations:
        evidence(scope,old,kind,pid,program)
        if new:evidence(dest or scope,new,kind,pid,program)
    def named(actors):
        return any(name and pid!='4' and '未證實' not in name for _,pid,name in actors)
    def priority(item):
        delta=item['delta']
        return (delta is None,-abs(delta or 0),item['scope'].casefold(),item['path'].casefold())
    matched=[x for x in entries.values() if named(x['actors'])]
    unknown=[x for x in entries.values() if not named(x['actors'])]
    # Give both backed and unknown paths an explicit slot when each exists.
    shown=sorted(matched,key=priority)[:4]+sorted(unknown,key=priority)[:3]
    def actor_text(item):
        actors=sorted(item['actors'])
        if not actors:return '程式不明'
        labels=[f'{kind}：{("System（原始程式不明）" if pid=="4" else name or "程式名稱不明")}（PID {pid}）'
                for kind,pid,name in actors[:3]]
        if len(actors)>3:labels.append(f'另有 {len(actors)-3} 項證據')
        return '；'.join(labels)
    folders=meta.get('folders') or [meta]
    measured=[f['net_bytes'] for f in folders if f.get('net_bytes') is not None]
    incomplete=any(f.get('event_gaps') or f.get('event_cap_dropped') or f.get('snapshot_skips') or f.get('errors') for f in folders)
    trace=meta.get('writer_trace') or {}
    coverage=trace.get('coverage') or {}
    degraded=bool(trace.get('error') or coverage.get('capped'))
    if trace.get('enabled'):
        status=trace.get('status') or '追蹤狀態不明'
        if degraded:status+='；追蹤未涵蓋全部變動'
    else:status='未啟用程式追蹤'
    return {'net':sum(measured) if measured else None,'measured':len(measured),'scopes':len(folders),
            'incomplete':bool(incomplete),'status':status,
            'known':len(matched),'unknown':len(unknown),
            'files':[{**{k:x[k] for k in ('scope','path','delta')},'actors':actor_text(x)} for x in shown]}

def overview_net(overview):
    n=overview['net']
    if n is None:return '未量到'
    signed=('+' if n>0 else '')+human(n)
    if overview['measured']<overview['scopes']:return signed+'（僅已量測資料夾）'
    return signed+('（快照可能不完整）' if overview['incomplete'] else '')

def load_overview(page):
    with page.with_name('summary.json').open(encoding='utf-8') as f:meta=json.load(f)
    overview=meta.get('overview')
    if not overview:
        # Reuse recorded evidence in the immediately preceding format; never rerun tracing.
        def rows(name, headers):
            path=page.with_name(name)
            if path.stat().st_size>24*1024**2:raise ValueError('legacy report too large')
            with path.open(encoding='utf-8-sig',newline='') as f:
                reader=csv.reader(f)
                if next(reader,None)!=headers:raise ValueError('unknown legacy CSV schema')
                for values in reader:
                    if len(values)!=len(headers):raise ValueError('incomplete legacy CSV row')
                    yield values
        overview=receipt_overview(meta,(),(),(),())
        overview.update(known=None,unknown=None)
        if meta.get('version')=='0.2.8':
            try:
                names=['變動','舊路徑','新路徑','原大小 bytes','結束大小 bytes','差額 bytes']
                many=len(meta.get('folders',[]))>1
                diffs=rows('all-changes.csv',['監看範圍',*names]) if many else (
                    [meta['scope'],*r] for r in rows('changes.csv',names))
                names=['觀察時間','Windows 通知','路徑']
                events=rows('all-events.csv',['監看範圍',*names]) if many else (
                    [meta['scope'],*r] for r in rows('events.csv',names))
                writes=ops=()
                if (meta.get('writer_trace') or {}).get('enabled'):
                    writes=rows('writers.csv',['UTC 時間','監看資料夾','相對路徑','PID','觀測到的寫入程式','Windows 證據','寫入請求 bytes（非磁碟淨增）'])
                    ops=rows('file-operations.csv',['UTC 時間','操作','原資料夾','原相對路徑','新資料夾','新相對路徑','PID','程式'])
                overview=receipt_overview(meta,
                    ((scope,kind,old,new,int(before),int(after)) for scope,kind,old,new,before,after,_ in diffs),
                    ((scope,path) for scope,_,_,path in events),writes,ops)
            except (OSError,ValueError,KeyError,csv.Error):
                pass
    return meta,overview


TIMELINE_LIMIT=1000
TIMELINE_JS = """
(() => {
  const field = document.getElementById('timeline-query');
  const select = document.getElementById('timeline-kind');
  const count = document.getElementById('timeline-count');
  const rows = Array.from(document.querySelectorAll('#timeline-body tr'));
  const empty = document.getElementById('timeline-empty');
  function filter() {
    const q = field.value.trim().toLocaleLowerCase();
    let shown = 0;
    for (const row of rows) {
      const match = (select.value === 'all' || row.dataset.kind === select.value)
        && (!q || row.textContent.toLocaleLowerCase().includes(q));
      row.hidden = !match;
      if (match) shown++;
    }
    count.textContent = '顯示 ' + shown.toLocaleString() + '／' + rows.length.toLocaleString() + ' 筆';
    empty.hidden = shown !== 0;
  }
  field.addEventListener('input', filter);
  select.addEventListener('change', filter);
  filter();
})();
"""

def render_timeline(events):
    rows=[]
    for ts,scope,action,path,evidence in events[-TIMELINE_LIMIT:][::-1]:
        if action=='寫入（ETW）':kind='write'
        elif action=='改名／移動（ETW）':kind='move'
        elif action=='刪除請求成功（ETW）':kind='delete'
        else:kind='notice'
        cells=''.join(f'<td>{html.escape(str(v)) if v is not None else ""}</td>' for v in
                      (ts,scope,path,action,evidence or '通知未提供程式'))
        rows.append(f'<tr data-kind="{kind}">{cells}</tr>')
    cut=f'此處只顯示最近 {TIMELINE_LIMIT:,} 筆；更早事件請查 CSV。' if len(events)>TIMELINE_LIMIT else '已載入本次時間線所有事件。'
    return f"""<h2>依檔名或程式查時間線</h2>
    <p>共 {len(events):,} 筆，最新在前。{cut} <a href="timeline.csv">下載完整時間線 CSV</a></p>
    <p>Windows 通知與直接操作證據分開列。同一操作可能同時出現在兩種來源；刪除請求不等於檔案已移除。</p>
    <div class="timeline-controls"><label>搜尋 <input type="search" id="timeline-query" placeholder="檔名、路徑、程式、PID"></label>
    <label>事件 <select id="timeline-kind"><option value="all">全部</option><option value="write">具證據的寫入</option>
    <option value="move">具證據的改名／移動</option><option value="delete">具證據的刪除請求</option>
    <option value="notice">資料夾通知（未提供程式）</option></select></label>
    <span id="timeline-count" aria-live="polite"></span></div>
    <p id="timeline-empty" hidden>目前顯示範圍找不到符合項目。</p>
    <section><table><thead><tr><th>時間</th><th>資料夾</th><th>相對路徑</th><th>事件</th><th>直接證據／結果</th></tr></thead>
    <tbody id="timeline-body">{''.join(rows)}</tbody></table></section><script>{TIMELINE_JS}</script>"""

def export(s,after,ended,final):
    REPORTS.mkdir(exist_ok=True)
    dst=REPORTS/(datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:5]);dst.mkdir()
    rows=compare(s.before,after) if after is not None else []
    peak=max(b for _,b in s.samples)
    notes=['Windows 目錄通知不提供寫入者。下方所有檔案皆為「時間窗內觀察」，不能歸因給 Agent。',
           '大小為檔案邏輯大小，按路徑加總，不是磁碟實際配置／可用空間；硬連結、壓縮與稀疏檔可能不同。',
           '最高觀測值是快照取樣，不是精確尖峰。兩次取樣間建立後刪除的檔案可能只存在於事件紀錄，無法還原大小。',
           '開始／結束快照並非原子操作；掃描中修改、通知合併、重複及未通知變更都可能影響結果。']
    if s.skips:notes.append(f'快照跳過或無法讀取共 {s.skips:,} 次（含連結與重複掃描）。')
    if s.watch.loss or s.watch.cap:notes.append(f'事件紀錄不完整：Windows 通知缺口 {s.watch.loss} 次、因對帳容量上限略過 {s.watch.cap} 筆。')
    if s.watch.error:notes.append('目錄通知問題：'+s.watch.error)
    if s.sample_error:notes.append('週期快照中斷：'+s.sample_error)
    if s.launch_error:notes.append('任務未啟動：'+s.launch_error)
    if s.proc:notes.append('子程序是每 0.25 秒取樣，短命程序、外部服務與已存在的程序可能漏掉。程序清單和檔案通知不能互相歸因。')
    if s.tree_error:notes.append('子程序取樣中斷：'+s.tree_error)
    if len(s.observed)>=2000:notes.append('子程序清單達上限，可能不完整。')
    code=s.proc.poll() if s.proc else None
    if s.proc and code is None:notes.append('根程序在結束記錄時仍在執行；報告不涵蓋後續變更。')
    meta={'version':VERSION,'scope':str(s.root),'start':s.started,'end':ended,
          'program':s.program,'pid':s.proc.pid if s.proc else None,'exit_code':code,
          'before_bytes':s.initial,'after_bytes':final,'net_bytes':final-s.initial if final is not None else None,'sample_peak_bytes':peak,
          'observed_children':len(s.observed),'root_io_write_bytes':io_bytes(int(s.proc._handle)) if s.proc else None,'event_count':len(s.watch.entries),'event_gaps':s.watch.loss,'event_cap_dropped':s.watch.cap,
          'snapshot_skips':s.skips,'snapshot_interval_seconds':INTERVAL,'notes':notes}
    primary={k:meta[k] for k in ('scope','before_bytes','after_bytes','net_bytes','sample_peak_bytes','event_count','event_gaps','event_cap_dropped','snapshot_skips')}
    primary['errors']=[e for e in (s.watch.error,s.sample_error) if e]
    meta['folders']=[primary]+[x.summary() for x in s.extras]
    scope_sets=[(s.root,s.watch,s.file_evidence,rows),*[(x.root,x.watch,x.file_evidence,compare(x.before,x.final) if x.final is not None else []) for x in s.extras]]
    survivors=[];temporaries=[];unified=[]
    for path,watch,evidence,diffs in scope_sets:
        root=str(path)
        final_by_path={}
        for action,previous,current,old,new in diffs:
            if current and new>old:
                survivors.append({'scope':root,'path':current,'final_bytes':new,'delta_bytes':new-old})
                final_by_path[current]=new
        local_closed={}
        for idx,born,deleted,relative_path,peak,at in evidence.finish(watch):
            local_closed[idx]=peak
            temporaries.append({'scope':root,'path':relative_path,'created_at':born,'deleted_at':deleted,
                                'max_observed_bytes':peak,'sample_at':at})
        for idx,(t,action,p) in enumerate(watch.entries):
            if idx in local_closed:
                peak=local_closed[idx]
                label='已刪除；大小未量到' if peak is None else '已刪除；曾量到 '+human(peak)+'（最高觀測）'
            elif action in ('建立','修改','更名後') and p in final_by_path:
                label='此路徑期末 '+human(final_by_path[p])+'（不是事件當下大小）'
            else:label=''
            unified.append((t,root,action,p,label))
    survivors.sort(key=lambda o:(-o['delta_bytes'],o['scope'],o['path']))
    temporaries.sort(key=lambda o:(o['max_observed_bytes'] is None,-(o['max_observed_bytes'] or 0),o['deleted_at'],o['scope'],o['path']))
    mutations=getattr(s.writer,'operations',[]) if s.writer else []
    # Keep directory notifications distinguishable from ETW actor evidence.
    # A deletion request is not proof of final removal (delete-on-close).
    for ts,kind,root,old,new_root,new,pid,program in mutations:
        local=datetime.fromisoformat(ts.replace('Z','+00:00')).astimezone().isoformat(timespec='milliseconds')
        shown=old if not new else f'{old} → {new}' if new_root==root else f'{old} → {new_root}\\{new}'
        unified.append((local,root,kind+'（ETW）',shown,f'{program or "名稱未確認"}（PID {pid}）'))
    if s.writer:
        for idx,(ts,root,act,path,label) in enumerate(unified):
            if act not in ('刪除','更名前','更名後'):continue
            # Notifications alone never nominate a process. ETW proof is a separate row.
            unified[idx]=(ts,root,act,path,(label+'；' if label else '')+'通知未提供程式，請對照 ETW 證據列')
    writes=s.writer.data if s.writer else []
    for ts,root,path,pid,program,_source,requested in writes:
        local=datetime.fromisoformat(ts.replace('Z','+00:00')).astimezone().isoformat(timespec='milliseconds')
        unified.append((local,root,'寫入（ETW）',path,
            f'{("System（原始來源不明）" if str(pid)=="4" else program if program and "未證實" not in program else "名稱未確認")}（PID {pid}）｜請求 {human(requested)}，非淨變動'))
    unified.sort(key=lambda event:event[0])
    meta['observed_temporary_count']=len(temporaries)
    meta['observed_temporary_measured_count']=sum(o['max_observed_bytes'] is not None for o in temporaries)
    names_by_file={}
    for ts,scope,path,pid,program,source,requested in writes:
        names_by_file.setdefault((str(scope).casefold(),str(path).casefold()),set()).add((pid,program))
    meta['writer_trace']={'enabled':bool(s.writer),'status':s.writer.status if s.writer else '未啟用',
                          'error':s.writer.error if s.writer else None,
                          'notes':s.writer.notes if s.writer else [],
                          'verified_events':len(writes),'paths_with_evidence':len(names_by_file),
                          'verified_renames':sum(row[1]=='改名／移動' for row in mutations),
                          'verified_delete_requests':sum(row[1]=='刪除請求成功' for row in mutations),
                          'metadata_event_counts':getattr(s.writer,'metadata_events',{}),
                          'trace_file_bytes':getattr(s.writer,'trace_file_bytes',None),
                          'coverage':getattr(s.writer,'coverage',{})}
    meta['volumes']=volume_summary(s)
    meta['unmatched_fixed_drive_letters']=s.excluded_volumes
    overview=receipt_overview(meta,
        ((str(path),*diff) for path,_watch,_evidence,diffs in scope_sets for diff in diffs),
        ((str(path),entry) for path,watch,_evidence,_diffs in scope_sets for _,_,entry in watch.entries),
        writes,mutations)
    meta['overview']=overview
    (dst/'summary.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
    def write_csv(name,headers,values):
        with (dst/name).open('w',encoding='utf-8-sig',newline='') as f:
            writer=csv.writer(f);writer.writerow(headers)
            writer.writerows([("'"+x if isinstance(x,str) and x.lstrip().startswith(('=','+','-','@')) else x) for x in row] for row in values)
    write_csv('changes.csv',('變動','舊路徑','新路徑','原大小 bytes','結束大小 bytes','差額 bytes'),((*r,r[4]-r[3]) for r in rows))
    write_csv('events.csv',('觀察時間','Windows 通知','路徑'),s.watch.entries)
    write_csv('samples.csv',('快照時間','邏輯大小 bytes'),s.samples)
    write_csv('processes.csv',('觀察時間','PID','父 PID','程式'),s.observed.values())
    if s.extras:
        write_csv('all-changes.csv',('監看範圍','變動','舊路徑','新路徑','原大小 bytes','結束大小 bytes','差額 bytes'),
          ((str(root),*r,r[4]-r[3]) for root,rr in [(s.root,rows),*[(x.root,compare(x.before,x.final) if x.final is not None else []) for x in s.extras]] for r in rr))
        write_csv('all-events.csv',('監看範圍','觀察時間','Windows 通知','路徑'),
          sorted(((str(root),*event) for root,watch in [(s.root,s.watch),*[(x.root,x.watch) for x in s.extras]] for event in watch.entries),key=lambda row:row[1]))
        write_csv('all-samples.csv',('監看範圍','快照時間','邏輯大小 bytes'),
          ((str(root),*sample) for root,samples in [(s.root,s.samples),*[(x.root,x.samples) for x in s.extras]] for sample in samples))
    if s.volumes:
        write_csv('volumes.csv',('磁碟','觀察時間','全磁碟區剩餘 bytes','錯誤'),
          ((d,*sample) for d,data in s.volume_samples.items() for sample in data))
    write_csv('timeline.csv',('時間','監看資料夾','通知','相對路徑','大小與結果'),unified)
    write_csv('retained.csv',('監看資料夾','相對路徑','期末 bytes','增加 bytes'),
              ((o['scope'],o['path'],o['final_bytes'],o['delta_bytes']) for o in survivors))
    write_csv('temporaries.csv',('監看資料夾','相對路徑','建立時間','刪除時間','最高觀測 bytes（空白＝未量到）','大小取樣時間'),
              ((o['scope'],o['path'],o['created_at'],o['deleted_at'],o['max_observed_bytes'],o['sample_at']) for o in temporaries))
    if s.writer:
        write_csv('writers.csv',('UTC 時間','監看資料夾','相對路徑','PID','觀測到的寫入程式','Windows 證據','寫入請求 bytes（非磁碟淨增）'),writes)
        write_csv('file-operations.csv',('UTC 時間','操作','原資料夾','原相對路徑','新資料夾','新相對路徑','PID','程式'),mutations)
    esc=lambda x:html.escape(str(x or '')) if x!=0 else '0'
    table=lambda entries: ''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in row)+'</tr>' for row in entries)
    peek=table([(f['scope'],f['path'],f['actors']) for f in overview['files']])
    glance=f"""<h2>這次工作一眼看懂</h2>
    <div class="stats"><div><small>監看資料夾淨變動（邏輯大小）</small><strong>{esc(overview_net(overview))}</strong></div>
    <div><small>有具名程式證據的路徑</small><strong>{overview['known']:,}</strong></div>
    <div><small>程式不明的路徑</small><strong>{overview['unknown']:,}</strong></div></div>
    <p>{esc(overview['status'])}。路徑統計包含通知與前後差異，不等於檔案數或操作次數。同一路徑可能同時有具名證據與不明的操作；具名只對應所列操作，不代表整筆前後差異由它造成。</p>"""
    if peek:glance+='<section><table><thead><tr><th>監看資料夾</th><th>路徑（摘要）</th><th>直接操作證據</th></tr></thead><tbody>'+peek+'</tbody></table></section>'
    change=table([(*r[:3],human(r[3]),human(r[4]),human(r[4]-r[3])) for r in rows[:500]])
    timeline=table(s.watch.entries[-250:])
    prows=table(list(s.observed.values())[:250])
    rootio=meta["root_io_write_bytes"]
    iolabel=human(rootio) if rootio is not None else "未取得"
    warns=''.join('<li>'+esc(n)+'</li>' for n in notes)
    fmt=lambda n:human(n) if n is not None else '無法量測'
    folder_rows=[]
    for o in meta['folders']:
        check=[]
        if o['event_gaps'] or o['event_cap_dropped']:check.append(f"通知缺口 {o['event_gaps']}／上限略過 {o['event_cap_dropped']}")
        if o['snapshot_skips']:check.append(f"快照略過 {o['snapshot_skips']} 次")
        check+=o['errors']
        folder_rows.append((o['scope'],fmt(o['before_bytes']),fmt(o['after_bytes']),fmt(o['net_bytes']),
                            fmt(o['sample_peak_bytes']),o['event_count'],'；'.join(check) or '本次未偵測到通知缺口（非完整性保證）'))
    frows=table(folder_rows)
    extra_html=''
    for x in s.extras:
        xr=compare(x.before,x.final) if x.final is not None else []
        extra_html+=f'<details><summary>{esc(x.root)}｜前後差異 {len(xr)} 筆・通知 {len(x.watch.entries)} 筆</summary>'
        extra_html+=('<p>終點快照無法量測，此區不能對帳。</p>' if x.final is None else '')
        extra_html+='<section><table><thead><tr><th>變動</th><th>舊路徑</th><th>新路徑</th><th>起點</th><th>終點</th></tr></thead><tbody>'+table([(*r[:3],fmt(r[3]),fmt(r[4])) for r in xr[:250]])+'</tbody></table></section>'
        extra_html+='<section><table><thead><tr><th>時間</th><th>事件</th><th>路徑</th></tr></thead><tbody>'+table(x.watch.entries[-250:])+'</tbody></table></section></details>'
    vhtml=''
    omitted='未納入非標準本機磁碟裝置（可能為虛擬／同步磁碟）：'+', '.join(s.excluded_volumes) if s.excluded_volumes else ''
    if s.volumes:
        vrows=table([(o['volume'],fmt(o['start_free_bytes']),fmt(o['min_observed_free_bytes']),fmt(o['end_free_bytes']),
                      f"{o['valid_samples']}／{o['failed_samples']}") for o in meta['volumes']])
        vhtml=f'<h2>本機磁碟區剩餘空間（獨立取樣）</h2><p>這裡量的是整個磁碟區的剩餘空間，不掃全機檔案。下表和資料夾邏輯大小不能直接相減；差異可能在監看範圍外，也可能是配置方式不同，不能算給 Agent。</p><p>{esc(omitted)}</p><a href="volumes.csv">完整磁碟取樣 CSV</a><section><table><thead><tr><th>磁碟</th><th>起點剩餘</th><th>最低觀測剩餘</th><th>終點剩餘</th><th>成功／失敗取樣</th></tr></thead><tbody>{vrows}</tbody></table></section>'
    if not vhtml and omitted:vhtml='<p>'+esc(omitted)+'</p>'
    multlinks=('<p><a href="all-changes.csv">全部資料夾前後差異</a> · <a href="all-events.csv">全部資料夾通知</a> · <a href="all-samples.csv">全部資料夾快照</a></p>' if s.extras else '')
    stay_html=table([(o['scope'],o['path'],fmt(o['final_bytes']),fmt(o['delta_bytes'])) for o in survivors[:20]])
    gone_html=table([(o['scope'],o['path'],('已刪除；曾量到 '+fmt(o['max_observed_bytes']) if o['max_observed_bytes'] is not None else '已刪除；大小未量到'),o['deleted_at']) for o in temporaries[:20]])
    timeline_panel=render_timeline(unified)
    empty='<p class="muted">這次沒有符合條件的檔案，或證據不足。</p>'
    quick=f'<h2>這次留下與消失的檔案</h2><p>每類先顯示最大的 20 筆，完整結果可下載 CSV。</p><h3>最後留下：新增或變大的檔案（{len(survivors)} 筆）</h3>'
    quick+=('<section><table><thead><tr><th>資料夾</th><th>檔案</th><th>期末大小</th><th>增加</th></tr></thead><tbody>'+stay_html+'</tbody></table></section>' if stay_html else empty)
    quick+=f'<h3>建立後刪除的項目（{len(temporaries)} 筆）</h3>'
    quick+=('<section><table><thead><tr><th>資料夾</th><th>檔案</th><th>結果</th><th>刪除時間</th></tr></thead><tbody>'+gone_html+'</tbody></table></section>' if gone_html else empty)
    quick+='<p>暫存大小來自檔案還存在時的取樣。只看到通知、沒有量到檔案大小，或通知有缺口，都不猜；只有通知的項目可能是資料夾。<br><a href="retained.csv">完整留下檔案 CSV</a> · <a href="temporaries.csv">完整暫存檔 CSV</a></p>'
    writers_html=''
    writers_for=lambda scope,path: ', '.join(f'{name or "名稱未確認"}（PID {pid}）'
        for pid,name in sorted(names_by_file.get((str(scope).casefold(),str(path).casefold()),[]))) or '寫入者不明'
    if s.writer:
        wstate=meta['writer_trace']
        wrows=table([(ts,root,name,(program or '名稱未確認')+f'（PID {pid}）',source)
                     for ts,root,name,pid,program,source,k in writes[-350:]])
        scoped_paths=sorted({(root,name) for _,root,act,name,_ in unified if act in ('建立','修改','刪除')}|
                            {(root,name) for _,root,name,_,_,_,_ in writes})
        who_rows=table((root,name,writers_for(root,name)) for root,name in scoped_paths[:500])
        cv=wstate['coverage']
        cover=f"<p>追蹤區間（UTC）：{esc(cv.get('started_utc') or '不明')} 至 {esc(cv.get('stopped_utc') or '不明')}。範圍內的暫存證據：{esc(cv.get('scoped_bytes'))} bytes。此區間外的檔案變動不歸因。</p>" if cv else ''
        note_list=''.join('<li>'+esc(x)+'</li>' for x in [wstate['error'],*wstate['notes']] if x)
        writers_html=f'''<h2>哪個程式寫了這個檔案</h2><p>{esc(wstate['status'])}。已核對的寫入：{len(writes)} 筆；有證據的檔案路徑：{len(names_by_file)} 個。</p>{cover}
        <p>只採計能對上路徑、發出寫入的執行緒、以及成功完成訊號的操作。寫入者可能只是替別的程式工作，不能據此認定它由 Agent 指使。改名與刪除請求的證據另見「檔案操作」；通知本身不提供程式。</p>
        <ul class="warn">{note_list}</ul><p><a href="writers.csv">完整寫入證據 CSV</a></p>
        <section><table><thead><tr><th>監看資料夾</th><th>檔案／路徑</th><th>此路徑觀測到的寫入程式（最多顯示 500 列）</th></tr></thead><tbody>{who_rows}</tbody></table></section>
        <details><summary>看寫入證據時間與 PID</summary><section><table><thead><tr><th>UTC 時間</th><th>資料夾</th><th>路徑</th><th>程式</th><th>證據</th></tr></thead><tbody>{wrows}</tbody></table></section></details>'''
        ops_rows=table([(ts,kind,root,old,new_root,new,(program or '名稱未確認')+f'（PID {pid}）')
                        for ts,kind,root,old,new_root,new,pid,program in mutations[-350:]])
        writers_html+=f"""<h2>誰改名、移動或要求刪除</h2>
        <p>改名／移動 {wstate['verified_renames']} 筆；刪除請求成功 {wstate['verified_delete_requests']} 筆。
        刪除請求不等於檔案已消失：Windows 可能在關閉檔案後才移除。找不到直接證據時，操作者不明。改名僅列出原、新路徑都在監看範圍內的事件。</p>
        <p><a href="file-operations.csv">檔案操作證據 CSV</a></p>
        <section><table><thead><tr><th>UTC 時間</th><th>操作</th><th>原資料夾</th><th>原路徑</th><th>新資料夾</th><th>新路徑</th><th>程式</th></tr></thead><tbody>{ops_rows}</tbody></table></section>"""
    stats=''.join(f'<div><small>{k}</small><strong>{fmt(v)}</strong></div>' for k,v in
        [('起點',s.initial),('終點',final),('淨變動',final-s.initial if final is not None else None),('最高觀測',peak)])
    ex=('尚在執行／未取得' if code is None else str(code)) if s.proc else '未由本工具啟動'
    body=f'''<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent 工作收據</title><style>
body{{background:#121720;color:#e4ebf2;font:16px/1.6 system-ui;max-width:1100px;margin:35px auto;padding:0 16px}}
h1{{margin-bottom:0}}h2{{margin-top:28px}}small,p,.muted{{color:#b3c2d2}} .stats{{display:flex;gap:10px;flex-wrap:wrap}}
.stats div{{background:#202c3d;padding:12px 18px;border-radius:10px;flex:1;min-width:110px}}
strong{{display:block;font-size:26px}}section{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:620px}}
th,td{{border-bottom:1px solid #354354;padding:8px;text-align:left;overflow-wrap:anywhere}}
input,select{{background:#202c3d;color:#e4ebf2;border:1px solid #526580;border-radius:4px;padding:8px;font:inherit}}
.timeline-controls{{display:flex;gap:12px;flex-wrap:wrap;align-items:center}}
.timeline-controls label{{display:flex;gap:6px;align-items:center}}[hidden]{{display:none!important}}
a{{color:#8bc4ff}}.warn{{background:#2c2830;border-left:3px solid #dac390;padding:8px 25px}}
</style><h1>Agent 工作收據</h1><p>{esc(s.root)}<br>{esc(s.started)} 到 {esc(ended)}<br>
啟動程式：{esc(s.program or '外部啟動／純監看')}　PID：{esc(s.proc.pid if s.proc else '—')}　根程序結束碼：{esc(ex)}</p>
{glance}{quick}<h2>監看資料夾對帳（邏輯大小）</h2><section><table><thead><tr><th>資料夾</th><th>起點</th><th>終點</th><th>淨變動</th><th>最高觀測</th><th>通知</th><th>資料品質</th></tr></thead><tbody>{frows}</tbody></table></section>
{timeline_panel}{multlinks}{vhtml}{writers_html}<h2>主要資料夾</h2><div class="stats">{stats}</div><ul class="warn">{warns}</ul>
<p><a href="changes.csv">完整檔案差異 CSV</a> · <a href="events.csv">完整通知 CSV</a> · <a href="samples.csv">快照取樣 CSV</a> · <a href="summary.json">摘要 JSON</a> · <a href="processes.csv">觀測子程序 CSV</a></p>
<h2>觀測到的本機子程序（{len(s.observed)} 筆，最多顯示 250 筆）</h2><p>根程序 I/O 傳輸寫入量：{iolabel}（不含子程序，不是磁碟配置量）</p><section><table><thead><tr><th>觀察時間</th><th>PID</th><th>父 PID</th><th>程式</th></tr></thead><tbody>{prows}</tbody></table></section><h2>前後差異（共 {len(rows)} 筆，最多顯示 500 筆）</h2>
<section><table><thead><tr><th>變動</th><th>舊路徑</th><th>新路徑</th><th>起點</th><th>終點</th><th>差額</th></tr></thead><tbody>{change}</tbody></table></section>
<h2>最後 250 筆檔案通知（共 {len(s.watch.entries)} 筆）</h2>
<section><table><thead><tr><th>時間</th><th>事件</th><th>路徑</th></tr></thead><tbody>{timeline}</tbody></table></section>{extra_html}</html>'''
    page=dst/'receipt.html';page.write_text(body,encoding='utf-8')
    return page




def gui(ui_test=False):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    import tempfile
    app=tk.Tk();app.title('Agent 工作收據  '+VERSION);app.geometry('880x820');app.minsize(720,760)
    app.configure(bg='#161d29')
    style=ttk.Style(app);style.theme_use('clam')
    style.configure('TFrame',background='#161d29')
    style.configure('TLabel',background='#161d29',foreground='#dce6f2',font=('Microsoft JhengHei UI',11))
    style.configure('Title.TLabel',font=('Microsoft JhengHei UI',22,'bold'))
    style.configure('TButton',padding=(12,7),font=('Microsoft JhengHei UI',10))
    for c in ('TCheckbutton','TRadiobutton'):
        style.configure(c,background='#161d29',foreground='#dce6f2',font=('Microsoft JhengHei UI',10))
        style.map(c,background=[('active','#253244')])
    style.configure('TEntry',padding=7)
    frm=ttk.Frame(app,padding=22);frm.pack(fill='both',expand=True)
    scope=tk.StringVar();command=tk.StringVar();auto=tk.BooleanVar(value=True)
    mode=tk.StringVar(value='watch');volumes=tk.BooleanVar(value=False);writers=tk.BooleanVar(value=False)
    status=tk.StringVar(value='待命。先選資料夾，或按「跑跨資料夾示範」。')
    done=queue.Queue()
    history=history_records(REPORTS)
    recent=history[0].page if history else None
    state={'session':None,'busy':False,'last':recent,'exit_seen':None,'demo_dirs':[],'failed':None,'testing':ui_test}
    ttk.Label(frm,text='Agent 工作收據',style='Title.TLabel').pack(anchor='w')
    ttk.Label(frm,text='一份收據，多個資料夾。共用時間線，分辨最後留下與曾出現的檔案。').pack(anchor='w',pady=(2,14))
    latest_line=tk.StringVar(value='還沒有收據。完成一次記錄後，這裡會顯示結果。')
    latest_file=tk.StringVar()
    card=ttk.Frame(frm,padding=(10,8),style='Card.TFrame')
    style.configure('Card.TFrame',background='#202b3b')
    style.configure('Card.TLabel',background='#202b3b',foreground='#e4edf8',font=('Microsoft JhengHei UI',10))
    card.pack(fill='x',pady=(0,14))
    ttk.Label(card,text='最近一次工作',style='Card.TLabel').pack(anchor='w')
    ttk.Label(card,textvariable=latest_line,style='Card.TLabel',wraplength=620).pack(anchor='w')
    ttk.Label(card,textvariable=latest_file,style='Card.TLabel',wraplength=620).pack(anchor='w')
    shortcuts=ttk.Frame(card,style='Card.TFrame');shortcuts.pack(anchor='w',pady=(5,0))
    ttk.Button(shortcuts,text='歷史收據',command=lambda: history_dialog(app,REPORTS,APP/'Comparisons',webbrowser.open)).pack(side='left',padx=(0,7))
    ttk.Button(shortcuts,text='比對兩份收據',command=lambda: comparison_dialog(app,REPORTS,APP/'Comparisons',webbrowser.open)).pack(side='left')
    def refresh_recent():
        latest_file.set('')
        try:
            meta,overview=load_overview(state['last'])
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            latest_line.set('收據摘要無法讀取。仍可打開原始收據。');return
        summary='淨變動 '+overview_net(overview)
        if overview['known'] is None:
            latest_line.set(summary+'　｜　舊版收據，打開可看完整證據。');return
        latest_line.set(summary+f"　｜　具名證據 {overview['known']:,} 路徑　｜　程式不明 {overview['unknown']:,} 路徑")
        # Keep the most relevant directly observed example on screen.
        match=overview['files'][0] if overview['known'] and overview['files'] else None
        label=overview['status'] if not match else f"{match['path']}  ·  {match['actors']}"
        latest_file.set(label[:150]+('…' if len(label)>150 else ''))
    if recent:refresh_recent()
    ttk.Label(frm,text='1. 主要資料夾（也是啟動 Agent 的工作目錄）').pack(anchor='w')
    top=ttk.Frame(frm);top.pack(fill='x',pady=(3,8))
    scope_field=ttk.Entry(top,textvariable=scope);scope_field.pack(side='left',fill='x',expand=True)
    def pick():
        p=filedialog.askdirectory(parent=app,title='選擇主要工作資料夾')
        if p:scope.set(p)
    picker=ttk.Button(top,text='瀏覽…',command=pick);picker.pack(side='left',padx=(7,0))
    ttk.Label(frm,text='其他監看資料夾（可跨 C、D、E 槽，合計最多 8 個）').pack(anchor='w')
    extra_bar=ttk.Frame(frm);extra_bar.pack(fill='x',pady=(4,10))
    extras=tk.Listbox(extra_bar,height=4,background='#202b3b',foreground='#e4edf8',font=('Microsoft JhengHei UI',10),
                      selectbackground='#44648a',selectforeground='#ffffff',exportselection=False,highlightthickness=0)
    extras.pack(side='left',fill='x',expand=True)
    right=ttk.Frame(extra_bar);right.pack(side='left',padx=(8,0))
    def add():
        p=filedialog.askdirectory(parent=app,title='加入其他監看資料夾')
        if not p:return
        if p in extras.get(0,'end') or p==scope.get():
            status.set('這個資料夾已在清單中。');return
        if extras.size()>=7:
            status.set('最多選 8 個資料夾。');return
        extras.insert('end',p)
    def remove():
        for i in reversed(extras.curselection()):extras.delete(i)
    add_btn=ttk.Button(right,text='新增資料夾…',command=add);add_btn.pack(fill='x')
    rm_btn=ttk.Button(right,text='移除選取',command=remove);rm_btn.pack(fill='x',pady=(4,0))
    vol_box=ttk.Checkbutton(frm,text='一併取樣固定本機磁碟區剩餘空間（不掃描全機檔案）',variable=volumes)
    vol_box.pack(anchor='w',pady=(0,3))
    writers_box=ttk.Checkbutton(frm,text='辨認寫入、改名與刪除程式（需授權，最長 10 分鐘）',variable=writers)
    if LIVE_WRITER_AVAILABLE:writers_box.pack(anchor='w',pady=(0,12))
    ttk.Label(frm,text='2. 選擇記錄方式').pack(anchor='w')
    options=ttk.Frame(frm);options.pack(fill='x',pady=3)
    pure=ttk.Radiobutton(options,text='純監看（所有來源）',value='watch',variable=mode);pure.pack(side='left')
    agent=ttk.Radiobutton(options,text='啟動 Agent 並監看（仍記錄其他來源）',value='launch',variable=mode);agent.pack(side='left',padx=14)
    command_field=ttk.Entry(frm,textvariable=command);command_field.pack(fill='x',pady=(3,6))
    auto_box=ttk.Checkbutton(frm,text='根程序結束 3 秒後產出收據（獨立背景作業請改手動）',variable=auto)
    auto_box.pack(anchor='w',pady=(0,12))
    actions=ttk.Frame(frm);actions.pack(anchor='w')
    status_label=ttk.Label(frm,textvariable=status,wraplength=730)
    status_label.pack(anchor='w',pady=(20,0))
    ttk.Label(frm,text='只在工作期間記錄。報告存在工具的 Reports 資料夾，無需上傳。',wraplength=730).pack(anchor='w',pady=(7,0))
    def sync():
        running=state['session'] is not None
        ready=not running and not state['busy']
        for obj in (scope_field,picker,extras,add_btn,rm_btn,vol_box,writers_box,pure,agent,start,demo,writer_demo):
            obj.configure(state='normal' if ready else 'disabled')
        for obj in (command_field,auto_box):obj.configure(state='normal' if ready and mode.get()=='launch' else 'disabled')
        stop.configure(state='normal' if running and not state['busy'] else 'disabled')
        latest.configure(state='normal' if state['last'] else 'disabled')
    def with_worker(action,func):
        state['busy']=True;sync()
        def job():
            try:done.put((action,func(),None))
            except Exception as e:done.put((action,None,str(e)))
        threading.Thread(target=job,daemon=True).start()
    def begin():
        p=scope.get().strip();line=command.get().strip() if mode.get()=='launch' else ''
        if not p:status.set('請先選主要資料夾。');return
        if mode.get()=='launch' and not line:status.set('請輸入啟動指令，例如 codex；若自行開啟，請選「純監看」。');return
        others=extras.get(0,'end');read_vols=volumes.get();read_writers=writers.get()
        if read_writers and not messagebox.askokcancel('短時間 Windows 追蹤',
                '接下來 Windows 會詢問管理員授權，只用於最長 10 分鐘的記錄器；Agent 仍以原權限執行。\n\n記錄器會即時篩掉其他資料夾，不會寫入全機追蹤檔。資料不會上傳。要繼續嗎？',parent=app):
            return
        state['exit_seen']=None;status.set('建立起點後等待 Windows 授權系統追蹤…' if read_writers else '正在建立各資料夾起點快照…')
        def work():
            s=Session(p,line,new_console=not ui_test,extra_roots=others,track_volumes=read_vols,track_writers=read_writers);s.begin();return s
        with_worker('begun',work)
    def finish():
        if state['busy'] or not state['session']:return
        status.set('正在擷取結束快照、輸出收據…')
        with_worker('finished',state['session'].finish)
    def show():
        if state['last']:webbrowser.open(state['last'].as_uri())
    def run_demo():
        if state['session'] or state['busy']:return
        first=Path(tempfile.mkdtemp(prefix='AgentReceipt-Demo-'))
        try:second=Path(tempfile.mkdtemp(prefix='AgentReceipt-Demo-',dir=APP.anchor))
        except OSError:second=Path(tempfile.mkdtemp(prefix='AgentReceipt-Demo-'))
        state['demo_dirs']=[first,second]
        scope.set(str(second));extras.delete(0,'end');extras.insert('end',str(first));mode.set('launch')
        command.set(subprocess.list2cmdline([sys.executable,str(APP/'demo_multi.py'),str(first)]))
        auto.set(True);volumes.set(True);writers.set(False);begin()
    def run_writer_demo():
        if state['session'] or state['busy']:return
        root=Path(tempfile.mkdtemp(prefix='AgentReceipt-Demo-'))
        scope.set(str(root));extras.delete(0,'end');mode.set('launch')
        command.set(subprocess.list2cmdline([sys.executable,str(APP/'demo_writers.py')]))
        auto.set(True);volumes.set(False);writers.set(True);begin()
    start=ttk.Button(actions,text='開始記錄',command=begin);start.pack(side='left')
    stop=ttk.Button(actions,text='結束並產出',command=finish);stop.pack(side='left',padx=8)
    demo=ttk.Button(actions,text='跑跨資料夾示範',command=run_demo);demo.pack(side='left')
    writer_demo=ttk.Button(actions,text='跑寫入與檔案操作示範',command=run_writer_demo)
    if LIVE_WRITER_AVAILABLE:writer_demo.pack(side='left',padx=(8,0))
    latest=ttk.Button(actions,text='打開最新收據',command=show);latest.pack(side='left',padx=8)
    mode.trace_add('write',lambda *_:sync());sync()
    def heartbeat():
        try:
            action,data,error=done.get_nowait()
            state['busy']=False
            if error:
                status.set('無法完成：'+error);state['failed']=error
                if action=='finished':state['session']=None
                if ui_test:app.after(50,app.destroy)
            elif action=='begun':
                state['session']=data
                if data.launch_error:status.set('指令沒啟動：'+data.launch_error+'；可自行啟動，或按結束。')
                else:status.set('記錄中。可以切換視窗，但請不要關閉工具。')
            else:
                state['session']=None;state['last']=data;state['made']=data
                refresh_recent()
                status.set('收據已儲存：'+str(data))
                if ui_test:app.after(50,app.destroy)
            sync()
        except queue.Empty:pass
        s=state['session']
        if s and not state['busy']:
            watchers=[s.watch,*[e.watch for e in s.extras]]
            if not s.launch_error:
                status.set(f'記錄中：{len(watchers)} 個目錄、{len(s.volumes)} 個磁碟區｜{sum(len(w.entries) for w in watchers):,} 筆通知。'+
                           (' 已偵測到通知缺口或監看錯誤。' if any(w.loss or w.cap or w.error for w in watchers) else '')+((' 寫入追蹤：'+s.writer.error) if s.writer and s.writer.error else ''))
            if mode.get()=='launch' and auto.get() and s.proc and s.proc.poll() is not None:
                if state['exit_seen'] is None:state['exit_seen']=time.monotonic()
                if time.monotonic()-state['exit_seen']>=3:finish()
        app.after(160,heartbeat)
    def close_app():
        if state['session'] or state['busy']:
            messagebox.showinfo('記錄尚未結束','請先按「結束並產出」，等收據存檔後再關閉。')
        else:app.destroy()
    app.protocol('WM_DELETE_WINDOW',close_app);app.after(160,heartbeat)
    if ui_test:app.after(250,demo.invoke);app.after(35000,app.destroy)
    app.mainloop()
    if ui_test:
        try:
            if not state.get('made'):raise RuntimeError(state['failed'] or 'UI demonstration did not complete')
            if '程式不明' not in latest_line.get() or '淨變動' not in latest_line.get():
                raise RuntimeError('GUI did not refresh the latest receipt card')
            print('UI_OVERVIEW='+latest_line.get()+' | '+latest_file.get())
            print('UI_RESULT='+str(state['made']))
        finally:
            for root in state['demo_dirs']:
                for name in ('sample-artifact.bin','sample-temporary.bin'):
                    p=root/name
                    if p.is_file():p.unlink()
                if root.is_dir() and not any(root.iterdir()):root.rmdir()


def main():
    p=argparse.ArgumentParser(description='Local Windows task receipt')
    p.add_argument('--folder');p.add_argument('--command',default='');p.add_argument('--duration',type=float,default=0)
    p.add_argument('--ui-test',action='store_true');p.add_argument('--watch',action='append',default=[]);p.add_argument('--volumes',action='store_true')
    p.set_defaults(writers=False)
    if LIVE_WRITER_AVAILABLE:
        p.add_argument('--writers',action='store_true')
    a=p.parse_args()
    if not a.folder:
        gui(a.ui_test);return
    if a.duration<0 or (not a.command and not a.duration):p.error('CLI mode requires --command or a positive --duration')
    s=Session(a.folder,a.command,extra_roots=a.watch,track_volumes=a.volumes,track_writers=a.writers);s.begin()
    try:
        if a.duration:time.sleep(a.duration)
        elif s.proc:s.proc.wait();time.sleep(0.35)
    finally:result=s.finish()
    print(str(result))
    if s.launch_error:raise RuntimeError(s.launch_error)
if __name__=='__main__':main()













