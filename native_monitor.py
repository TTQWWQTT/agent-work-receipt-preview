import csv,json,sys,threading
from pathlib import Path
from datetime import datetime
import receipt
DATA = Path(sys.executable).resolve().parent if getattr(sys,'frozen',False) else Path(__file__).resolve().parent
ASSETS = Path(__file__).resolve().parent
VERSION = '0.4.7-public-preview'
receipt.VERSION = VERSION
receipt.REPORTS = DATA/'Reports'
class Monitor:
    def __init__(self):
        self.lock=threading.RLock()
        self.session=None
        self.final_path=None
        self.receipts={}
        self.status='idle'
        self.error=None
        self.revision=0
    def start(self,raw,track_writers=False):
        if not isinstance(raw,str) or not raw or len(raw)>1024 or not Path(raw).is_absolute():
            raise ValueError('請輸入完整的本機資料夾路徑。')
        if raw.startswith(('\\\\','//')):
            raise ValueError('測試版只接受本機資料夾。')
        with self.lock:
            if self.status in ('recording','starting','finishing'): raise ValueError('目前已有一輪正在處理。')
            self.status='starting';self.error=None;self.final_path=None;self.session=None;self.revision+=1
        try:
            root=receipt.select_roots([raw])[0]
            product = next((d for d in DATA.parents if d.name.casefold()=='agentworkreceipt-0.2'),DATA)
            if any(root.is_relative_to(d) or d.is_relative_to(root) for d in {DATA,product}):
                raise ValueError('不能監看工具、測試版收據或其上層資料夾。')
            sess=receipt.Session(root,track_writers=track_writers)
            sess.begin()
            if sess.watch.error:
                raise RuntimeError(sess.watch.error)
        except Exception as e:
            if 'sess' in locals() and hasattr(sess,'sampler'):
                sess.stop.set();sess.watch.finish()
            with self.lock:self.status='error';self.error=str(e);self.revision+=1
            return
        with self.lock:self.session=sess;self.status='recording';self.revision+=1
    def finish(self):
        with self.lock:
            if self.status!='recording':raise ValueError('目前沒有可結束的錄製。')
            sess=self.session;self.status='finishing';self.revision+=1
        try:
            dest=sess.finish()
        except Exception as e:
            with self.lock:self.status='error';self.error=str(e);self.revision+=1
            return
        with self.lock:
            self.final_path=Path(dest)
            self.receipts[self.final_path.parent.name]=self.final_path.parent
            self.status='complete';self.revision+=1
    def state(self):
        with self.lock:
            s=self.session
            out=dict(status=self.status,error=self.error,revision=self.revision,scope=str(s.root) if s else None,
                     events=[],samples=[],total=0,notification_count=0,landed=[],report=False,gaps=0,capped=0,skips=0,
                     net=None,largest_temp=None,trace=None,problem=None,elapsed=None,started=None)
            if s is None:return out
            if s.writer:
                out['trace']={'status':s.writer.status,'error':s.writer.error,'verified_events':None}
            current=list(s.watch.entries)
            samples=list(s.samples)
            out.update(total=len(current),notification_count=len(current),gaps=s.watch.loss,capped=s.watch.cap,skips=s.skips,
                       problem=s.watch.error or s.sample_error,started=s.started,
                       elapsed=max(0,(datetime.now().astimezone()-datetime.fromisoformat(s.started)).total_seconds()))
            out['events']=[{'at':t,'kind':action,'path':path,'program':None,'proof':'Windows 目錄通知','source':'notification'} for t,action,path in current[-500:]]
            # No interpolation: points are logical-size snapshots; net is final only if end snapshot succeeded.
            out['samples']=[{'at':t,'delta':v-s.initial} for t,v in samples[-720:]]
            if self.final_path:
                folder=self.final_path.parent
                meta=json.loads((folder/'summary.json').read_text(encoding='utf8'))
                out.update(report=folder.name,net=meta['net_bytes'],notification_count=meta['event_count'],
                           elapsed=max(0,(datetime.fromisoformat(meta['end'])-datetime.fromisoformat(s.started)).total_seconds()))
                with (folder/'retained.csv').open(encoding='utf-8-sig',newline='') as f:
                    out['landed']=[{'path':row[1][1:] if row[1].startswith(("'=","'+","'-","'@")) else row[1],'delta':int(row[3])} for row in list(csv.reader(f))[1:21]]
                with (folder/'temporaries.csv').open(encoding='utf-8-sig',newline='') as f:
                    values=[int(row[4]) for row in list(csv.reader(f))[1:] if row[4]]
                out['largest_temp']=max(values,default=None)
                out['trace']=meta.get('writer_trace') if s.writer else None
                writes=s.writer.data if s.writer else []
                for at,scope,path,pid,program,proof,requested in writes:
                    if Path(scope)!=s.root:continue
                    actor = ('System（原始來源不明）' if str(pid)=='4' else
                             program if program and '未證實' not in program else '名稱未確認')
                    out['events'].append(dict(at=at,kind='寫入（ETW）',path=path,
                        program=f'{actor} · PID {pid}',proof=f'{proof}｜寫入請求 {receipt.human(requested)}（不是檔案淨增）',
                        source='etw'))
                out['events'].sort(key=lambda e:datetime.fromisoformat(e['at']).timestamp())
                out['total']+=len(writes)
                out['events']=out['events'][-500:]
            return out
