
import ctypes,csv,json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from desktop_native import Window
import receipt,writer_evidence
from writer_evidence import WriterTrace,unix_100ns

class NativeWriterTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='ReceiptNativeTest-')
        self.addCleanup(self.temp.cleanup)
        self.parent=Path(self.temp.name)
        self.scope=self.parent/'watch';self.scope.mkdir()
        self.p=patch.object(receipt,'REPORTS',self.parent/'Reports');self.p.start()
        self.addCleanup(self.p.stop)
        can_mock=patch('desktop_native.LIVE_WRITER_AVAILABLE',True)
        can_mock.start();self.addCleanup(can_mock.stop)
        self.w=tk.Tk();self.ui=Window(self.w)
        self.addCleanup(self.w.destroy)
        self.w.update()
        self.ui.folder.set(str(self.scope))
        self.ui.trace_toggle.invoke()
        self.assertTrue(self.ui.trace_enabled.get())

    def pump(self,condition,timeout=15):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            self.w.update()
            if condition():return
            time.sleep(.03)
        self.fail(str((self.ui.data,self.ui.result)))

    def run_trace(self, lost=0, deny=False):
        def startup(tr):
            tr.directory=self.parent/'mock-scoped';tr.directory.mkdir()
            if deny:
                tr.status='未啟動'
                tr.error='Windows 未允許系統追蹤（5）。'
                return
            tr.status='fixture'
            t=receipt.stamp()
            tr.history={222:[(unix_100ns(t)-10,'fixture-writer.exe')]}
            scope=str(self.scope)
            rows=[dict(id=12,scope=scope,path='named.txt',object=10,irp=101),
                  dict(id=24,irp=101,status=0),
                  dict(id=16,object=10,irp=102,tid=11,issue=11,pid=222,size=3,time=t),
                  dict(id=24,irp=102,status=0),
                  dict(id=16,object=10,irp=103,tid=11,issue=11,pid=4,size=2,time=t),
                  dict(id=24,irp=103,status=0)]
            (tr.directory/'scoped.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows),encoding='utf8')
            (tr.directory/'final.json').write_text(json.dumps(dict(ok=True,reason='手動結束',lost=lost,
                log_buffers_lost=0,realtime_buffers_lost=0,rows=len(rows),capped=False,started_utc=t,
                stopped_utc=receipt.stamp())),encoding='utf8')
        with patch.object(WriterTrace,'start',startup), patch.object(WriterTrace,'scan',lambda *_:None):
            self.ui.start.invoke()
            self.pump(lambda:self.ui.data['status']=='recording' and not self.ui.busy)
            (self.scope/'named.txt').write_bytes(b'abc')
            (self.scope/'nearby.txt').write_bytes(b'12345')
            self.pump(lambda:{e['path'] for e in self.ui.data['events']}>={'named.txt','nearby.txt'})
            self.assertEqual(self.ui.data['notification_count'],self.ui.data['total'])
            self.ui.stop.invoke()
            self.pump(lambda:self.ui.data['status']=='complete' and not self.ui.busy)
        self.assertFalse((self.parent/'mock-scoped').exists())
        data=self.ui.data
        self.assertEqual(data['net'],8)
        self.assertTrue(all(e['program'] is None for e in data['events'] if e['source']=='notification'))
        event_rows=[e for e in data['events'] if e['source']=='etw']
        verified=not lost and not deny
        self.assertEqual(len(event_rows),2 if verified else 0)
        summary=json.loads((self.ui.monitor.final_path.parent/'summary.json').read_text(encoding='utf8'))
        self.assertEqual(data['notification_count'],summary['event_count'])
        self.assertEqual(data['total'],summary['event_count']+len(event_rows))
        self.assertEqual(self.ui.values[2].cget('text'),str(summary['event_count']))
        self.assertEqual(self.ui.values[3].cget('text'),'2 筆' if verified else '未確認')
        if verified:
            self.assertTrue(all(e['path']=='named.txt' for e in event_rows))
            self.assertTrue(any('System（原始來源不明）' in e['program'] for e in event_rows))
            self.ui.query.set('fixture-writer.exe')
            self.assertEqual(len(self.ui.index),1)
            self.ui.tree.selection_set(next(iter(self.ui.index)))
            self.ui.proof()
            self.assertIn('PID 222',self.ui.detail.cget('text'))
        else:
            self.assertTrue(data['trace']['error'])
            self.assertIn('一般監看紀錄仍可使用',self.ui.message.get())
        panel,t=self.ui.latest()
        self.w.update()
        descriptions=[t.item(i,'values')[-1] for i in t.get_children()]
        self.assertEqual(any('fixture-writer.exe' in x for x in descriptions),verified)
        panel.destroy()

    def test_notification_cap_is_visible_even_when_final_snapshot_is_accurate(self):
        self.ui.trace_toggle.invoke()
        with patch.object(receipt,'EVENT_LIMIT',1):
            self.ui.start.invoke()
            self.pump(lambda:self.ui.data['status']=='recording' and not self.ui.busy)
            (self.scope/'a.txt').write_bytes(b'abc')
            (self.scope/'b.txt').write_bytes(b'defg')
            self.pump(lambda:self.ui.data['capped']>0)
            self.ui.stop.invoke()
            self.pump(lambda:self.ui.data['status']=='complete' and not self.ui.busy)
        self.assertEqual(self.ui.data['net'],7)
        self.assertEqual(self.ui.data['notification_count'],1)
        self.assertEqual(self.ui.values[3].cget('text'),'未啟用')
        self.assertIn('紀錄不完整',self.ui.cover.get())
        panel,_=self.ui.latest()
        self.assertTrue(any(isinstance(x,tk.Label) and '紀錄不完整' in x.cget('text') for frame in panel.winfo_children() for x in frame.winfo_children()))
        panel.destroy()

    def test_valid_evidence_never_attributed_to_nearby_file_or_notifications(self):
        self.run_trace()
    def test_denial_keeps_recording_and_cleans_staging(self):
        self.run_trace(deny=True)
    def test_dropped_events_hide_unreliable_attribution(self):
        self.run_trace(lost=1)
    def test_public_trace_request_does_not_leave_trace_files(self):
        tr=WriterTrace([self.scope],None,None,None,None)
        tr.start()
        tr.finish()
        self.assertFalse(tr.helper_launched)
        self.assertEqual(tr.data,[])
        self.assertIsNone(tr.directory)
        self.assertTrue(tr.error)

    def test_public_cli_does_not_accept_live_writer_switch(self):
        import subprocess,sys
        result=subprocess.run([sys.executable,str(receipt.APP/'receipt.py'),'--writers'],
                              capture_output=True,timeout=15)
        self.assertEqual(result.returncode,2)
        self.assertIn(b'--writers',result.stderr)

if __name__=='__main__':unittest.main()

