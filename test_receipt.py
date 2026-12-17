
import csv, json, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path
import receipt


class OverviewTests(unittest.TestCase):
    def test_timeline_escape_order_and_kind(self):
        events=[('1','A','建立','<test>.txt',''),('2','A','寫入（ETW）','<test>.txt','python.exe'),
                ('3','B','刪除請求成功（ETW）','x','pwsh.exe')]
        html=receipt.render_timeline(events)
        self.assertIn('data-kind="notice"',html)
        self.assertIn('data-kind="write"',html)
        self.assertIn('data-kind="delete"',html)
        self.assertIn('&lt;test&gt;.txt',html)
        self.assertNotIn('<test>',html)
        self.assertLess(html.index('pwsh.exe'),html.index('python.exe'))
    def test_timeline_browser_limit_is_visible(self):
        events=[(str(t),'A','修改',f'item-{t}.txt','') for t in range(receipt.TIMELINE_LIMIT+2)]
        html=receipt.render_timeline(events)
        self.assertNotIn('item-0.txt',html)
        self.assertIn('item-2.txt',html)
        self.assertIn('更早事件請查 CSV',html)
        self.assertEqual(html.count('data-kind="notice"'),receipt.TIMELINE_LIMIT)

    def test_two_scopes_casefold_and_mixed_writers(self):
        m={'folders':[{'net_bytes':21},{'net_bytes':-8}], 'writer_trace':{'enabled':True,'status':'驗證完成'}}
        e=receipt.receipt_overview(m,
            [('C:\\A','修改','same.txt','same.txt',9,30),('E:\\B','刪除','same.txt','',8,0)],
            [('c:\\a','SAME.TXT'),('E:\\B','scratch.bin')],
            [('',r'c:\a','SAME.TXT',41,'pwsh.exe','',3),('',r'C:\A','same.txt',42,'python.exe','',4)],[])
        self.assertEqual((e['net'],e['known'],e['unknown']),(13,1,2))
        self.assertIn('pwsh.exe（PID 41）',e['files'][0]['actors'])
        self.assertIn('python.exe（PID 42）',e['files'][0]['actors'])
        self.assertTrue(all('程式不明' in f['actors'] for f in e['files'][1:]))
    def test_system_write_does_not_prove_original_writer(self):
        e=receipt.receipt_overview({'net_bytes':1},(),(),
            [('', 'A', 'x', 4, 'System', '', 1)], ())
        self.assertEqual((e['known'],e['unknown']),(0,1))
        self.assertIn('原始程式不明',e['files'][0]['actors'])
    def test_partial_snapshot_never_claims_full_total(self):
        m={'folders':[{'net_bytes':5},{'net_bytes':None,'errors':['測試']}],
           'writer_trace':{'enabled':True,'status':'停止','coverage':{'capped':True}}}
        e=receipt.receipt_overview(m,(),[('A','x')],(),())
        self.assertEqual(receipt.overview_net(e),'+5 B（僅已量測資料夾）')
        self.assertIn('追蹤未涵蓋全部變動',e['status'])
        self.assertEqual(e['unknown'],1)
    def test_old_receipt_does_not_invent_process_counts(self):
        with tempfile.TemporaryDirectory() as temp:
            page=Path(temp,'receipt.html')
            page.with_name('summary.json').write_text('{"version":"0.2.7","net_bytes":123}',encoding='utf8')
            _,e=receipt.load_overview(page)
            self.assertIsNone(e['known'])
            self.assertIsNone(e['unknown'])
            self.assertEqual(receipt.overview_net(e),'+123 B')
    def test_rename_and_delete_request_keep_exact_action(self):
        e=receipt.receipt_overview({'net_bytes':0},(),(),
            (),[('','改名／移動','a','x','a','y',12,'editor.exe'),('','刪除請求成功','a','y','','',13,'')])
        self.assertEqual(e['known'],2)
        self.assertIn('改名／移動：editor.exe',e['files'][0]['actors'])
        self.assertIn('刪除請求成功：程式名稱不明',e['files'][1]['actors'])

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.work=tempfile.TemporaryDirectory(prefix='AgentReceipt-Test-')
        self.out=tempfile.TemporaryDirectory(prefix='AgentReceipt-Reports-Test-')
        self.root=Path(self.work.name);self.saved=receipt.REPORTS
        receipt.REPORTS=Path(self.out.name)
    def tearDown(self):
        receipt.REPORTS=self.saved;self.work.cleanup();self.out.cleanup()
    def read(self,p):
        return json.loads((p.parent/'summary.json').read_text(encoding='utf-8'))
    def csv(self,p,name):
        with (p.parent/name).open(encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
    def test_full_demo(self):
        s=receipt.Session(self.root,subprocess.list2cmdline([sys.executable,str(receipt.APP/'demo_task.py')]))
        s.begin()
        try:self.assertEqual(s.proc.wait(timeout=15),0);time.sleep(.25)
        finally:p=s.finish()
        m=self.read(p);changes=self.csv(p,'changes.csv');ev=self.csv(p,'events.csv')
        self.assertEqual(m['overview']['net'],8*1024**2)
        self.assertEqual(m['overview']['known'],0)
        self.assertGreaterEqual(m['overview']['unknown'],2)
        rendered=p.read_text(encoding='utf-8')
        self.assertLess(rendered.index('這次工作一眼看懂'),rendered.index('這次留下與消失'))
        self.assertEqual(m['net_bytes'],8*1024**2)
        self.assertEqual(m['sample_peak_bytes'],12*1024**2)
        self.assertEqual(m['exit_code'],0)
        self.assertEqual(len(changes),1)
        self.assertEqual(changes[0]['新路徑'],'artifact-final.bin')
        self.assertTrue(any(x['路徑']=='scratch.bin' and x['Windows 通知']=='刪除' for x in ev))
        self.assertIn('不能歸因',p.read_text(encoding='utf-8'))
    def test_external_and_out_of_scope(self):
        s=receipt.Session(self.root);s.begin()
        outside=Path(self.out.name,'outside.bin')
        try:
            subprocess.run([sys.executable,'-c','from pathlib import Path; Path("external.bin").write_bytes(b"x"*17)'],cwd=self.root,check=True,timeout=15)
            outside.write_bytes(b'x'*44)
            time.sleep(.3)
        finally:p=s.finish()
        m=self.read(p)
        self.assertIsNone(m['program']);self.assertEqual(m['net_bytes'],17)
        self.assertNotIn('outside.bin',(p.parent/'events.csv').read_text(encoding='utf-8-sig'))
    def test_missing_program_reports_failure(self):
        s=receipt.Session(self.root,'agent-work-receipt-this-command-does-not-exist');s.begin()
        p=s.finish();m=self.read(p)
        self.assertTrue(s.launch_error);self.assertIn('任務未啟動',' '.join(m['notes']))
    def test_rename_and_overwrite_accounting(self):
        f=self.root/'from';f.write_bytes(b'abc');g=self.root/'over';g.write_bytes(b'longer')
        s=receipt.Session(self.root);s.begin()
        f.rename(self.root/'to');g.write_bytes(b'xx')
        time.sleep(.2);p=s.finish()
        m=self.read(p);self.assertEqual(m['net_bytes'],-4)
        changes=self.csv(p,'changes.csv')
        self.assertEqual(sorted(x['變動'] for x in changes),['修改／替換','可能更名／移動'])
    def test_reject_unsafe_scope_and_escape_html(self):
        with self.assertRaises(ValueError):receipt.Session(receipt.APP)
        s=receipt.Session(self.root);s.begin()
        (self.root/'&notes.csv').write_text('hello')
        (self.root/'=formula.csv').write_text('hello')
        p=s.finish()
        self.assertIn('&amp;notes.csv',p.read_text(encoding='utf-8'))
        self.assertIn("'=formula.csv",(p.parent/'changes.csv').read_text(encoding='utf-8-sig'))
    def test_observed_child_is_reported_without_file_attribution(self):
        script='import subprocess,sys; subprocess.run([sys.executable,"-c","import time; time.sleep(1.4)"],check=True)'
        s=receipt.Session(self.root,subprocess.list2cmdline([sys.executable,'-c',script]))
        s.begin()
        try:self.assertEqual(s.proc.wait(timeout=12),0)
        finally:p=s.finish()
        self.assertGreaterEqual(self.read(p)['observed_children'],1)
        self.assertTrue(any(x['父 PID']==str(s.proc.pid) for x in self.csv(p,'processes.csv')))

    def test_multiple_roots_and_volume_evidence_are_separate(self):
        with tempfile.TemporaryDirectory(prefix='AgentReceipt-Test-Extra-') as another:
            q=Path(another)
            s=receipt.Session(self.root,extra_roots=[q],track_volumes=True)
            s.begin()
            try:
                (self.root/'artifact').write_bytes(b'a'*512)
                (q/'temp').write_bytes(b'b'*1024)
                time.sleep(2.7)
                (q/'temp').unlink()
                time.sleep(.3)
            finally:p=s.finish()
            m=self.read(p)
            self.assertEqual([x['net_bytes'] for x in m['folders']],[512,0])
            self.assertEqual(m['folders'][1]['sample_peak_bytes'],1024)
            self.assertTrue(m['volumes'])
            self.assertTrue(all(v['valid_samples']>=2 for v in m['volumes']))
            all_ev=self.csv(p,'all-events.csv')
            self.assertTrue(any(x['監看範圍']==str(q) and x['Windows 通知']=='刪除' for x in all_ev))
    def test_overlapping_roots_fail_before_monitor_starts(self):
        child=self.root/'nested';child.mkdir()
        for overlap in (child,self.root):
            with self.assertRaisesRegex(ValueError,'重複或互相包含'):
                receipt.Session(self.root,extra_roots=[overlap])
    def test_extra_gap_is_visible_even_when_snapshot_recovers_file(self):
        with tempfile.TemporaryDirectory(prefix='AgentReceipt-Test-Gap-') as another:
            q=Path(another)
            s=receipt.Session(self.root,extra_roots=[q]);s.begin()
            try:
                (q/'known-by-snapshot').write_bytes(b'12345')
                s.extras[0].watch.loss=1
            finally:p=s.finish()
            m=self.read(p)
            self.assertEqual(m['folders'][1]['net_bytes'],5)
            self.assertEqual(m['folders'][1]['event_gaps'],1)
            self.assertIn('通知缺口 1',p.read_text(encoding='utf-8'))
            self.assertEqual(m['volumes'],[])
    def test_unavailable_terminal_root_is_unknown_not_zero(self):
        with tempfile.TemporaryDirectory(prefix='AgentReceipt-Test-Missing-') as another:
            q=Path(another)/'workspace';q.mkdir()
            (q/'example').write_bytes(b'a')
            s=receipt.Session(self.root,extra_roots=[q]);s.begin()
            (q/'example').unlink();q.rmdir()
            p=s.finish()
            m=self.read(p)
            self.assertIsNone(m['folders'][1]['net_bytes'])
            self.assertIn('終點快照無法量測',p.read_text(encoding='utf-8'))


    def test_report_combines_retained_and_observed_temporary_size(self):
        with tempfile.TemporaryDirectory(prefix='AgentReceipt-Test-Timeline-') as another:
            q=Path(another)
            s=receipt.Session(self.root,extra_roots=[q]);s.begin()
            try:
                (self.root/'artifact.bin').write_bytes(b'x'*(1024**2))
                temp=q/'temp.bin';temp.write_bytes(b'y'*(3*1024**2))
                time.sleep(2.8)
                temp.unlink()
                time.sleep(.25)
            finally:p=s.finish()
            stay=self.csv(p,'retained.csv');gone=self.csv(p,'temporaries.csv');timeline=self.csv(p,'timeline.csv')
            self.assertTrue(any(r['相對路徑']=='artifact.bin' and int(r['期末 bytes'])==1024**2 for r in stay))
            self.assertTrue(any(r['相對路徑']=='temp.bin' and int(r['最高觀測 bytes（空白＝未量到）'])==3*1024**2 for r in gone))
            self.assertTrue(any(r['監看資料夾']==str(q) and r['通知']=='刪除' and '3.00 MiB' in r['大小與結果'] for r in timeline))
            self.assertEqual([r['時間'] for r in timeline],sorted(r['時間'] for r in timeline))
    def test_lifecycle_shows_unknown_for_short_or_reused_path(self):
        from types import SimpleNamespace
        meter=receipt.FileEvidence()
        events=[('1','建立','same'),('2','刪除','same'),('3','建立','same')]
        meter.measure({'same':(30,0,1,0)},events,3,3,'4')
        events.extend([('5','刪除','same'),('6','建立','same')])
        # The next notification hits while the scan is running. Do not attach its data.
        events.extend([('7','刪除','same')])
        meter.measure({'same':(999,0,2,0)},events,5,6,'8')
        stub=SimpleNamespace(entries=events,loss=0,cap=0,error=None)
        out=meter.finish(stub)
        self.assertEqual([(i,n) for i,b,d,p,n,t in out],[(1,None),(3,30),(5,None)])
        # A notification gap invalidates the size/lifespan join, not the event list.
        stub.loss=1
        self.assertEqual([n for i,b,d,p,n,t in meter.finish(stub)],[None,None,None])
    def test_rename_is_not_a_deleted_temporary(self):
        from types import SimpleNamespace
        meter=receipt.FileEvidence()
        events=[('1','建立','old'),('2','更名前','old'),('2','更名後','new'),('3','刪除','new')]
        self.assertEqual(meter.finish(SimpleNamespace(entries=events,loss=0,cap=0,error=None)),[])


    def test_writer_evidence_proves_two_pids_only_after_successful_writes(self):
        from writer_evidence import evidence,unix_100ns
        t='2026-12-15T12:00:00.0000000Z'
        history={10:[(unix_100ns(t)-100,'python.exe'),(unix_100ns(t)+999,'reused.exe')],
                 11:[(unix_100ns(t)-100,'powershell.exe')]}
        ev=[{'id':12,'object':'0x22','irp':'0x01','scope':r'E:\Scratch','path':'same.bin'},
            {'id':24,'irp':'0x01','status':'0x0'},
            {'id':16,'object':'0x22','irp':'0x02','size':10,'pid':10,'tid':3,'issue':3,'time':t},
            {'id':24,'irp':'0x02','status':0},
            {'id':16,'object':'0x22','irp':'0x03','size':30,'pid':11,'tid':9,'issue':9,'time':t},
            {'id':24,'irp':'0x03','status':0},
            {'id':16,'object':'0x22','irp':'0x04','size':12,'pid':12,'tid':4,'issue':5,'time':t},
            {'id':24,'irp':'0x04','status':0},
            {'id':16,'object':'0x22','irp':'0x05','size':12,'pid':12,'tid':4,'issue':4,'time':t},
            {'id':24,'irp':'0x05','status':'0xc0000022'},
            {'id':14,'object':'0x22'},
            {'id':16,'object':'0x22','irp':'0x06','size':12,'pid':12,'tid':4,'issue':4,'time':t},
            {'id':24,'irp':'0x06','status':0}]
        rows,_=evidence(ev,history)
        self.assertEqual([(r[3],r[4]) for r in rows],[(10,'python.exe'),(11,'powershell.exe')])
        self.assertEqual(evidence(ev,history,healthy=False)[0],[])
    def test_optional_writer_recorder_denied_keeps_normal_receipt(self):
        s=receipt.Session(self.root,track_writers=True)
        # Simulate denial at the OS boundary; never request elevation from a unit test.
        def deny():
            s.writer.error='Windows 未允許系統追蹤'
            s.writer.status='未啟動'
        s.writer.start=deny
        s.begin()
        (self.root/'foo.bin').write_bytes(b'123')
        p=s.finish();m=self.read(p)
        self.assertEqual(m['net_bytes'],3)
        self.assertEqual(m['writer_trace']['verified_events'],0)
        self.assertIn('寫入者不明',p.read_text(encoding='utf-8'))
        self.assertEqual(self.csv(p,'writers.csv'),[])
    def test_writer_report_never_labels_same_time_unrelated_paths(self):
        s=receipt.Session(self.root,track_writers=True)
        def fake():
            s.writer.error=None
            s.writer.status='fixture'
        s.writer.start=fake
        s.writer.finish=lambda:setattr(s.writer,'data',[('2026-12-15T12:00:00Z',str(self.root),'actual.bin',54,'known.exe','fixture',5)])
        s.begin()
        (self.root/'actual.bin').write_bytes(b'12345')
        (self.root/'other.bin').write_bytes(b'12345')
        time.sleep(.3)
        p=s.finish()
        body=p.read_text(encoding='utf-8')
        self.assertIn('<td>actual.bin</td><td>known.exe（PID 54）</td>',body)
        self.assertIn('<td>other.bin</td><td>寫入者不明</td>',body)
    def test_nt_path_filter_rejects_prefix_and_traversal(self):
        from writer_evidence import scope_path
        roots=[r'E:\Scratch'];map=[(r'\Device\HarddiskVolume6','E:')]
        self.assertEqual(scope_path(r'\Device\HarddiskVolume6\Scratch\x',roots,map),(roots[0],'x'))
        self.assertIsNone(scope_path(r'\Device\HarddiskVolume6\Scratch2\x',roots,map))
        self.assertIsNone(scope_path(r'E:\Scratch\..\other.txt',roots,map))

    def test_file_operations_use_actor_and_success_not_original_writer(self):
        from writer_evidence import evidence,unix_100ns
        t='2026-12-15T12:00:00.0000000Z'
        scope=str(self.root)
        hist={10:[(unix_100ns(t)-100,'python.exe')],11:[(unix_100ns(t)-100,'powershell.exe')]}
        def op(i,obj,irp,pid,cls,**other):
            return dict(id=i,object=obj,irp=irp,pid=pid,tid=31,issue=31,**{'class':cls},time=t,**other)
        def done(irp,status=0):return dict(id=24,irp=irp,status=status)
        def opened(obj,irp,name):return [dict(id=12,object=obj,irp=irp,scope=scope,path=name),done(irp)]
        events=[*opened(71,1,'old.bin'),*opened(72,2,'old.bin'),
                op(16,71,3,10,0,size=9),done(3),
                op(19,71,4,11,10),op(27,71,4,11,10,scope=scope,path='new.bin'),done(4),
                op(16,72,15,10,0,size=100),done(15),
                op(26,71,5,11,13,scope=scope,path='new.bin'),done(5)]
        mutations=[]
        writes,loss=evidence(events,hist,operations=mutations)
        self.assertEqual([(r[2],r[3]) for r in writes],[('old.bin',10)])
        self.assertEqual([(r[1],r[3],r[5],r[6],r[7]) for r in mutations],
            [('改名／移動','old.bin','new.bin',11,'powershell.exe'),('刪除請求成功','new.bin','',11,'powershell.exe')])
        self.assertEqual(loss,0)
        pending=[*opened(1,11,'another.bin'),op(19,1,12,11,10),done(12),
                 op(27,1,12,11,10,scope=scope,path='renamed.bin')]
        rows=[]
        evidence(pending,hist,operations=rows)
        self.assertEqual([r[5] for r in rows],['renamed.bin'])
        rejected=[*opened(1,11,'x.bin'),op(27,1,12,11,10,scope=scope,path='y.bin'),done(12,0xc0000022),
                  op(19,1,13,11,10),done(13),
                  op(27,1,13,4,10,scope=scope,path='z.bin'),
                  op(26,1,14,11,13,scope=scope,path='nope.bin'),done(14),
                  op(18,1,15,11,13,extra=0),done(15)]
        rows=[]
        evidence(rejected,hist,operations=rows)
        self.assertEqual(rows,[])

    def test_file_operations_export_actor_and_both_paths(self):
        s=receipt.Session(self.root,track_writers=True)
        s.writer.start=lambda:None
        s.writer.finish=lambda:setattr(s.writer,'operations',[
                ('2026-12-15T12:00:00Z','改名／移動',str(self.root),'a.bin',str(self.root),'b.bin',11,'actor.exe'),
                ('2026-12-15T12:00:01Z','刪除請求成功',str(self.root),'c.bin','','',11,'actor.exe')])
        s.begin()
        p=s.finish();m=self.read(p)
        self.assertEqual(m['writer_trace']['verified_renames'],1)
        self.assertEqual(m['writer_trace']['verified_delete_requests'],1)
        rows=self.csv(p,'file-operations.csv')
        self.assertEqual((rows[0]['原相對路徑'],rows[0]['新相對路徑'],rows[0]['程式']),('a.bin','b.bin','actor.exe'))
        html=p.read_text(encoding='utf-8')
        self.assertIn('a.bin → b.bin',html)
        self.assertIn('actor.exe（PID 11）',html)

    def test_live_receipt_retains_coverage_and_never_attributes_through_loss(self):
        from tempfile import mkdtemp
        from writer_evidence import WriterTrace
        import json
        t='2026-12-15T12:00:00.0000000Z'
        s=str(self.root)
        ev=[dict(id=12,scope=s,path='checked.bin',object=10,irp=101),
            dict(id=24,irp=101,status=0),
            dict(id=16,object=10,irp=102,tid=11,issue=11,pid=22,size=7,time=t),
            dict(id=24,irp=102,status=0)]
        final=dict(ok=True,reason='手動結束',lost=0,log_buffers_lost=0,realtime_buffers_lost=0,
                   scoped_bytes=0,rows=len(ev),capped=False,started_utc=t,
                   stopped_utc='2026-12-15T12:05:30.0000000Z')
        for changes,expect in [({},True),({'realtime_buffers_lost':1},False),({'rows':99},False)]:
            tr=WriterTrace([self.root],None,None,None,None)
            tr.directory=Path(mkdtemp(prefix='AgentReceipt-Trace-Test-'))
            (tr.directory/'final.json').write_text(json.dumps(dict(final,**changes)),encoding='utf-8')
            (tr.directory/'scoped.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in ev),encoding='utf-8')
            tr.finish()
            self.assertEqual(bool(tr.data),expect)
            self.assertEqual(tr.coverage['started_utc'],t)
            self.assertEqual(tr.coverage['stopped_utc'],final['stopped_utc'])
            self.assertFalse(tr.directory.exists())


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        import receipt_compare as compare
        self.c=compare
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.a=self.fixture('01',r'E:\Test',0,'repeat.bin',100)
        self.b=self.fixture('02',r'e:\test',1,'Repeat.bin',200)

    def fixture(self,label,scope,hour,name,n,skips=0):
        d=self.root/label;d.mkdir()
        def stamp(minute):return f'2026-12-16T{hour:02}:{minute:02}:00+08:00'
        f={'scope':scope,'before_bytes':10,'after_bytes':10+n,'net_bytes':n,'snapshot_skips':skips,'errors':[]}
        (d/'summary.json').write_text(json.dumps({'folders':[f],'start':stamp(0),'end':stamp(5)}),encoding='utf-8')
        (d/'receipt.html').touch()
        with (d/'changes.csv').open('w',encoding='utf-8-sig',newline='') as f:
            csv.writer(f).writerows([['變動','舊路徑','新路徑','原大小 bytes','結束大小 bytes','差額 bytes'],['新增','',name,0,n,n]])
        return d

    def test_casefold_and_net(self):
        nets,g=self.c.compare(self.a,self.b)
        self.assertEqual(nets,[100,200])
        self.assertEqual(len(g['兩輪都有正增量']),1)

    def test_default_skips_mismatch_and_incomplete(self):
        self.fixture('03',r'E:\Other',2,'z',200)
        self.fixture('04',r'E:\Test',3,'z',200,skips=1)
        choices=self.c.list_receipts(self.root)
        i,j=self.c.default_pair(choices)
        self.assertEqual((choices[i][0],choices[j][0]),(self.a,self.b))

    def test_default_pair_sorts_by_actual_time_not_filename(self):
        self.b=self.b.rename(self.root/'00')
        choices=self.c.list_receipts(self.root)
        i,j=self.c.default_pair(choices)
        self.assertEqual((choices[i][0],choices[j][0]),(self.a,self.b))

    def test_cross_scope_and_duplicate_or_reversed_refused(self):
        diff=self.fixture('03',r'E:\Other',2,'z',200)
        with self.assertRaisesRegex(ValueError,'範圍不同'):self.c.compare(self.a,diff)
        for a,b in ((self.a,self.a),(self.b,self.a)):
            with self.assertRaisesRegex(ValueError,'重疊或順序'):self.c.compare(a,b)

    def test_partial_and_inconsistent_totals_refused(self):
        partial=self.fixture('03',r'E:\Test',2,'z',200,skips=1)
        with self.assertRaisesRegex(ValueError,'快照不完整'):self.c.compare(self.a,partial)
        with (self.b/'changes.csv').open('a',encoding='utf-8',newline='') as f:
            csv.writer(f).writerow(['新增','','extra',0,10,10])
        with self.assertRaisesRegex(ValueError,'明細與總額不符'):self.c.compare(self.a,self.b)

    def test_classification_new_zero_growth_move_and_unknown(self):
        rows=[['新增','','new.bin',0,150,150],['新增','','empty.bin',0,0,0],
              ['修改／替換','old.bin','old.bin',50,90,40],
              ['可能更名／移動','from.bin','to.bin',5,5,0],
              ['未知','other-before.bin','other-after.bin',1,11,10]]
        path=self.b/'changes.csv'
        with path.open(encoding='utf-8-sig',newline='') as f:header=next(csv.reader(f))
        with path.open('w',encoding='utf-8-sig',newline='') as f:csv.writer(f).writerows([header,*rows])
        nets,_,buckets=self.c.collect_comparison(self.a,self.b)
        self.assertEqual(nets,[100,200])
        self.assertEqual([row[2] for row in buckets['新出現的路徑']],['new.bin','empty.bin'])
        self.assertEqual([row[2] for row in buckets['既有路徑變大']],['old.bin'])
        self.assertEqual([row[1:3] for row in buckets['可能改名／移動']],[('from.bin','to.bin')])
        self.assertEqual([row[2] for row in buckets['其他未分類的正增量']],['other-after.bin'])
        self.assertNotIn('to.bin',str(buckets['新出現的路徑']))

    def test_classification_requires_compatible_before_and_after_paths(self):
        self.assertEqual(self.c.change_label('修改／替換','file.bin','FILE.BIN',3,4),'既有路徑變大')
        self.assertEqual(self.c.change_label('新增','old.bin','file.bin',0,4),'其他未分類的正增量')
        self.assertIsNone(self.c.change_label('刪除','file.bin','',3,-3))

    def test_evidence_and_html(self):
        with (self.b/'writers.csv').open('w',encoding='utf-8-sig',newline='') as f:
            csv.writer(f).writerows([['header'],['',r'e:\test','Repeat.bin',4,'System','',3],['',r'e:\test','Repeat.bin',412,'python.exe','',3]])
        dest=self.root/'compare'
        result=self.c.build(self.a,self.b,dest)
        text=result.read_text(encoding='utf-8')
        for expected in ('來源不明','python.exe','+100 B','../01/receipt.html','../02/receipt.html'):
            self.assertIn(expected,text)
        self.assertNotIn('System（PID',text)
        x=self.c.page([1,2],{'sample':[('fake',None,('<img src=x>',1,1),[],[])]},'a','b')
        self.assertIn('&lt;img src=x&gt;',x);self.assertNotIn('<img src=x>',x)


class TemporaryComparisonTests(unittest.TestCase):
    def setUp(self):
        import receipt_compare as comp
        self.c=comp
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.manifest=self.root/'summary.json'
        self.sidecar=self.root/'temporaries.csv'
        self.scope=r'E:\Work'
        self.start='2026-12-16T13:00:00.000+08:00'
        self.end='2026-12-16T13:00:03.000+08:00'
        self.sample='2026-12-16T13:00:02.000+08:00'
        self.header=['監看資料夾','相對路徑','建立時間','刪除時間','最高觀測 bytes（空白＝未量到）','大小取樣時間']

    def write(self,rows,count=None,gaps=0):
        f={'scope':self.scope,'before_bytes':0,'after_bytes':0,'net_bytes':0,'event_gaps':gaps}
        self.manifest.write_text(json.dumps({'folders':[f],'observed_temporary_count':len(rows) if count is None else count}),encoding='utf-8')
        with self.sidecar.open('w',encoding='utf-8-sig',newline='') as file:
            writer=csv.writer(file);writer.writerow(self.header);writer.writerows(rows)

    def test_unmeasured_and_real_zero_are_different(self):
        self.write([[self.scope,'a.bin',self.start,self.end,'',''],[self.scope,'b.bin',self.start,self.end,0,self.sample],
                    [self.scope,'<img>.bin',self.start,self.end,10485760,self.sample]],gaps=1)
        result=self.c.temporary_evidence(self.root)
        view=self.c.render_temporaries(result,None)
        for want in ('10.00 MiB','0 B','大小未量到','暫存證據未提供','有通知缺口','&lt;img&gt;.bin'):
            self.assertIn(want,view)
        self.assertIn('量到大小 2 筆，大小未量到 1 筆',view)
        self.assertNotIn('<img>',view)

    def test_missing_corrupt_and_empty_are_not_conflated(self):
        self.assertIsNone(self.c.temporary_evidence(self.root))
        self.write([])
        self.assertEqual(self.c.temporary_evidence(self.root),([],False))
        self.write([],count=2)
        self.assertIsNone(self.c.temporary_evidence(self.root))

    def test_no_peak_from_outside_lifetime_or_other_scope(self):
        self.write([[self.scope,'wrong.bin',self.start,self.end,9,'2026-12-16T14:00:00+08:00']])
        self.assertIsNone(self.c.temporary_evidence(self.root))
        self.write([[r'C:\Outside','wrong.bin',self.start,self.end,9,self.sample]])
        self.assertIsNone(self.c.temporary_evidence(self.root))


class HistoryTests(unittest.TestCase):
    def setUp(self):
        import receipt_history as h
        self.h=h
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)

    def page(self,label,scope,hour,*,partial=False,summary=True,gap=0,multi=False):
        d=self.root/label;d.mkdir()
        f={'scope':scope,'before_bytes':100,'after_bytes':125,'net_bytes':25,'snapshot_skips':int(partial),'event_gaps':gap}
        folders=[f]
        if multi:folders.append(dict(f,scope=r'C:\Second'))
        m={'scope':scope,'version':'0.3.3','start':f'2026-12-16T{hour:02}:00:00+08:00',
          'end':f'2026-12-16T{hour:02}:05:00+08:00','folders':folders}
        (d/'receipt.html').touch()
        (d/('all-changes.csv' if multi else 'changes.csv')).touch()
        if summary:(d/'summary.json').write_text(json.dumps(m),encoding='utf-8')
        return d/'receipt.html'

    def test_time_sort_and_search_across_all_paths(self):
        a=self.page('zz-old',r'E:\Test',6)
        b=self.page('aa-new',r'E:\Work',10,multi=True)
        rows=self.h.records(self.root)
        self.assertEqual([r.page for r in rows],[b,a])
        self.assertEqual(rows[0].net,50)
        self.assertEqual([r.page for r in self.h.matching(rows,'SECOND 0.3.3')],[b])

    def test_incomplete_is_not_zero_and_original_is_still_listed(self):
        a=self.page('partial',r'E:\Test',2,partial=True)
        b=self.page('broken',r'E:\Test',3,summary=False)
        rows={r.page:r for r in self.h.records(self.root)}
        self.assertIsNone(rows[a].net)
        self.assertEqual(rows[a].quality,'快照不完整')
        self.assertEqual(rows[b].quality,'摘要無法讀取')
        self.assertFalse(rows[b].comparable)

    def test_pair_unmatched_overlap_gap_and_reversed_ui_order(self):
        a=self.h.row(self.page('one',r'E:\Alpha',1))
        b=self.h.row(self.page('two',r'e:\alpha',2,gap=1))
        c=self.h.row(self.page('three',r'E:\Bravo',2))
        d=self.h.row(self.page('four',r'E:\Alpha',1))
        self.assertFalse(self.h.pair_problem([b,a]))
        self.assertEqual(b.quality,'通知有缺口')
        self.assertIn('範圍不同',self.h.pair_problem([a,c]))
        self.assertIn('時間重疊',self.h.pair_problem([a,d]))

if __name__=='__main__':unittest.main(verbosity=2)






