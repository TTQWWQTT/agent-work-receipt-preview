import unittest
from writer_evidence import evidence, identity_rows, process_name, unix_100ns

class IdentityTests(unittest.TestCase):
    def test_short_process_name_uses_etw_lifetime_without_snapshot(self):
        stamp='2026-12-17T09:40:10.0000000Z'
        now=unix_100ns(stamp)
        scoped=[
            dict(id=12,scope='E:/QA',path='same.bin',object=10,irp=11),
            dict(id=24,irp=11,status=0),
            dict(id=16,object=10,irp=12,pid=56,tid=15,issue=15,time=stamp,size=4096),
            dict(id=24,irp=12,status=0),
            dict(id=101,pid=56,start=now-100,end=now+100,name='python.exe'),
            dict(id=101,pid=56,start=now+200,end=0,name='different.exe'),
        ]
        self.assertEqual(evidence(scoped,{})[0][0][3:5],(56,'python.exe'))
        lifetimes=identity_rows(scoped)
        self.assertEqual(process_name(56,now+100,{56:[(now-100,'python.exe')]},lifetimes),'')
        self.assertEqual(process_name(56,now+200,{},lifetimes),'different.exe')
    def test_conflicting_or_out_of_lifetime_stay_unverified(self):
        snapshots={77:[(100,'old.exe'),(500,'later.exe')]}
        self.assertEqual(process_name(77,499,snapshots,{77:{100:(200,'old.exe')}}),'')
        self.assertEqual(process_name(77,199,snapshots,{77:{100:None}}),'')
        self.assertEqual(process_name(77,90,snapshots,{}),'')
    def test_preexisting_process_uses_snapshot_if_lifetime_not_yet_observed(self):
        self.assertEqual(process_name(80,200,{80:[(50,'old.exe')]},{80:{300:(0,'new.exe')}}),'old.exe')
