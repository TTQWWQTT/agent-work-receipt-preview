import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import receipt

class SnapshotSamplingTests(unittest.TestCase):
    def test_periodic_scan_matches_sizes_and_leaves_identity_to_endpoints(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            x=root/'one.txt'; x.write_bytes(b'111')
            sub=root/'sub'; sub.mkdir()
            y=sub/'two.txt'; y.write_bytes(b'22')
            before,bs=receipt.snapshot(root)
            original=receipt.os.stat
            opened=[]
            def check(path,*a,**kw):
                if Path(path) in (x,y):
                    opened.append(str(path))
                    raise AssertionError('periodic scan called os.stat for an individual file')
                return original(path,*a,**kw)
            with patch.object(receipt.os, 'stat', check):
                expected,es=receipt.snapshot(root,identity=False)
            self.assertEqual(opened,[])
            self.assertEqual(bs,es)
            self.assertEqual({k:v[:2] for k,v in before.items()},{k:v[:2] for k,v in expected.items()})
            x.rename(root/'renamed.txt')
            after,_=receipt.snapshot(root)
            self.assertEqual(before['one.txt'][2:],after['renamed.txt'][2:])
            self.assertGreater(before['one.txt'][2],0)
