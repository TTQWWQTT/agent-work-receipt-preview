import unittest
from pathlib import Path
from writer_evidence import LIVE_WRITER_AVAILABLE, WriterTrace
class PublicPreviewTests(unittest.TestCase):
    def test_capture_cannot_start_and_no_elevated_payload_is_staged(self):
        self.assertFalse(LIVE_WRITER_AVAILABLE)
        w=WriterTrace([],None,None,None,None)
        w.start()
        self.assertTrue(w.error)
        self.assertIsNone(w.directory)
        self.assertFalse(w.helper_launched)
        for name in ('writer_trace.ps1','writer_live.cs','demo_writer.ps1'):
            self.assertFalse((Path(__file__).parent/name).exists())
