import sys, time
from pathlib import Path
if not Path.cwd().name.startswith(('AgentReceipt-Demo-','AgentReceipt-Test-')):
    raise SystemExit('Demo only runs in a dedicated AgentReceipt demo/test folder')
p=Path('artifact.bin')
if p.exists() or Path('artifact-final.bin').exists() or Path('scratch.bin').exists():
    raise SystemExit('Demo requires unused test filenames')
p.write_bytes(b'A'*(8*1024*1024))
p.write_bytes(b'B'*(8*1024*1024))
q=Path('scratch.bin');q.write_bytes(b'C'*(4*1024*1024))
time.sleep(2.7)
q.unlink()
p.rename('artifact-final.bin')
time.sleep(0.25)

