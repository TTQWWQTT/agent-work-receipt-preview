import sys,time
from pathlib import Path
p=Path.cwd().resolve()
q=Path(sys.argv[1]).resolve()
if p==q or not all(a.name.startswith('AgentReceipt-Demo-') for a in (p,q)):
    raise SystemExit('Demo requires two independent disposable AgentReceipt-Demo folders')
artifact=p/'sample-artifact.bin'
temp=q/'sample-temporary.bin'
with artifact.open('xb') as f:f.write(b'B'*(2*1024**2))
with temp.open('xb') as f:f.write(b'A'*(4*1024**2))
time.sleep(5.2)
temp.unlink()
time.sleep(.4)

