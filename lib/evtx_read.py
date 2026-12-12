"""Paged event reader using the portable package's own interpreter."""
import json,sys
from pathlib import Path
from Evtx.Evtx import Evtx
path=Path(sys.argv[1])
offset=int(sys.argv[2])
limit=int(sys.argv[3])
if not (path.is_absolute() and 0<=offset<=5000000 and 1<=limit<=500):
    raise ValueError('evtx page')
with path.open('rb') as inp:
    if inp.read(8)!=b'ElfFile\0':raise ValueError('not an EVTX file')
rows=[]
size=0
more=False
with Evtx(str(path)) as eventlog:
    for i,r in enumerate(eventlog.records()):
        if i<offset:continue
        if len(rows)>=limit:more=True;break
        xml=r.xml()
        n=len(xml.encode('utf-8'))
        if n>1024**2:raise ValueError('oversized event')
        if n+size>1536*1024:more=True;break
        rows.append(dict(index=i,xml=xml))
        size+=n
print(json.dumps(dict(records=rows,offset=offset,nextOffset=offset+len(rows) if more else None),ensure_ascii=False))