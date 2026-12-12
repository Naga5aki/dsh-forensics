"""Bounded, read-only disk queries, shared with the offline verifier guest."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time

# Python -I omits the script directory. Only import our own sibling modules.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ewf_reader import Ewf, partitions, read_at

class Raw:
    def __init__(self, path, sector=512, length=None):
        if sector not in (512,1024,2048,4096,8192): raise ValueError('bad sector size')
        self.stream=open(path,'rb',buffering=0)
        self.sector=sector
        self.size=os.fstat(self.stream.fileno()).st_size if length is None else length
        self.read=self.stream.read
        self.seek=self.stream.seek
    def __enter__(self):return self
    def __exit__(self,*_):self.stream.close()

def md_v1(buf, offset, span):
    """mdadm v1.2, superblock at 4096. Reject damaged metadata and implausible ranges."""
    sb=buf[4096:8192]
    if sb[:4]!=bytes.fromhex('fc4e2ba9'):return None
    u32=lambda n:struct.unpack_from('<I',sb,n)[0]
    u64=lambda n:struct.unpack_from('<Q',sb,n)[0]
    if len(sb)!=4096 or u32(4)!=1:return {'error':'unsupported_md_version'}
    max_dev=u32(220)
    if not 0<max_dev<=1920:return {'error':'md_max_dev'}
    calc=bytearray(sb[:256+max_dev*2])
    calc[216:220]=bytes(4)
    val=sum(int.from_bytes(calc[n:n+4],'little') for n in range(0,len(calc),4))
    computed=((val&0xffffffff)+(val>>32))&0xffffffff
    if computed!=u32(216):return {'error':'md_checksum_invalid'}
    if u32(160)>=max_dev or u64(144)!=8:return {'error':'md_role_or_offset'}
    role=struct.unpack_from('<H',sb,256+2*u32(160))[0]
    if not 0<u32(92)<=max_dev or role>=u32(92) or u64(128)*512>=span or not 0<u64(136)<=(span//512-u64(128)):
        return {'error':'md_geometry_or_inactive'}
    return dict(version='1.2',offsetBytes=offset+4096,arrayUUID=sb[16:32].hex(),memberUUID=sb[168:184].hex(),
        level=struct.unpack_from('<i',sb,72)[0],layout=u32(76),chunkBytes=u32(88)*512,members=u32(92),
        dataOffsetBytes=u64(128)*512,device=u32(160),role=role,events=u64(200),checksum=hex(computed),
        superblockSha256=hashlib.sha256(sb).hexdigest())

def swap_header(b, offset, partition_type):
    if partition_type not in ('0657fd6d-a4ab-43c4-84e5-0933c84b4f4f','0x82'):return None
    for page in [4096,8192,16384,32768,65536]:
        if len(b)<page:break
        magic=b[page-10:page]
        suspended=magic[:9] in (b'S1SUSPEND',b'S2SUSPEND',b'ULSUSPEND')
        if suspended or magic in (b'SWAPSPACE2',b'SWAP-SPACE'):
            out=dict(offsetBytes=offset+page-10,pageBytes=page,signature=magic[:9 if suspended else 10].decode(),
                pageSha256=hashlib.sha256(b[:page]).hexdigest())
            if suspended:
                out['state']='Hibernate (S4)'
                out['meaning']='suspend-to-disk marker present in swap at acquisition'
            else:out['meaning']='swap header only, insufficient to infer the power state'
            return out
    return None

def inspect(reader):
    result=partitions(reader)
    groups={}
    for p in result['partitions']:
        off=p['offsetBytes']
        head=read_at(reader,off,min(65536 if p['type'] in ('0657fd6d-a4ab-43c4-84e5-0933c84b4f4f','0x82') else 8192,p['lengthBytes']))
        p['prefixBytes']=len(head[:8192])
        p['prefixSha256']=hashlib.sha256(head[:8192]).hexdigest()
        swap=swap_header(head,off,p['type'])
        if swap:p['swap']=swap
        md=md_v1(head,off,p['lengthBytes'])
        if md:
            p['md']=md
            if 'error' not in md:groups.setdefault(md['arrayUUID'],[]).append((p['index'],md))
    result['arrays']=[]
    for uuid,pairs in groups.items():
        members=[a for _,a in pairs]
        first=members[0]
        aligned=all(all(m[k]==first[k] for k in ('level','members','layout','chunkBytes','events')) for m in members)
        n=first['members']
        complete=aligned and n==len(members)==len(set(m['memberUUID'] for m in members)) and sorted(m['role'] for m in members)==list(range(n))
        arr=dict(arrayUUID=uuid,partitions=[i for i,_ in pairs],memberCount=len(pairs),complete=complete)
        if complete and first['level'] in (0,1,4,5,6,10):
            arr.update(type='RAID '+str(first['level']),chunkBytes=first['chunkBytes'])
        result['arrays'].append(arr)
    return result

def digest_partition(reader,layout,index,progress=None):
    p=next((p for p in layout['partitions'] if p['index']==index),None)
    if p is None:raise ValueError('unknown partition')
    reader.seek(p['offsetBytes'])
    total=p['lengthBytes']
    h=hashlib.sha256()
    done=0
    last=time.monotonic()
    while done<total:
        data=reader.read(min(total-done,4*1024**2))
        if not data:raise OSError('partition short read')
        h.update(data)
        done+=len(data)
        if progress and time.monotonic()-last>=15:
            progress(done,total)
            last=time.monotonic()
    return dict(index=p['index'],start=p['start'],offsetBytes=p['offsetBytes'],lengthBytes=done,sha256=h.hexdigest(),scope=layout['scheme']+' partition')

def main():
    spec=json.load(sys.stdin.buffer)
    paths=spec['paths']
    if not paths or any(not os.path.isabs(p) for p in paths):raise ValueError('absolute paths required')
    if Path(paths[0]).suffix.casefold() in ('.e01','.ex01'):
        if len(paths)==1 and (spec.get('prefetch') or spec.get('action')=='partition_sha256' or (spec.get('action')=='iso_kernel' and 'isoOffset' not in spec)):
            from ewf_stream import Stream,Unsupported
            try:reader=Stream(paths[0])
            except Unsupported:reader=Ewf(paths,spec['library'])
        else:reader=Ewf(paths,spec['library'])
    elif len(paths)==1:reader=Raw(paths[0],spec.get('sectorBytes',512))
    else:raise ValueError('unsupported segment set')
    with reader:
        result=inspect(reader)
        result['reader']=type(reader).__name__
        if spec.get('prefetch') and hasattr(reader,'hints'):result['readHints']=reader.hints()
        if hasattr(reader,'acquisition_hashes'):result['storedAcquisitionDigests']=reader.acquisition_hashes()
        if spec.get('action') in ('systems','remote_sessions'):
            sys.path.insert(1,spec['parserRoot'])
            from disk_files import systems
            result['systems']=systems(reader,result,include_remote=spec['action']=='remote_sessions')
        if spec.get('action') in ('fsstat','fls'):
            sys.path.insert(1,spec['parserRoot'])
            from disk_directory import filesystem
            result['filesystem']=filesystem(reader,result,spec)
        if spec.get('action')=='iso_kernel':
            from disk_iso import scan
            result['isoScan']=scan(reader,result,spec)
        if spec.get('action')=='partition_sha256':
            def report(done,total):
                print('bytes',done,total,flush=True)
            notify=report if spec.get('reportBytes') is True else None
            result['partitionDigest']=digest_partition(reader,result,spec['partition'],notify)
            if notify:
                size=result['partitionDigest']['lengthBytes']
                notify(size,size)
        print(json.dumps(result,ensure_ascii=True,separators=(',',':')))

if __name__=='__main__':main()