"""Read contiguous ISO 9660 extents. No mounting, extraction or guest executable launch."""
import hashlib
import re
from ewf_reader import read_at

PVD=b'\x01CD001\x01'
BLOCK=2048
class InvalidISO(ValueError):pass

def both(b,i,n):
    little=int.from_bytes(b[i:i+n],'little')
    if len(b)<i+n*2 or little!=int.from_bytes(b[i+n:i+2*n],'big'):
        raise InvalidISO('inconsistent paired numbers')
    return little

def kernel_version(header):
    if len(header)<0x210 or header[0x1fe:0x200]!=b'\x55\xaa' or header[0x202:0x206]!=b'HdrS':
        raise InvalidISO('not an x86 boot header')
    setup=header[0x1f1] or 4
    at=int.from_bytes(header[0x20e:0x210],'little')
    if not 0<at<512*setup or header[0x206:0x208]==b'\0\0':
        raise InvalidISO('invalid kernel version pointer')
    at+=512
    end=header.find(b'\0',at,min(len(header),at+512))
    if end<0:raise InvalidISO('unfinished version')
    data=header[at:end]
    m=re.match(rb'([0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,5})?(?:[.+~-][A-Za-z0-9_.+~-]{1,96})?)(?:\s|$)',data)
    if not m:raise InvalidISO('invalid kernel version')
    return m[1].decode('ascii'),at

def iso_at(disk,offset,limit=None):
    """Only trust a coherent PVD, root and casper directory, and a Linux bzImage."""
    end=min(disk.size,limit if limit is not None else disk.size)
    if offset<0 or offset+17*BLOCK>end:raise InvalidISO('bad extent')
    pvd=read_at(disk,offset+16*BLOCK,BLOCK)
    if not pvd.startswith(PVD) or both(pvd,128,2)!=BLOCK:raise InvalidISO('bad PVD')
    blocks=both(pvd,80,4)
    if blocks<20 or offset+blocks*BLOCK>end:raise InvalidISO('bad volume length')
    volume=pvd[40:72].rstrip(b'\0 ')
    if not re.fullmatch(rb'[\x20-\x7e]{1,32}',volume) or b'ubuntu' not in volume.lower():
        raise InvalidISO('not Ubuntu media')
    def record(buf,i):
        n=buf[i]
        if n<34 or i+n>len(buf) or buf[i+1]!=0 or buf[i+32]+33>n:raise InvalidISO('bad directory record')
        lba=both(buf,i+2,4)
        size=both(buf,i+10,4)
        flags=buf[i+25]
        if lba*BLOCK+size>blocks*BLOCK:raise InvalidISO('invalid file extent')
        name=buf[i+33:i+33+buf[i+32]].split(b';',1)[0].lower().rstrip(b'.')
        return name,offset+lba*BLOCK,size,flags
    def match(parent,names,folder):
        _,off,length,flags=parent
        if flags&0x82!=2 or not 0<length<=4*1024**2:raise InvalidISO('bad directory')
        buf=read_at(disk,off,length)
        candidates=[]
        i=0
        while i<length:
            if not buf[i]:
                i=(i//BLOCK+1)*BLOCK
                continue
            row=record(buf,i)
            if row[0] in names and bool(row[3]&2)==folder and not row[3]&0x80:
                candidates.append(row)
            i+=buf[i]
        if len(candidates)!=1:raise InvalidISO('missing, fragmented or ambiguous file')
        return candidates[0]
    root=record(pvd,156)
    if root[0]!=b'\0':raise InvalidISO('bad root')
    folder=match(root,[b'casper'],True)
    kernel=match(folder,[b'vmlinuz',b'vmlinuz.efi'],False)
    name,at,n,_=kernel
    data=read_at(disk,at,min(131072,n))
    version,index=kernel_version(data)
    return dict(volume=volume.decode('ascii'),isoOffset=offset,isoBytes=blocks*BLOCK,
        pvdOffset=offset+16*BLOCK,pvdSha256=hashlib.sha256(pvd).hexdigest(),
        path='/casper/'+name.decode('ascii'),headerSha256=hashlib.sha256(data).hexdigest(),
        headerBytes=len(data),kernelOffset=at,kernelBytes=n,kernelVersion=version,versionOffset=at+index)

def scan(disk,layout,spec):
    span=next((p for p in layout['partitions'] if p['index']==spec.get('partition')),None)
    if 'partition' in spec and not span:raise ValueError('partition missing')
    start=span['offsetBytes'] if span else 0
    stop=start+span['lengthBytes'] if span else disk.size
    results=[]
    candidates=0
    if 'isoOffset' in spec:
        at=spec['isoOffset']
        if not start<=at<stop:raise ValueError('offset outside scan')
        results.append(iso_at(disk,at,stop))
        candidates=1
    else:
        at=start
        prev=b''
        while at<stop:
            data=read_at(disk,at,min(stop-at,8*1024**2))
            blob=prev+data
            for hit in re.finditer(PVD,blob):
                iso=at-len(prev)+hit.start()-16*BLOCK
                if iso<start:continue
                candidates+=1
                if candidates>4096 or len(results)>=32:raise ValueError('ISO scan limit, select a partition')
                try:results.append(iso_at(disk,iso,stop))
                except InvalidISO:continue
            at+=len(data)
            prev=blob[-(len(PVD)-1):]
    return dict(scope='contiguous ISO9660 Ubuntu x86 boot media',start=start,end=stop,candidates=candidates,
                targeted='isoOffset' in spec,matches=results,limitations='Encrypted, split or noncontiguous extents and unsupported boot formats may not appear.')