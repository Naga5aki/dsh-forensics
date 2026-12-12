"""Bulk reads for strictly validated, single-segment EWF1 sectors+table layouts.
Fallback to libewf for unsupported variants. Data integrity failures are terminal.
"""
import bisect
import os
import struct
import zlib
from functools import lru_cache

class Unsupported(Exception):pass
class IntegrityError(OSError):pass

def checksum(buf):
    return zlib.adler32(buf[:-4])==int.from_bytes(buf[-4:],'little')

@lru_cache(maxsize=32)
def _small(stream,amount):
    return _inflate(stream,amount)

def _inflate(stream,amount):
    decoder=zlib.decompressobj()
    data=decoder.decompress(stream,amount+1)
    if len(data)!=amount or not decoder.eof or decoder.unconsumed_tail or decoder.unused_data:
        raise IntegrityError('Invalid EWF chunk compression')
    return data

class Stream:
    def __init__(self,path):
        self.file=open(path,'rb',buffering=0)
        self.length=os.fstat(self.file.fileno()).st_size
        self.pos=0
        self.digests={}
        self.tables=[]
        self.starts=[]
        self.chunk=self.size=self.sector=0
        try:self.index()
        except BaseException:
            self.file.close()
            raise
    def _fetch(self,off,n):
        if off<0 or n<0 or n>32*1024**2 or off+n>self.length:raise IntegrityError('EWF range')
        self.file.seek(off)
        b=self.file.read(n)
        if len(b)!=n:raise IntegrityError('EWF truncated')
        return b
    def index(self):
        if self._fetch(0,13)!=b'EVF\x09\x0d\x0a\xff\0\x01\x01\0\0\0':raise Unsupported('Not initial EWF1 segment')
        p=13
        blocks=0
        region=None
        last=None
        for i in range(262144):
            h=self._fetch(p,76)
            if not checksum(h):raise IntegrityError('EWF descriptor checksum')
            kind=h[:16].rstrip(b'\0')
            nxt,sz=struct.unpack_from('<QQ',h,16)
            if kind==b'done':
                if nxt!=p or sz not in (0,76) or p+76!=self.length:raise Unsupported('EWF trailing data')
                break
            if kind==b'next':raise Unsupported('EWF segments')
            if sz<76 or nxt!=p+sz or nxt>self.length:raise IntegrityError('EWF section size')
            if kind in (b'disk',b'volume'):
                if self.chunk or sz!=1128:raise Unsupported('EWF volume variant')
                b=self._fetch(p+76,sz-76)
                if not checksum(b):raise IntegrityError('EWF volume checksum')
                chunks,spc,self.sector,sectors=struct.unpack_from('<IIIQ',b,4)
                self.size=sectors*self.sector
                self.chunk=self.sector*spc
                if self.sector not in (512,1024,2048,4096,8192) or not 512<=self.chunk<=1048576:raise Unsupported('Geometry')
                if not 0<self.size<2**63 or (self.size+self.chunk-1)//self.chunk!=chunks:raise IntegrityError('EWF chunk count')
            elif kind==b'sectors':
                if not self.chunk or region is not None:raise Unsupported('Order')
                region=(p+76,nxt)
            elif kind==b'table':
                if not region or region[1]!=p or not 108<=sz<=1048680:raise Unsupported('EWF table layout')
                b=self._fetch(p+76,sz-76)
                if not checksum(b[:24]) or not checksum(b[24:]):raise IntegrityError('EWF table checksum')
                n,base=struct.unpack_from('<I4xQ',b)
                if not 0<n<=262144 or len(b)!=28+4*n:raise Unsupported('EWF table size')
                if (base+(struct.unpack_from('<I',b,24)[0]&0x7fffffff))!=region[0]:raise Unsupported('EWF offset variant')
                self.starts.append(blocks)
                self.tables.append((base,n,p,region[0],b[24:-4]))
                blocks+=n
                region=None
                last=b
            elif kind==b'table2':
                if last is None or sz!=76+len(last) or self._fetch(p+76,sz-76)!=last:raise IntegrityError('EWF backup table mismatch')
                last=None
            elif kind in (b'hash',b'digest') and 96<=sz<=256:
                b=self._fetch(p+76,sz-76)
                if not checksum(b):raise IntegrityError('EWF digest checksum')
                if any(b[:16]):self.digests['md5']=b[:16].hex()
                if kind==b'digest' and any(b[16:36]):self.digests['sha1']=b[16:36].hex()
            p=nxt
        else:raise Unsupported('EWF section limit')
        if not self.chunk or region or blocks!=chunks:raise IntegrityError('Incomplete EWF')
    def physical_offset(self,logical):
        if not 0<=logical<=self.size:raise ValueError('Logical range')
        if logical==self.size:return self.length
        idx=logical//self.chunk
        ti=bisect.bisect_right(self.starts,idx)-1
        base,count,end,start,entries=self.tables[ti]
        offset=base+(struct.unpack_from('<I',entries,4*(idx-self.starts[ti]))[0]&0x7fffffff)
        if not start<=offset<end:raise IntegrityError('EWF physical offset')
        return offset
    def hints(self):
        # Coarse seek hints for host cache warming, never used for resolving evidence.
        step=32*1024**2
        if self.size>step*65536:return None
        offsets=[self.physical_offset(pos) for pos in range(0,self.size,step)]+[self.length]
        if not all(b>a for a,b in zip(offsets,offsets[1:])):raise IntegrityError('EWF offset order')
        return dict(step=step,size=self.size,length=self.length,offsets=offsets)
    def tell(self):return self.pos
    def seek(self,n,how=0):
        if how not in (0,1,2):raise ValueError('origin')
        n+=(0,self.pos,self.size)[how]
        if n<0:raise ValueError('negative position')
        self.pos=n
        return n
    def seekable(self):return True
    def readable(self):return True
    def read(self,n=-1):
        n=self.size-self.pos if n<0 else min(n,self.size-self.pos)
        if n<=0:return b''
        if n>32*1024**2:raise ValueError('Bounded reads required')
        parts=[]
        stop=self.pos+n
        while self.pos<stop:
            idx,skip=divmod(self.pos,self.chunk)
            ti=bisect.bisect_right(self.starts,idx)-1
            base,count,end,start,entries=self.tables[ti]
            first=idx-self.starts[ti]
            remain=min(count-first, (stop-self.pos+skip+self.chunk-1)//self.chunk, max(1,(8*1024**2)//self.chunk))
            if remain<1:raise IntegrityError('EWF index')
            nums=struct.unpack_from('<%dI'%min(count-first,remain+1),entries,first*4)
            addresses=[base+(v&0x7fffffff) for v in nums]
            if len(nums)==remain:addresses.append(end)
            if addresses[0]<start or addresses[-1]>end:raise IntegrityError('EWF offsets')
            raw=memoryview(self._fetch(addresses[0],addresses[-1]-addresses[0]))
            for i in range(remain):
                left,right=addresses[i:i+2]
                if left>=right:raise IntegrityError('EWF chunk order')
                sub=raw[left-addresses[0]:right-addresses[0]]
                size=min(self.chunk,self.size-(idx+i)*self.chunk)
                if nums[i]>>31:
                    value=_small(bytes(sub),size) if len(sub)<256 else _inflate(sub,size)
                else:
                    if len(sub)!=size+4 or not checksum(sub):raise IntegrityError('EWF chunk checksum')
                    value=sub[:-4]
                take=min(size-skip,stop-self.pos)
                parts.append(value[skip:skip+take])
                self.pos+=take
                skip=0
        out=b''.join(parts)
        if len(out)!=n:raise IntegrityError('EWF size mismatch')
        return out
    def acquisition_hashes(self):return self.digests.copy()
    def close(self):
        self.file.close()
        _small.cache_clear()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()