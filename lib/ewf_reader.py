"""Read-only random access to an explicitly enumerated EWF set with local libewf."""
import ctypes as c
import io, os, hashlib
from pathlib import Path

class Ewf(io.RawIOBase):
    def __init__(self,files,library):
        super().__init__()
        self.handle=c.c_void_p()
        self.ok=False
        if not os.path.isabs(library) or not files or any(not os.path.isabs(p) for p in files):
            raise ValueError('Absolute EWF paths required')
        self.lib=lib=c.CDLL(library)
        void, integer, size, offset=c.c_void_p,c.c_int,c.c_size_t,c.c_longlong
        sigs={
          'get_access_flags_read':(integer,),
          'handle_initialize':(integer,c.POINTER(void),void),
          'handle_open_wide':(integer,void,c.POINTER(c.c_wchar_p),integer,integer,void),
          'handle_get_media_size':(integer,void,c.POINTER(c.c_uint64),void),
          'handle_get_bytes_per_sector':(integer,void,c.POINTER(c.c_uint32),void),
          'handle_read_buffer_at_offset':(c.c_ssize_t,void,void,size,offset,void),
          'handle_close':(integer,void,void),
          'handle_free':(integer,c.POINTER(void),void)
        }
        for name,(ret,*args) in sigs.items():
            fn=getattr(lib,'libewf_'+name)
            fn.argtypes=args
            fn.restype=ret
        try:
            if lib.libewf_handle_initialize(c.byref(self.handle),None)!=1: raise OSError('EWF initialization failed')
            self.names=(c.c_wchar_p*len(files))(*(os.fspath(f) for f in files))
            if lib.libewf_handle_open_wide(self.handle,self.names,len(files),lib.libewf_get_access_flags_read(),None)!=1:
                raise OSError('Cannot open EWF read-only. Verify segment continuity and permissions')
            self.ok=True
            n,s=c.c_uint64(),c.c_uint32()
            if lib.libewf_handle_get_media_size(self.handle,c.byref(n),None)!=1 or lib.libewf_handle_get_bytes_per_sector(self.handle,c.byref(s),None)!=1:
                raise OSError('Cannot read EWF metadata')
            self.size=n.value
            self.sector=s.value
            self.pos=0
            if not 0<self.size<2**63 or self.sector not in (512,1024,2048,4096,8192):raise ValueError('Unrecognized sector size')
        except Exception:
            self.close()
            raise
    def close(self):
        if getattr(self,'handle',None):
            if self.ok:self.lib.libewf_handle_close(self.handle,None)
            self.lib.libewf_handle_free(c.byref(self.handle),None)
            self.ok=False
        super().close()
    def seekable(self):return True
    def readable(self):return True
    def tell(self):return self.pos
    def seek(self,n,how=0):
        self._checkClosed()
        if how not in (0,1,2):raise ValueError('bad origin')
        to=(0,self.pos,self.size)[how]+n
        if not 0<=to<2**63:raise ValueError('bad offset')
        self.pos=to
        return to
    def readinto(self,arr):
        self._checkClosed()
        n=min(self.size-self.pos,len(arr))
        if n<=0:return 0
        result=self.lib.libewf_handle_read_buffer_at_offset(self.handle,(c.c_char*n).from_buffer(arr),n,self.pos,None)
        if result!=n:raise OSError('EWF short read at '+str(self.pos))
        self.pos+=result
        return result
    def read(self,n=-1):
        self._checkClosed()
        n=max(0,self.size-self.pos) if n is None or n<0 else min(n,max(0,self.size-self.pos))
        if n>32*1024**2:raise ValueError('Please use bounded reads')
        arr=bytearray(n)
        self.readinto(arr)
        return bytes(arr)
    def acquisition_hashes(self):
        out={}
        for label,n in (('md5',16),('sha1',20)):
            fn=getattr(self.lib,'libewf_handle_get_'+label+'_hash',None)
            if fn is None:continue
            fn.argtypes=[c.c_void_p,c.c_void_p,c.c_size_t,c.c_void_p]
            buf=(c.c_ubyte*n)()
            if fn(self.handle,buf,n,None)==1:out[label]=bytes(buf).hex()
        return out

def read_at(reader,off,n):
    reader.seek(off)
    b=reader.read(n)
    if len(b)!=n:raise OSError('Short read')
    return b

def classify(b):
    if b[:4]==b'LUKS':return 'LUKS'
    if b[3:11] in (b'NTFS    ',b'EXFAT   ',b'-FVE-FS-'):return b[3:11].decode().strip()
    if b[82:90]==b'FAT32   ':return 'FAT32'
    if b[54:59]==b'FAT16':return 'FAT16'
    if b[1080:1082]==b'\x53\xef':return 'ext'
    if b[512:520]==b'LABELONE':return 'LVM'
    if b[:4]==b'XFSB':return 'XFS'
    if b[4096:4100]==b'\xfcN+\xa9':return 'mdraid'
    return 'unknown'

def partitions(reader):
    import struct,uuid,zlib
    block=reader.sector
    def get(off,n):return read_at(reader,off,n)
    mbr=get(0,512)
    gpt=get(block,block)
    rows=[]
    def add(i,start,n,label,kind):
        if n<=0 or start<0 or (start+n)*block>reader.size:raise ValueError('partition bounds')
        b=get(start*block,min(8192,n*block))
        rows.append(dict(index=i,start=start,sectors=n,offsetBytes=start*block,lengthBytes=n*block,
            label=label,type=kind,signature=classify(b)))
    if gpt[:8]==b'EFI PART':
        length,crc=struct.unpack_from('<II',gpt,12)
        if length<92 or length>block or zlib.crc32(gpt[:16]+bytes(4)+gpt[20:length])!=crc:raise ValueError('GPT metadata CRC')
        first,count,step,expected=struct.unpack_from('<QIII',gpt,72)
        if not (0<count<=4096 and 128<=step<=1024):raise ValueError('GPT layout')
        data=get(first*block,count*step)
        if zlib.crc32(data)!=expected:raise ValueError('GPT entries CRC')
        for i in range(count):
            p=data[i*step:(i+1)*step]
            if not any(p[:16]):continue
            start,end=struct.unpack_from('<QQ',p,32)
            add(i+1,start,end-start+1,p[56:128].decode('utf-16le','replace').split('\0')[0],str(uuid.UUID(bytes_le=p[:16])))
        scheme='GPT'
    elif mbr[510:]==b'\x55\xaa':
        def table(sector):
            b=get(sector*block,512)
            if b[-2:]!=b'\x55\xaa': raise ValueError('invalid MBR/EBR')
            for i in range(4):
                at=446+i*16
                kind=b[at+4]
                start,n=struct.unpack_from('<II',b,at+8)
                if kind and n:yield i+1,kind,start,n
        ext=(0x05,0x0f,0x85)
        for idx,kind,start,n in table(0):
            if kind in ext:
                base=start
                ebr=base
                visited=set()
                while ebr:
                    if ebr in visited or len(visited)>=128 or ebr<base or ebr>=base+n:raise ValueError('invalid EBR chain')
                    visited.add(ebr)
                    next_sector=None
                    for _,typ,at,size in table(ebr):
                        if typ in ext:next_sector=base+at
                        else:add(4+len(visited),ebr+at,size,'',hex(typ))
                    ebr=next_sector
            else:add(idx,start,n,'',hex(kind))
        scheme='MBR'
    else:scheme='unknown'
    return dict(mediaBytes=reader.size,sectorBytes=block,scheme=scheme,partitions=rows)
