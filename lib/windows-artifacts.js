// Read registered bytes only. Strings carried by the artifacts are never resolved as paths.
import {lstat,open} from 'node:fs/promises'
import {isAbsolute} from 'node:path'

function check(ok,message='字段越界或格式不受支持'){
  if(!ok) throw Error('Windows 取证解析失败，'+message)
}
const u16=(b,p)=>b.readUInt16LE(p)
const u32=(b,p)=>b.readUInt32LE(p)
const hex=n=>n.toString(16).padStart(8,'0').toUpperCase()
const magic=(b,pos,s)=>b.toString('latin1',pos,pos+s.length)===s
function part(b,pos,length){
  check(pos>=0&&length>=0&&pos+length<=b.length)
  return b.subarray(pos,pos+length)
}
function time(b,p){
  const v=b.readBigUInt64LE(p)
  if(!v||v===0xffffffffffffffffn)return null
  const ms=v/10000n-11644473600000n
  return new Date(Number(ms)).toISOString().replace(/Z$/,String(v%10000n).padStart(4,'0')+'Z')
}
function string(b,wide=true){
  check(!wide||!(b.length%2))
  return b.toString(wide?'utf16le':'latin1').split('\0',1)[0]
}

// MS-SHLLINK sections 2.1–2.4. Skip IDList, network records, arguments and ExtraData.
function shortcut(b){
  check(b.length>=76&&u32(b,0)===76&&b.toString('hex',4,20)==='0114020000000000c000000000000046','LNK 头无效')
  const flags=u32(b,20),wide=Boolean(flags&128)
  const out={format:'LNK',flags,attributes:u32(b,24),targetCreated:time(b,28),targetAccessed:time(b,36),
    targetWritten:time(b,44),targetSizeLow32:u32(b,52),argumentsPresent:Boolean(flags&32),
    scope:'目标时间和本地路径。单字节文本以 Latin-1 保留，未解析网络位置、参数及扩展块。'}
  let pos=76
  if(flags&1){
    check(pos+2<=b.length)
    const n=u16(b,pos)
    check(n>=2&&pos+2+n<=b.length)
    pos+=2+n
  }
  if(flags&2){
    check(pos+4<=b.length)
    const info=part(b,pos,u32(b,pos))
    check(info.length>=28)
    const header=u32(info,4)
    check((header===28||header>=36)&&header<=info.length)
    if(u32(info,8)&1){
      const unicode=header>=36&&u32(info,28)
      const start=unicode||u32(info,16)
      check(start>=header&&start<info.length)
      const step=unicode?2:1
      let end=start
      while(end+step<=info.length&&(unicode?u16(info,end):info[end]))end+=step
      check(end+step<=info.length&&end-start<=65536)
      out.localBasePath=string(part(info,start,end-start),Boolean(unicode))
    }
    pos+=info.length
  }
  for(const [bit,key] of [[4,'description'],[8,'relativePath'],[16,'workingDirectory'],[32,null],[64,null]]){
    if(!(flags&bit))continue
    check(pos+2<=b.length)
    const n=u16(b,pos)*(wide?2:1)
    const text=part(b,pos+2,n)
    if(key)out[key]=string(text,wide)
    pos+=2+n
  }
  return out
}

// libyal Windows Prefetch format, uncompressed SCCA file information.
function prefetch(b,size){
  check(!magic(b,0,'MAM'),'MAM 压缩 Prefetch 暂不支持')
  check(b.length>=88&&magic(b,4,'SCCA')&&u32(b,12)===size,'SCCA 头或大小无效')
  const version=u32(b,0),metrics=u32(b,84)
  const layouts={17:[152,120,144,1],23:[240,128,152,1],26:[304,128,208,8],30:metrics===296?[296,128,200,8]:[304,128,208,8]}
  check(Object.hasOwn(layouts,version),'不支持的 Prefetch 版本')
  const [minimum,first,count,n]=layouts[version]
  check(b.length>=minimum&&metrics===minimum,'不支持的 Prefetch 布局')
  const times=Array.from({length:n},(_,i)=>time(b,first+i*8)).filter(Boolean)
  return {format:'SCCA',version,executable:string(part(b,16,60)),prefetchHash:hex(u32(b,76)),
    runCount:u32(b,count),runTimes:times,scope:'仅未压缩文件头和运行信息，未解析路径列表。'}
}

// REGF primary hive. No transaction replay, external key resolution or value data.
async function registry(read,size){
  const head=await read(0,4096)
  check(magic(head,0,'regf')&&u32(head,20)===1&&[3,4,5,6].includes(u32(head,24))&&u32(head,28)===0&&u32(head,32)===1,'仅支持 REGF 1.3 至 1.6 主文件')
  let checksum=0
  for(let i=0;i<508;i+=4)checksum=(checksum^u32(head,i))>>>0
  checksum=checksum===0xffffffff?0xfffffffe:checksum||1
  check(u32(head,508)===checksum,'REGF 头校验失败')
  const root=u32(head,36),bins=u32(head,40)
  check(bins>=4096&&bins%4096===0&&4096+bins<=size&&root>=32&&root%8===0&&root+80<=bins)
  const bin=await read(4096,32)
  check(magic(bin,0,'hbin')&&u32(bin,4)===0&&u32(bin,8)<=bins,'无效首个 HBIN')
  check(root+80<=u32(bin,8),'暂只支持根键位于首个 HBIN 的文件')
  const n=await read(4096+root,80)
  const length=-n.readInt32LE(0),flags=u16(n,6),nameSize=u16(n,76)
  check(length>=80+nameSize&&nameSize>0&&nameSize<=510&&length%8===0&&root+length<=u32(bin,8)&&magic(n,4,'nk')&&(flags&4),'无效或未分配的根 NK')
  const name=string(await read(4096+root+80,nameSize),!(flags&32))
  return {format:'REGF',version:'1.'+u32(head,24),headerName:string(part(head,48,64)),
    dirty:u32(head,4)!==u32(head,8),lastWritten:time(head,12),root:{name,offset:4096+root,lastWritten:time(n,8),
      subkeyCount:u32(n,24),valueCount:u32(n,40)},scope:'主文件头与根键元数据。未重放事务日志，dirty 为真时状态可能滞后。'}
}

// NTFS FILE records. Repair the in-memory USA copy before reading resident metadata.
function mftRecord(b,index){
  const offset=index*b.length
  if(b.every(byte=>byte===0))return {index,offset,empty:true}
  check(magic(b,0,'FILE')&&u32(b,28)===b.length,'无效 MFT 记录 '+index)
  const usa=u16(b,4),count=u16(b,6)
  let pos=u16(b,20)
  const used=u32(b,24)
  check(count===b.length/512+1&&usa>=42&&usa+count*2<=Math.min(pos,510)&&pos%8===0&&used<=b.length,'不支持的 MFT 更新序列布局')
  for(let i=1;i<count;i++){
    check(u16(b,i*512-2)===u16(b,usa),'MFT 更新序列不匹配 '+index)
    b.writeUInt16LE(u16(b,usa+i*2),i*512-2)
  }
  const flags=u16(b,22)
  const record={index,offset,sequence:u16(b,16),inUse:Boolean(flags&1),directory:Boolean(flags&2),names:[]}
  while(pos+4<=used){
    const type=u32(b,pos)
    if(type===0xffffffff)return record
    check(pos+16<=used)
    const length=u32(b,pos+4)
    check(length>=24&&length%8===0&&pos+length<=used)
    if(type===0x10||type===0x30){
      const start=u16(b,pos+20),n=u32(b,pos+16)
      check(!b[pos+8]&&start>=24&&n>=32&&start+n<=length,'无效驻留元数据')
      const value=part(b,pos+start,n)
      if(type===0x10)record.standardInformation={created:time(value,0),written:time(value,8),changed:time(value,16),accessed:time(value,24)}
      else {
        check(n>=66&&value[64]>0)
        const name=string(part(value,66,value[64]*2))
        record.names.push({name,namespace:value[65],parentRecord:value.readUIntLE(0,6),parentSequence:u16(value,6),
          created:time(value,8),written:time(value,16),changed:time(value,24),accessed:time(value,32)})
      }
    }
    pos+=length
  }
  throw Error('MFT 记录缺少结束标记 '+index)
}

export async function inspectWindows(ev,a,ctx={}){
  const signal=ctx.signal
  signal?.throwIfAborted()
  check(isAbsolute(ev.path)&&!/^[/\\]{2}/.test(ev.path)&&(await lstat(ev.path)).isFile(),'仅支持已登记的本地普通文件')
  const h=await open(ev.path,'r')
  try{
    const {size}=await h.stat()
    const read=async (pos,n)=>{
      signal?.throwIfAborted()
      check(pos>=0&&n>0&&n<=4*1024**2&&pos+n<=size,'输入被截断或超过读取上限')
      const buf=Buffer.alloc(n)
      check((await h.read(buf,0,n,pos)).bytesRead===n,'输入读取不完整')
      signal?.throwIfAborted()
      return buf
    }
    if(a.action==='lnk')return shortcut(await read(0,size))
    if(a.action==='prefetch')return prefetch(await read(0,Math.min(size,304)),size)
    if(a.action==='registry')return await registry(read,size)
    check(a.action==='mft','未知操作')
    const header=await read(0,48),recordSize=u32(header,28)
    check(magic(header,0,'FILE')&&[512,1024,2048,4096].includes(recordSize)&&size%recordSize===0,'仅支持完整的原始 MFT 文件')
    const total=size/recordSize,offset=a.offset??0,limit=a.limit??50
    check(Number.isSafeInteger(offset)&&offset>=0&&offset<=total&&Number.isSafeInteger(limit)&&limit>=1&&limit<=500,'MFT 分页参数无效')
    const end=Math.min(total,offset+limit),records=[]
    for(let i=offset;i<end;i++)records.push(mftRecord(await read(i*recordSize,recordSize),i))
    return {format:'MFT',recordSize,total,offset,nextOffset:end<total?end:null,records,
      scope:'512 字节更新序列。仅驻留的标准信息和文件名，未重建数据流或外部路径。'}
  }finally{await h.close()}
}
