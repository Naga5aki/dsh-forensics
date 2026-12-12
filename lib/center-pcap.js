import {open} from 'node:fs/promises'

// Count records in classic PCAP, independently of capinfos. Reject unrecognized or partial data.
// Layout: https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-06.html
export async function countPcap(path,size,signal){
 if(!Number.isSafeInteger(size)||size<24)return null
 const f=await open(path,'r')
 try{
  if((await f.stat()).size!==size)return null
  const bytes=Buffer.allocUnsafe(Math.min(size,1024*1024))
  let pos=0,used=0,cursor=0
  async function fill(amount){
   if(pos>=cursor&&pos+amount<=cursor+used)return true
   cursor=pos
   used=(await f.read(bytes,0,Math.min(size-pos,bytes.length),pos)).bytesRead
   return used>=amount
  }
  if(!await fill(24))return null
  const tag=bytes.subarray(0,4).toString('hex')
  if(!['a1b2c3d4','d4c3b2a1','a1b23c4d','4d3cb2a1'].includes(tag))return null
  const le=tag.endsWith('b2a1')
  const u16=off=>le?bytes.readUInt16LE(off):bytes.readUInt16BE(off)
  const u32=off=>le?bytes.readUInt32LE(off):bytes.readUInt32BE(off)
  const snap=u32(16)
  if(u16(4)!==2||u16(6)!==4||!snap)return null
  let count=0
  pos=24
  while(pos<size){
   signal?.throwIfAborted()
   if(pos+16>size||!await fill(16))return null
   const length=u32(pos-cursor+8)
   if(length>snap||pos+16+length>size)return null
   pos+=16+length;count++
  }
  return pos===size?count:null
 }finally{await f.close()}
}