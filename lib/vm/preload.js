/** Optional disk-cache hinting. Never writes to the source or supplies bytes to the collector. */
import {open} from 'node:fs/promises'
import {setTimeout as delay} from 'node:timers/promises'
import {same,requireValue as check} from './runtime.js'
const MiB=1024**2

export function cacheWindow(index,p,progress,window=384*MiB){
 const {offsets,step,size}=index
 check(Number.isSafeInteger(progress)&&progress>=0&&progress<=p.lengthBytes&&
       Number.isSafeInteger(p.offsetBytes)&&p.offsetBytes>=0&&Number.isSafeInteger(p.lengthBytes)&&
       p.lengthBytes>0&&p.offsetBytes+p.lengthBytes<=size,'VM_INVALID_PREFETCH_PROGRESS')
 const offset=offsets[Math.floor((p.offsetBytes+progress)/step)]
 const end=offsets[Math.ceil((p.offsetBytes+p.lengthBytes)/step)]
 return {offset,stop:Math.min(end,offset+window)}
}
export async function withDiskCache({file,guard,index,partition,signal},fn){
 if(!partition||!index)return fn(()=>{})
 check(guard?.files.some(p=>same(p,file)),'VM_PREFETCH_OUTSIDE_GUARD')
 await guard.assertHeld()
 const fd=await open(file,'r')
 const stop=new AbortController()
 const cancel=AbortSignal.any([signal,stop.signal].filter(Boolean))
 let observation,worker,active=true
 const metrics={state:'ready',readBytes:0}
 try{
  check(index.step===32*MiB&&Number.isSafeInteger(index.size)&&index.size>0&&(await fd.stat()).size===index.length&&
        Array.isArray(index.offsets)&&index.offsets.length===Math.ceil(index.size/index.step)+1&&index.offsets.at(-1)===index.length&&
        index.offsets.every((a,i)=>Number.isSafeInteger(a)&&a>=0&&(!i||index.offsets[i-1]<a)),'VM_INVALID_PREFETCH_INDEX')
  async function work(){
    const buf=Buffer.allocUnsafe(4*MiB)
    let cursor=0,epoch=-1
    while(active&&!cancel.aborted){
      if(observation&&epoch!==observation.epoch){
        const {offset,stop:limit}=cacheWindow(index,partition,observation.bytes)
        epoch=observation.epoch
        cursor=Math.max(offset,cursor)
        if(observation.slow&&cursor>offset+64*MiB)cursor=offset
        metrics.state='warming'
        while(active&&!cancel.aborted&&epoch===observation.epoch&&cursor<limit){
          const n=Math.min(buf.length,limit-cursor)
          const {bytesRead}=await fd.read(buf,0,n,cursor)
          check(bytesRead===n,'VM_PREFETCH_SHORT_READ')
          cursor+=n
          metrics.readBytes+=n
          if(cancel.aborted)break
        }
        metrics.state='idle'
      }
      if(active&&!cancel.aborted)await delay(400,undefined,{signal:cancel})
    }
  }
  worker=work().catch(()=>{if(!cancel.aborted)metrics.state='unavailable'})
  const note=receipt=>{
    if(receipt.state==='running'&&['hashing','progress'].includes(receipt.lastEvent)){
      const bytes=receipt.progressBytes??0
      if(!observation||bytes>observation.bytes){
        const now=Date.now(),slow=observation&&(bytes-observation.bytes)<8*MiB*(now-observation.at)/1000
        observation={bytes,at:now,slow,epoch:(observation?.epoch??0)+1}
      }
    }else if(['complete','failed'].includes(receipt.state))active=false
    return {...metrics}
  }
  return await fn(note)
 }finally{
  active=false
  stop.abort()
  await worker
  await fd.close()
 }
}