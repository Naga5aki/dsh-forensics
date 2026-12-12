// VMware Workstation writes its own console PNGs in the MKSVMX group.
// Only the group directory and this display group are read. Never read guest RAM.
import {open,writeFile} from 'node:fs/promises'
import {basename,dirname,join} from 'node:path'
import {crc32,inflateSync} from 'node:zlib'
import {checkChain,fields,smallFile,verifyIsolated} from './chain.js'
import {checked,requireValue as check,digest} from './runtime.js'

const pngHeader=Buffer.from('89504e470d0a1a0a','hex')
export function decodeFrame(group){
  check(Buffer.isBuffer(group)&&group.length<=32*1024**2,'VM_SCREEN_GROUP_SIZE')
  const marker=group.indexOf('checkpoint.mks.numScreenshots')
  check(marker===2&&group.length>=35&&group[0]===4&&group.readUInt32LE(marker+29)===1,'VM_SCREEN_REQUIRE_SINGLE_DISPLAY')
  const start=group.indexOf(pngHeader)
  check(start>marker&&start<1024,'VM_SCREEN_PNG_ABSENT')
  let offset=start+8,width,height,depth,color,interlace
  const data=[]
  for(let i=0;i<8192&&offset+12<=group.length;i++){
    const size=group.readUInt32BE(offset)
    check(size<=32*1024**2&&offset+size+12<=group.length,'VM_SCREEN_PNG_TRUNCATED')
    const name=group.toString('ascii',offset+4,offset+8)
    const block=group.subarray(offset+8,offset+size+8)
    check(crc32(group.subarray(offset+4,offset+size+8))===group.readUInt32BE(offset+size+8),'VM_SCREEN_PNG_CRC')
    offset+=size+12
    if(i===0){
      check(name==='IHDR'&&size===13,'VM_SCREEN_PNG_HEADER')
      width=block.readUInt32BE(0)
      height=block.readUInt32BE(4)
      depth=block[8]
      color=block[9]
      interlace=block[12]
      check(width>=80&&width<=8192&&height>=60&&height<=8192&&width*height<=16777216&&
           depth===8&&[0,2,3,4,6].includes(color)&&!block[10]&&!block[11]&&!interlace,'VM_SCREEN_PNG_FORMAT')
    }else if(name==='IDAT')data.push(block)
    else if(name==='IEND'){
      check(size===0&&data.length>0,'VM_SCREEN_PNG_END')
      const channels={0:1,2:3,3:1,4:2,6:4}[color]
      const stride=width*channels+1
      const pixels=inflateSync(Buffer.concat(data),{maxOutputLength:stride*height})
      check(pixels.length===stride*height,'VM_SCREEN_SCANLINES')
      for(let r=0;r<height;r++)check(pixels[r*stride]<=4,'VM_SCREEN_ROW_FILTER')
      const bytes=group.subarray(start,offset)
      return {bytes,width,height,sha256:digest(bytes)}
    }
  }
  check(false,'VM_SCREEN_PNG_INCOMPLETE')
}
export async function readDisplay(file){
  const fd=await open(file,'r')
  try{
    const size=(await fd.stat()).size
    async function read(at,n){
      check(Number.isSafeInteger(at)&&Number.isSafeInteger(n)&&at>=0&&n>0&&n<=32*1024**2&&at+n<=size,'VM_DISPLAY_BOUNDS')
      const b=Buffer.alloc(n)
      check((await fd.read(b,0,n,at)).bytesRead===n,'VM_DISPLAY_SHORT_READ')
      return b
    }
    const h=await read(0,12),count=h.readUInt32LE(8)
    check(['d2bed2be','d3bed3be'].includes(h.toString('hex',0,4))&&count>0&&count<=8192,'VM_DISPLAY_UNSUPPORTED_CHECKPOINT')
    const groups=await read(12,count*80)
    const matches=[]
    for(let i=0;i<count;i++){
      const g=groups.subarray(i*80,(i+1)*80)
      if(g.toString('ascii',0,64).split('\0')[0]==='MKSVMX')matches.push(g)
    }
    check(matches.length===1,'VM_DISPLAY_GROUP_MISSING')
    const off=Number(matches[0].readBigUInt64LE(64)),len=Number(matches[0].readBigUInt64LE(72))
    check(off>=12+count*80,'VM_DISPLAY_OFFSET')
    return decodeFrame(await read(off,len))
  }finally{await fd.close()}
}

// Capture is opt-in on a bound, isolated host. Suspend/resume is always a pair.
// Never issue a resume against a pre-existing suspended VM.
export async function hostFrame({vmx,id,running,run,output,checkDisk=true,guard}){
  const dir=dirname(vmx)
  check(dirname(output)===dir&&/^[a-z0-9_-]+\.png$/i.test(basename(output)),'VM_SCREEN_PATH')
  await checked(dir,vmx)
  check(await running(),'VM_SCREEN_NOT_RUNNING')
  const cfg=fields(await smallFile(vmx))
  verifyIsolated(cfg,id)
  check(!cfg.get('checkpoint.vmstate'),'VM_SCREEN_PENDING_CHECKPOINT')
  if(checkDisk)await checkChain(dir)
  if(guard)await guard.assertHeld()
  const startedAt=new Date().toISOString()
  const begun=Date.now()
  const r=await run('suspend',['hard'],180000)
  check(r.ok,'VMWARE_SUSPEND_UNCONFIRMED')
  let frame,resumed=false
  try{
    check(!await running(),'VM_SUSPEND_PENDING')
    const now=fields(await smallFile(vmx))
    verifyIsolated(now,id)
    check(cfg.get('uuid.bios')===now.get('uuid.bios'),'VM_DISPLAY_IDENTITY_CHANGED')
    const name=now.get('checkpoint.vmstate')
    check(name&&/^[\w .-]+\.vmss$/i.test(name)&&basename(name)===name,'VM_DISPLAY_CHECKPOINT_PATH')
    const checkpoint=await checked(dir,join(dir,name))
    frame=await readDisplay(checkpoint)
  }finally{
    const next=fields(await smallFile(vmx))
    verifyIsolated(next,id)
    check(cfg.get('uuid.bios')===next.get('uuid.bios'),'VM_DISPLAY_IDENTITY_CHANGED')
    if(guard)await guard.assertHeld()
    if(!await running()){
      const reply=await run('start',['nogui'],180000)
      check(reply.ok,'VMWARE_RESUME_FAILED')
    }
    resumed=await running()
    check(resumed,'VMWARE_RESUME_UNCONFIRMED')
  }
  const elapsedMs=Date.now()-begun
  const {bytes,...info}=frame
  await writeFile(output,bytes,{flag:'wx',mode:0o600})
  return {...info,path:output,ok:true,source:'workstation-checkpoint-display',resumed,elapsedMs,startedAt,interactive:false}
}