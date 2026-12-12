import {open,writeFile,readFile,copyFile,constants,lstat,rename,realpath} from 'node:fs/promises'
import {dirname,basename,join,isAbsolute} from 'node:path'
import {randomUUID} from 'node:crypto'
import {setTimeout as delay} from 'node:timers/promises'
import {digest,hashFile,same,requireValue as check,writeJSON,checked} from './runtime.js'
import {checkChain,fields,smallFile,requireIdle,verifyIsolated} from './chain.js'
import {workstation} from './vmware.js'

export function flatDescriptor(file,bytes,access='RDONLY'){
  check(!/["\x00-\x1f|]/.test(file)&&['RDONLY','RW'].includes(access)&&Number.isSafeInteger(bytes)&&bytes>0&&bytes%512===0,'VM_INVALID_DISK_EXTENT')
  return ['# Disk DescriptorFile','version=1','encoding="UTF-8"','CID=fffffffe','parentCID=ffffffff',
    'isNativeSnapshot="no"','createType="monolithicFlat"','',access+' '+bytes/512+' FLAT "'+file+'" 0','',
    'ddb.adapterType = "lsilogic"','ddb.geometry.cylinders = "'+Math.max(1,Math.floor(bytes/512/255/63))+'"',
    'ddb.geometry.heads = "255"','ddb.geometry.sectors = "63"','ddb.virtualHWVersion = "16"',''].join('\n')
}
export function verifierConfig(id,nonce,prev){
  const name='dfir-'+nonce
  const values={
    '.encoding':'UTF-8','config.version':'8','virtualHW.version':prev.get('virtualhw.version')||'20',
    displayName:id,guestOS:'debian12-64',memsize:'3072',numvcpus:'2','cpuid.coresPerSocket':'2',
    firmware:'bios','bios.bootOrder':'hdd','bios.hddOrder':'sata0:0,sata0:1,nvme0:0','bios.bootDelay':'1000',
    'uuid.action':'keep','tools.upgrade.policy':'manual','tools.syncTime':'FALSE','svga.autodetect':'TRUE',
    'usb.present':'FALSE','usb_xhci.present':'FALSE','ehci.present':'FALSE','vmci0.present':'FALSE','floppy0.present':'FALSE',
    'sound.present':'FALSE','parallel0.present':'FALSE','sharedFolder.maxNum':'0','hgfs.mapRootShare':'FALSE',
    'isolation.tools.hgfs.disable':'TRUE','isolation.tools.copy.disable':'TRUE','isolation.tools.paste.disable':'TRUE','isolation.tools.dnd.disable':'TRUE',
    'sata0.present':'TRUE','sata0:0.present':'TRUE','sata0:0.fileName':name+'-boot.vmdk','sata0:0.mode':'independent-nonpersistent',
    'sata0:1.present':'TRUE','sata0:1.fileName':name+'-job.vmdk','sata0:1.mode':'independent-nonpersistent',
    'nvme0.present':'TRUE','nvme0:0.present':'TRUE','nvme0:0.fileName':name+'-subject.vmdk','nvme0:0.mode':'independent-nonpersistent',
    'serial0.present':'TRUE','serial0.fileType':'file','serial0.fileName':name+'.log','serial0.startConnected':'TRUE',
    'serial0.yieldOnMsrRead':'TRUE','nvram':name+'.nvram','extendedConfigFile':name+'.vmxf','snapshot.disabled':'TRUE'
  }
  for(const [key,v] of prev)if(/^(?:uuid\.bios|uuid\.location|pciBridge\d+\.(?:present|virtualDev|functions|pciSlotNumber)|(?:nvme|sata)\d+\.pcislotnumber)$/i.test(key)){
    check(/^[\w. -]+$/.test(v),'VM_UNSAFE_PCI_DATA')
    values[key]=v
  }
  const result=Object.entries(values).map(([k,v])=>k+' = "'+v+'"').join('\n')+'\n'
  verifyIsolated(fields(result),id)
  return result
}
export async function readSerial(dir,name,nonce){
  check(name==='dfir-'+nonce+'.log'&&/^[a-f0-9]{32}$/.test(nonce),'VM_SERIAL_PATH')
  let input
  try{
    const path=await checked(dir,join(dir,name))
    if((await lstat(path)).size>8388608)check(false,'VM_SERIAL_SIZE')
    input=await readFile(path)
  }catch(e){if(['ENOENT','EBUSY'].includes(e.code))return [];throw e}
  const list=[]
  for(const match of input.toString('ascii').matchAll(/(?:^|[\r\n])DSH1\|([a-zA-Z0-9+/=]{1,360000})\|([0-9a-f]{64})(?=\r?\n)/g)){
    const data=Buffer.from(match[1],'base64')
    check(data.toString('base64')===match[1]&&digest(data)===match[2],'VM_SERIAL_DIGEST')
    const record=JSON.parse(data.toString('utf8'))
    check(record.version===1&&['boot','waiting','error','bound','layout','systems','digest','warning','complete','hashing','progress'].includes(record.event),'VM_SERIAL_SCHEMA')
    if(!['boot','waiting','error'].includes(record.event))check(record.nonce===nonce,'VM_SERIAL_REPLAY')
    list.push(record)
    check(list.length<5000,'VM_SERIAL_EVENT_LIMIT')
  }
  return list
}
export function verifyReport(events,job,expected){
  const pick=(event,optional=false)=>{
    const matches=events.filter(e=>e.event===event)
    check(matches.length===1||optional&&matches.length===0,'VM_MISSING_OR_DUPLICATE_'+event.toUpperCase())
    return matches[0]
  }
  check(!events.some(e=>e.event==='error')&&events.at(-1)?.event==='complete','VM_GUEST_INCOMPLETE')
  const boot=pick('boot'),bound=pick('bound'),e=pick('layout'),systems=pick('systems',true),hash=pick('digest',!job.hashPartition)
  check(events.every(r=>['boot','waiting','error'].includes(r.event)||r.nonce===job.nonce),'VM_SERIAL_REPLAY')
  check(!hash||job.hashPartition&&events.indexOf(e)<events.indexOf(hash),'VM_UNEXPECTED_DIGEST')
  check(boot===events[0]&&events.indexOf(bound)<events.indexOf(e)&&(!systems||events.indexOf(e)<events.indexOf(systems)),'VM_EVENT_SEQUENCE')
  check(bound.readOnly===true&&bound.nonce===job.nonce&&bound.mediaBytes===job.mediaBytes&&bound.diskTag===job.diskTag,'VM_SOURCE_BINDING')
  const layout=e.layout
  check(layout.mediaBytes===job.mediaBytes&&Array.isArray(layout.partitions)&&layout.partitions.length===expected.partitions.length&&
    layout.scheme===expected.scheme&&layout.sectorBytes===expected.sectorBytes,'VM_GUEST_PARTITIONS')
  for(const [i,p] of expected.partitions.entries()){
    const actual=layout.partitions[i]
    check(actual&&['index','offsetBytes','lengthBytes','prefixSha256','type'].every(k=>actual[k]===p[k]),'VM_GUEST_SOURCE_MISMATCH')
  }
  if(job.hashPartition){
    const row=layout.partitions.find(p=>p.index===job.hashPartition)
    check(row&&hash.digest.index===row.index&&hash.digest.lengthBytes===row.lengthBytes&&hash.digest.offsetBytes===row.offsetBytes&&
      /^[a-f0-9]{64}$/.test(hash.digest.sha256),'VM_HASH_BOUNDARY')
  }
  return {boot,bound,layout,linuxBlkid:e.linuxBlkid,systems:systems?.systems||[],digest:hash?.digest,warnings:events.filter(e=>e.event==='warning')}
}

export async function runVerifier({env,vmx,id,chain,media,expected,guard,signal,hashPartition=0,screen=true,timeoutMs,onProgress}){
  check(Number.isSafeInteger(hashPartition)&&hashPartition>=0&&(!hashPartition||expected.partitions.some(p=>p.index===hashPartition)),'VM_INVALID_HASH_PARTITION')
  const dir=dirname(vmx),hp=workstation(env.vmrun,vmx,id)
  await requireIdle(dir)
  check(!await hp.running()&&basename(vmx)==='vm.vmx'&&same(vmx,await checked(dir,vmx)),'VM_NOT_STOPPED')
  const earlier=await smallFile(vmx),prev=fields(earlier)
  verifyIsolated(prev,id)
  check(!prev.get('checkpoint.vmstate'),'VM_PREEXISTING_SUSPEND')
  const current=await checkChain(dir)
  check(current.baseSha256===chain.baseSha256&&same(current.mount,chain.mount)&&current.bytes===expected.mediaBytes&&current.firstSector===chain.firstSector,'VM_SUBJECT_CHANGED')
  const analyzer=media?.file
  check(typeof analyzer==='string'&&isAbsolute(analyzer)&&same(analyzer,await realpath(analyzer))&&guard.files.some(p=>same(p,analyzer)),'VM_ANALYZER_GUARD')
  check(/^[a-f0-9]{64}$/.test(media.sha256)&&await hashFile(analyzer,signal)===media.sha256,'VM_ANALYZER_HASH')
  const nonce=randomUUID().replaceAll('-',''),prefix='dfir-'+nonce
  const file=suffix=>join(dir,prefix+suffix)
  const receipt={id,nonce,startedAt:new Date(),state:'preparing',beforeSha256:digest(earlier),analyzerSha256:media.sha256,
      subjectDescriptorSha256:current.baseSha256,hashPartition,network:'none',mode:'offline-verifier',originalGuestLogin:false}
  const record=async()=>{await writeJSON(dir,prefix+'-run.json',receipt);await onProgress?.({...receipt})}
  const fd=await open(chain.mount,'r')
  const first=Buffer.alloc(65536)
  try{check((await fd.read(first,0,first.length,0)).bytesRead===first.length,'VM_SUBJECT_SHORT_READ')}finally{await fd.close()}
  const job={nonce,mediaBytes:chain.bytes,hashPartition,diskTag:digest(first)}
  const jobFile=Buffer.alloc(2*1024*1024)
  jobFile.write('DSH-JOB-V1\n'+JSON.stringify(job),'utf8')
  await writeFile(file('-job.img'),jobFile,{flag:'wx'})
  await writeFile(file('-boot.vmdk'),flatDescriptor(analyzer,(await lstat(analyzer)).size),{flag:'wx'})
  await writeFile(file('-job.vmdk'),flatDescriptor(prefix+'-job.img',jobFile.length),{flag:'wx'})
  await copyFile(current.base,file('-subject.vmdk'),constants.COPYFILE_EXCL)
  check(await hashFile(file('-subject.vmdk'))===current.baseSha256,'VM_SUBJECT_DESCRIPTOR_COPY')
  const cfg=verifierConfig(id,nonce,prev)
  const backup=file('-preserved.vmx.txt')
  await copyFile(vmx,backup,constants.COPYFILE_EXCL)
  check(await hashFile(backup)===receipt.beforeSha256,'VM_BACKUP')
  receipt.backup=basename(backup)
  receipt.temporarySha256=digest(cfg)
  await record()
  let events=[],frame
  const captured=new Set()
  try{
    await guard.assertHeld()
    signal?.throwIfAborted()
    await writeFile(vmx,cfg)
    check(await hashFile(vmx)===receipt.temporarySha256,'VM_VERIFIER_CONFIG')
    receipt.state='starting'
    await record()
    await hp.start()
    receipt.poweredOnAt=new Date()
    receipt.state='running'
    await record()
    const deadline=Date.now()+(timeoutMs??(hashPartition?12*3600000:600000))
    let last=-1
    for(;;){
      signal?.throwIfAborted()
      check(Date.now()<deadline,'VM_GUEST_TIMEOUT')
      await guard.assertHeld()
      const active=await hp.running()
      const data=await readSerial(dir,prefix+'.log',nonce)
      if(data.length>=events.length)events=data
      if(last!==events.length){
        last=events.length
        receipt.milestones=events.filter(e=>!['progress','waiting'].includes(e.event)).map(e=>e.event)
        receipt.lastEvent=events.at(-1)?.event
        receipt.progressBytes=events.findLast(e=>e.event==='digest')?.digest?.lengthBytes??events.findLast(e=>e.event==='progress')?.processed
        await record()
      }
      if(!active)break
      if(screen&&!captured.has(events.at(-1)?.event)&&['complete','error','hashing'].includes(events.at(-1)?.event)){
        const point=events.at(-1).event
        captured.add(point)
        try{
          frame=await hp.capture(prefix+'-'+point+'.png',{checkDisk:false,guard})
          receipt.frame=frame
          receipt.frames={...receipt.frames,[point]:frame}
        }catch(e){receipt.frameError=e.code||'VM_DISPLAY_UNAVAILABLE'}
        await record()
      }
      await delay(2400,undefined,{signal})
    }
    events=await readSerial(dir,prefix+'.log',nonce)
    const output=verifyReport(events,job,expected)
    receipt.reportSha256=digest(JSON.stringify(output))
    receipt.serialSha256=await hashFile(file('.log'))
    receipt.state='complete'
    return {vmId:id,mode:receipt.mode,output,frame,nonce,receipt}
  }catch(e){
    receipt.state='failed'
    receipt.failure=e.code||e.message
    throw e
  }finally{
    try{
      receipt.shutdown=await hp.stop({disposable:true})
      check(!await hp.running(),'VM_VERIFIER_STILL_RUNNING')
      for(let i=0;i<60;i++){
        try{await requireIdle(dir);break}catch(e){if(i===59)throw e}
        await delay(500)
      }
      check(await hashFile(backup)===receipt.beforeSha256,'VM_BACKUP_CHANGED')
      const temp=file('-restore.tmp')
      await copyFile(backup,temp,constants.COPYFILE_EXCL)
      await rename(temp,vmx)
      receipt.restored=await hashFile(vmx)===receipt.beforeSha256
      check(receipt.restored&&await hashFile(current.base)===current.baseSha256,'VM_RESTORE_FAILED')
      await guard.assertHeld()
      receipt.guardVerified=true
    }finally{receipt.endedAt=new Date();await record()}
  }
}