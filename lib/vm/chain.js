import {lstat,open,readFile,realpath,writeFile,readdir,copyFile,constants} from 'node:fs/promises'
import {join,basename,dirname,isAbsolute} from 'node:path'
import {requireValue as check,checked,same,within,hashFile,digest} from './runtime.js'
import {machineId} from './create-offline.js'

function field(text,key){
  const re=new RegExp('^\\s*'+key+'\\s*=\\s*"?([^"\\s]+)"?\\s*$','gmi')
  const list=[...text.matchAll(re)]
  check(list.length===1,'VM_DESCRIPTOR_FIELD')
  return list[0][1]
}
function singleExtent(body) {
  const lines=body.split(/\r?\n/).filter(s=>/^\s*(RW|RDONLY|NOACCESS)\b/i.test(s))
  check(lines.length===1,'VM_EXTENT_COUNT')
  return lines[0].trim()
}
export async function smallFile(path,cap=262144){
  const st=await lstat(path)
  check(st.isFile()&&st.nlink===1&&st.size>0&&st.size<=cap,'VM_CONFIG_SIZE')
  return new TextDecoder('utf-8',{fatal:true}).decode(await readFile(path))
}
export async function sparseDescriptor(path) {
  const fd=await open(path,'r')
  try{
    const hdr=Buffer.alloc(512)
    check((await fd.read(hdr,0,512,0)).bytesRead===512&&hdr.toString('ascii',0,4)==='KDMV','VM_NOT_SPARSE')
    const offset=Number(hdr.readBigUInt64LE(28))*512, length=Number(hdr.readBigUInt64LE(36))*512
    check(offset===512&&length>0&&length<=256*1024,'VM_DESCRIPTOR_BOUNDS')
    const b=Buffer.alloc(length)
    check((await fd.read(b,0,length,offset)).bytesRead===length,'VM_DESCRIPTOR_TRUNCATED')
    return {sectors:Number(hdr.readBigUInt64LE(12)),text:new TextDecoder('utf-8',{fatal:true}).decode(b).split('\0')[0]}
  }finally{await fd.close()}
}
export async function checkChain(dir,slot=0,mountRoot=join(process.env.APPDATA||'','BootMagix','MountPoint')){
  check(Number.isInteger(slot)&&slot>=0&&slot<16&&isAbsolute(mountRoot),'VM_CHAIN_ARGUMENT')
  const base=await checked(dir,join(dir,'disk'+slot+'.vmdk'))
  const parent=await smallFile(base)
  const id=field(parent,'CID')
  check(/^[0-9a-f]{8}$/i.test(id)&&field(parent,'parentCID')==='ffffffff'&&field(parent,'createType')==='monolithicFlat','VM_PARENT_INVALID')
  const extent=singleExtent(parent).match(/^RDONLY\s+(\d+)\s+FLAT\s+"([^"\r\n]+)"\s+0$/)
  check(extent&&Number.isSafeInteger(Number(extent[1])*512)&&Number(extent[1])>0,'VM_PARENT_MUST_BE_READ_ONLY')
  const vmx=await checked(dir,join(dir,'vm.vmx'))
  const selected=[...fields(await smallFile(vmx))].filter(([k,v])=>/^(nvme|scsi|ide|sata)\d+:\d+\.filename$/.test(k)&&v.startsWith('disk'+slot+'-'))
  check(selected.length===1&&/^disk\d+-[0-9]{6}\.vmdk$/.test(selected[0][1]),'VM_EXPECT_SNAPSHOT')
  const number=Number(selected[0][1].slice(-11,-5))
  check(number>=1&&number<=32,'VM_SNAPSHOT_DEPTH')
  let child=base,childCid=id
  const layers=[]
  for(let i=1;i<=number;i++){
    const next=await checked(dir,join(dir,'disk'+slot+'-'+String(i).padStart(6,'0')+'.vmdk'))
    const delta=await sparseDescriptor(next)
    check(field(delta.text,'parentCID')===childCid&&field(delta.text,'parentFileNameHint')===basename(child)&&
          field(delta.text,'createType')==='monolithicSparse','VM_CHILD_PARENT_MISMATCH')
    const childExtent=singleExtent(delta.text).match(/^RW\s+(\d+)\s+SPARSE\s+"([^"\r\n]+)"$/)
    check(childExtent&&Number(extent[1])===delta.sectors&&Number(childExtent[1])===delta.sectors&&childExtent[2]===basename(next),'VM_CHILD_EXTENT')
    childCid=field(delta.text,'CID')
    check(/^[0-9a-f]{8}$/i.test(childCid),'VM_CHILD_CID')
    layers.push({file:basename(next),parent:basename(child),cid:childCid})
    child=next
  }
  check(basename(child)===selected[0][1],'VM_DISK_SELECTION')
  const mount=extent[2]
  function inaccessible(e){
    if(['ENOENT','ENODEV','ENXIO'].includes(e.code))check(false,'VM_MOUNT_OFFLINE')
    throw e
  }
  check(isAbsolute(mount)&&within(mountRoot,mount)&&same(dirname(dirname(mount)),mountRoot)&&
        /^[0-9a-f]{8,64}$/i.test(basename(dirname(mount)))&&/\.dd$/i.test(basename(mount))&&
        !/[:\x00-\x1f]/.test(basename(mount))&&same(mountRoot,await realpath(mountRoot).catch(inaccessible)),'VM_MOUNT_NOT_BOOTMAGIX')
  const info=await lstat(mount).catch(inaccessible),folder=await lstat(dirname(mount)).catch(inaccessible)
  check(info.isFile()&&!info.isSymbolicLink()&&folder.isDirectory()&&!folder.isSymbolicLink()&&
        info.size===Number(extent[1])*512,'VM_MOUNT_LENGTH')
  let driver=false
  try{check(same(mount,await realpath(mount))&&info.nlink===1,'VM_MOUNT_REDIRECTED')}
  catch(e){
    // BootMagix implements a virtual filesystem whose file IDs and link counts are zero.
    // Only this exact driver signature within its canonical mount root may lack realpath.
    if(e.code!=='ENOENT'||process.platform!=='win32'||info.nlink!==0||info.ino!==0||folder.nlink!==0||folder.ino!==0||
       !same(mountRoot,join(process.env.APPDATA,'BootMagix','MountPoint')))throw e
    driver=true
  }
  const fd=await open(mount,'r').catch(inaccessible)
  try{
    const b=Buffer.alloc(512)
    check((await fd.read(b,0,b.length,0)).bytesRead===b.length,'VM_MOUNT_INACCESSIBLE')
    return {base,child,mount,bytes:info.size,readOnly:true,driver,firstSector:digest(b),baseSha256:digest(parent),baseCid:id,childCid,layers}
  }finally{await fd.close()}
}

export function fields(data){
  const m=new Map()
  for(const line of data.split(/\r?\n/)){
    if(/^\s*(#|$)/.test(line))continue
    const match=line.match(/^\s*([\w.:-]+)\s*=\s*"([^"\0\r\n]*)"\s*$/)
    check(match,'VM_UNRECOGNIZED_LINE')
    const key=match[1].toLowerCase()
    check(!m.has(key),'VM_DUPLICATE_CONFIG')
    m.set(key,match[2])
  }
  return m
}
export function verifyIsolated(pairs,id) {
  check(machineId.test(id)&&pairs.get('displayname')===id,'VM_DISPLAY_MISMATCH')
  for(const [k,v] of pairs){
    if((/^(ethernet|usb|usb_xhci|ehci|xhci|sound|vmci|parallel|serial|floppy|vmmouse)\d*\.present$/.test(k)||
       /^sharedfolder\d+\.enabled$/.test(k)||k==='remotedisplay.vnc.enabled')&&v.toLowerCase()==='true'){
       if(k==='serial0.present'&&pairs.get('serial0.filetype')==='file'&&/^dfir-[a-f0-9]{32}\.log$/.test(pairs.get('serial0.filename')))continue
       check(false,'VM_EXTERNAL_CHANNEL')
    }
    if(/^(scsi|sata|ide|nvme)\d+:\d+\.devicetype$/.test(k)&&/raw|passthru|cdrom|atapi/i.test(v)){
      check(pairs.get(k.replace(/devicetype$/,'present'))?.toLowerCase()==='false','VM_EXTERNAL_DEVICE')
    }
  }
  for(const name of ['hgfs','copy','paste','dnd'])check(pairs.get('isolation.tools.'+name+'.disable')?.toLowerCase()==='true','VM_HOST_CHANNEL')
  check(pairs.get('sharedfolder.maxnum')==='0'&&pairs.get('hgfs.maprootshare')?.toLowerCase()==='false','VM_SHARE_POLICY')
}

export function isolatedText(text,id){
  const pairs=fields(text)
  check(pairs.get('displayname')===id&&machineId.test(id),'VM_IDENTITY_MISMATCH')
  const trusted=/^(?:\.encoding|config\.version|virtualhw\.version|guestos|firmware|numvcpus|memsize|cpuid\.corespersocket|displayname|bios\.bootdelay|svga\.autodetect|pcibridge\d+\.(?:present|virtualdev|functions|pcislotnumber)|hpet0\.present|powertype\.\w+|(?:nvme|scsi|ide|sata)\d+\.(?:present|pcislotnumber|virtualdev))$/
  const out=[]
  for(const [k,v] of pairs){
    if(trusted.test(k)){
      check(/^[A-Za-z0-9_. -]+$/.test(v),'VM_CONFIG_UNSAFE')
      out.push([k,v])
    }else if(/^(?:nvme|sata|ide|scsi)\d+:\d+\.filename$/.test(k)){
      check(/^disk\d+-[0-9]{6}\.vmdk$/.test(v),'VM_UNEXPECTED_DEVICE_FILE')
      out.push([k,v],[k.replace(/filename$/,'present'),'TRUE'])
    }
  }
  check(out.filter(([k])=>k.endsWith('.filename')).length===1,'VM_EXPECT_ONE_SYSTEM_DISK')
  for(const key of ['usb','ehci','usb_xhci','vmci0','sound','floppy0','serial0','parallel0'])out.push([key+'.present','FALSE'])
  for(const s of ['hgfs','copy','paste','dnd'])out.push(['isolation.tools.'+s+'.disable','TRUE'])
  out.push(['hgfs.maprootshare','FALSE'],['sharedFolder.maxNum','0'],['tools.upgrade.policy','manual'],['bios.bootOrder','hdd'],
           ['uuid.action','keep'],['tools.syncTime','FALSE'],['usb.generic.autoconnect','FALSE'])
  const data=out.map(([k,v])=>k+' = "'+v+'"').join('\n')+'\n'
  verifyIsolated(fields(data),id)
  return data
}
export async function requireIdle(dir){
  const files=await readdir(dir)
  check(!files.some(p=>/\.(lck|lock)$/i.test(p)),'VM_ACTIVE_LOCK_PRESENT')
}
export async function isolateNew(job){
  check(job.state==='generated'&&job.started===false&&job.accountAlert===false&&job.guardVerified===true,'VM_JOB_UNVERIFIED')
  const dir=dirname(job.vmx)
  check(basename(dir)===job.id&&basename(job.vmx)==='vm.vmx','VM_JOB_ID')
  await requireIdle(dir)
  const vmx=await checked(dir,job.vmx)
  const before=await smallFile(vmx)
  check(await hashFile(vmx)===job.vmxSha256,'VM_CONFIG_CHANGED')
  const chain=await checkChain(dir)
  const hardened=isolatedText(before,job.id)
  await copyFile(vmx,join(dir,'dfir-original.vmx.txt'),constants.COPYFILE_EXCL)
  await writeFile(vmx,hardened,{flag:'w'})
  check(await hashFile(vmx)===digest(hardened),'VM_CONFIG_NOT_SAVED')
  return {chain,vmx,vmxSha256:digest(hardened)}
}