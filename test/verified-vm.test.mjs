import {test} from 'node:test'
import assert from 'node:assert/strict'
import {crc32,deflateSync} from 'node:zlib'
import {join} from 'node:path'
import {randomUUID} from 'node:crypto'
import {tmpdir} from 'node:os'
import {mkdtemp,writeFile,readFile,rm,open,realpath} from 'node:fs/promises'
import {decodeFrame,readDisplay,hostFrame} from '../lib/vm/display.js'
import {fields,verifyIsolated} from '../lib/vm/chain.js'
import {verifierConfig,readSerial,verifyReport} from '../lib/vm/verification-media.js'
import {protectedProfile} from '../lib/vm/flow.js'
import {digest} from '../lib/vm/runtime.js'
import {underGuard,withReadGuard} from '../lib/vm/guard.js'
import {findings,chooseHashPartition} from '../lib/vm/findings.js'

const id='dfir-'+randomUUID(),nonce=randomUUID().replaceAll('-','')
const cfg=()=>verifierConfig(id,nonce,new Map())
async function temp(t){
 const folder=await realpath(await mkdtemp(join(tmpdir(),'dfir-vm-test-')))
 t.after(()=>rm(folder,{recursive:true,force:true,maxRetries:3}))
 return folder
}
function image(){
 const head=Buffer.alloc(13)
 head.writeUInt32BE(120)
 head.writeUInt32BE(70,4)
 head[8]=8
 head[9]=2
 function chunk(name,b){
   const h=Buffer.alloc(8+b.length+4)
   h.writeUInt32BE(b.length);h.write(name,4);b.copy(h,8)
   h.writeUInt32BE(crc32(h.subarray(4,h.length-4)),h.length-4)
   return h
 }
 const png=Buffer.concat([Buffer.from('89504e470d0a1a0a','hex'),chunk('IHDR',head),chunk('IDAT',deflateSync(Buffer.alloc(361*70))),chunk('IEND',Buffer.alloc(0))])
 const f=Buffer.alloc(75)
 f[0]=4;f[1]=29;f.write('checkpoint.mks.numScreenshots',2);f.writeUInt32LE(1,31)
 const group=Buffer.concat([f,png,Buffer.alloc(10,2)])
 const first=Buffer.alloc(92)
 first.write('d3bed3be','hex');first.writeUInt32LE(1,8);first.write('MKSVMX',12)
 first.writeBigUInt64LE(92n,76);first.writeBigUInt64LE(BigInt(group.length),84)
 return {png,group,checkpoint:Buffer.concat([first,group])}
}
test('console PNG is sourced from the MKSVMX directory and validated to IEND',async t=>{
 const dir=await temp(t),{group,png,checkpoint}=image()
 const frame=decodeFrame(group)
 assert.deepEqual([frame.width,frame.height,frame.sha256],[120,70,digest(png)])
 assert.ok(frame.bytes.equals(png))
 const file=join(dir,'test.vmss')
 await writeFile(file,checkpoint)
 assert.ok((await readDisplay(file)).bytes.equals(png))
 checkpoint.write('MEMORY',12);await writeFile(file,checkpoint)
 await assert.rejects(readDisplay(file),/GROUP_MISSING/)
 const corrupted=Buffer.from(group);corrupted[100]^=1
 assert.throws(()=>decodeFrame(corrupted),/CRC/)
 group[31]=2
 assert.throws(()=>decodeFrame(group),/SINGLE_DISPLAY/)
 assert.throws(()=>decodeFrame(group.subarray(0,31)),/SINGLE_DISPLAY/)
})
test('console capture resumes even on bad display, never resumes a prior suspend',async t=>{
 const dir=await temp(t),vmx=join(dir,'vm.vmx'),output=join(dir,'new.png')
 const after=cfg()+'checkpoint.vmState = "test.vmss"\n'
 await writeFile(vmx,cfg())
 await writeFile(join(dir,'test.vmss'),Buffer.alloc(256))
 let active=true
 const calls=[]
 const opts={id,vmx,output,checkDisk:false,running:async()=>active,run:async(name)=>{
   calls.push(name);active=name==='start'
   await writeFile(vmx,active?cfg():after)
   return {ok:true}
 }}
 await assert.rejects(hostFrame(opts),/CHECKPOINT/)
 assert.deepEqual(calls,['suspend','start'])
 assert.ok(active)
 await writeFile(vmx,after)
 await assert.rejects(hostFrame(opts),/PENDING_CHECKPOINT/)
 assert.equal(calls.length,2)
 await writeFile(vmx,cfg())
 await writeFile(join(dir,'test.vmss'),image().checkpoint)
 assert.ok((await hostFrame(opts)).resumed)
 assert.ok((await readFile(output)).equals(image().png))
})
test('verifier refuses network, USB, foreign serial outputs and duplicate config keys',()=>{
 const c=cfg()
 verifyIsolated(fields(c),id)
 assert.throws(()=>verifyIsolated(fields(c+'ethernet0.present = "TRUE"\n'),id),/CHANNEL/)
 assert.throws(()=>verifyIsolated(fields(c.replace('usb_xhci.present = "FALSE"','usb_xhci.present = "TRUE"')),id),/CHANNEL/)
 assert.throws(()=>verifyIsolated(fields(c.replace('dfir-'+nonce+'.log','unbound.log')),id),/CHANNEL/)
 assert.throws(()=>fields(c+'displayName = "different"\n'),/DUPLICATE/)
 assert.match(c,/independent-nonpersistent/)
})
test('serial frame replay, incomplete run and source boundary mismatch cannot produce answers',async t=>{
 const dir=await temp(t),name='dfir-'+nonce+'.log'
 const frame=r=>{
   const b=Buffer.from(JSON.stringify({version:1,nonce,...r}))
   return 'DSH1|'+b.toString('base64')+'|'+digest(b)+'\n'
 }
 const job={mediaBytes:16384,hashPartition:1,nonce,diskTag:digest('sector')}
 const layout={mediaBytes:16384,scheme:'GPT',sectorBytes:512,partitions:[{index:1,offsetBytes:512,lengthBytes:4096,type:'data',prefixSha256:digest('partition')}]}
 const records=[{event:'boot'},{event:'bound',...job,readOnly:true},{event:'layout',layout},
   {event:'digest',digest:{index:1,offsetBytes:512,lengthBytes:4096,sha256:digest('partition')}},{event:'complete'}]
 const log=records.map(frame).join('')
 await writeFile(join(dir,name),log)
 const events=await readSerial(dir,name,nonce)
 assert.equal(verifyReport(events,job,layout).digest.index,1)
 assert.throws(()=>verifyReport(events.slice(0,-1),job,layout),/INCOMPLETE/)
 assert.throws(()=>verifyReport(events,{...job,hashPartition:0},layout),/UNEXPECTED_DIGEST/)
 events[3].digest.offsetBytes++
 assert.throws(()=>verifyReport(events,job,layout),/HASH_BOUNDARY/)
 events[2].layout.partitions[0].lengthBytes++
 assert.throws(()=>verifyReport(events,job,layout),/SOURCE_MISMATCH/)
 await writeFile(join(dir,name),frame({event:'bound',nonce:'different'}))
 await assert.rejects(readSerial(dir,name,nonce),/REPLAY/)
 await writeFile(join(dir,name),log.replace(/\|[a-f0-9]{64}/,'|'+'0'.repeat(64)))
 await assert.rejects(readSerial(dir,name,nonce),/DIGEST/)
})
test('question matching depends on correlated static and guest records and exact partition extent',()=>{
 const questions=['计算设备名 TEST-PC 的系统分区 SHA256','远程桌面来源IP地址','Linux 当前状态','磁盘阵列类型','未知文件的版本号'].map((text,i)=>({text,id:'t'+i}))
 const ip='192.0.2.33'
 const channels=[1149,25].map((eventId,i)=>({sha256:digest('log'+i),records:[{address:ip,eventId,timeUtc:'2025-01-01T00:00:0'+i+'Z',recordId:i+1,field:'test'}]}))
 const systems=[{partition:3,offsetBytes:2048,system:{sha256:digest('system'),key:'ComputerName',computerName:'TEST-PC'},remoteDesktop:{complete:true,correlatedSources:[ip],channels}}]
 const layout={partitions:[{index:3,lengthBytes:4096,offsetBytes:2048},{index:4,swap:{state:'Hibernate (S4)',pageSha256:digest('swap'),signature:'S1SUSPEND'}},{index:5,md:{memberUUID:'ab'}},{index:6,md:{memberUUID:'cd'}}],arrays:[{complete:true,type:'RAID 0',arrayUUID:'aa',partitions:[5,6],chunkBytes:65536}]}
 const host={...layout,systems}
 const output=structuredClone({systems,layout,digest:{index:3,offsetBytes:2048,lengthBytes:4096,sha256:digest('digest')},linuxBlkid:[
  {index:4,kernelReadOnly:true,TYPE:'swsuspend',VERSION:'s1suspend'},...['ab','cd'].map((UUID_SUB,i)=>({index:5+i,kernelReadOnly:true,TYPE:'linux_raid_member',UUID:'aa',UUID_SUB}))]})
 assert.equal(chooseHashPartition(questions,systems),3)
 assert.deepEqual(findings(questions,output,host).map(x=>x.answer),[digest('digest'),ip,'Hibernate (S4)','RAID 0'])
 const target=[{id:'destination',text:'确定上题系统中曾被远程控制的 IP 地址'}]
 const lease={key:'Interfaces/test',field:'DhcpIPAddress',address:'192.0.2.41',start:1735689590,end:1735689630}
 assert.equal(findings(target,output,host).length,0)
 host.systems[0].system.interfaceLeases=[lease]
 const [bound]=findings(target,output,host)
 assert.equal(bound.kind,'rdp_target')
 assert.equal(bound.answer,lease.address)
 assert.equal(bound.guestQuote,ip)
 assert.equal(bound.hostQuote,lease.address)
 assert.equal(findings([questions[1]],output,host)[0].answer,ip)
 assert.equal(findings([{id:'unknown',text:'远程桌面地址'}],output,host).length,0)
 host.systems[0].system.interfaceLeases=[{...lease,end:1735689601}]
 assert.equal(findings(target,output,host).length,0)
 host.systems[0].system.interfaceLeases=[lease,{...lease,address:'192.0.2.40'}]
 assert.equal(findings(target,output,host).length,0)
 host.systems[0].system.interfaceLeases=[lease]
 output.systems[0].system.interfaceLeases=[{...lease,address:'192.0.2.45'}]
 assert.equal(findings(target,output,host).length,0)
 output.systems[0].system.interfaceLeases=[lease]
 assert.equal(findings(target,output,host)[0].answer,lease.address)
 host.systems[0].system.staticAddressPresent=true
 assert.equal(findings(target,output,host).length,0)
 output.digest.lengthBytes--
 output.systems[0].remoteDesktop.correlatedSources.push('192.0.2.9')
 output.linuxBlkid[0].kernelReadOnly=false
 output.linuxBlkid[1].UUID_SUB='different'
 assert.equal(findings(questions,output,host).length,0)
})
test('registered original is pinned by path as well as content',async t=>{
 const file=join(await temp(t),'disk.img'),sha256=digest('fixture')
 const ctx={evidencePaths:[file],evidenceHashes:[sha256],settings:{vm:{protectedSources:[{file,sha256}]}}}
 assert.equal(protectedProfile(ctx).index,0)
 assert.throws(()=>protectedProfile({...ctx,evidenceHashes:[digest('changed')]}),/DIGEST/)
 assert.equal(protectedProfile({...ctx,evidencePaths:[file+'2']}),null)
})
test('Windows read guard rejects writers, rechecks content outside scope',{skip:process.env.DFIR_TEST_NATIVE!=='1'||process.platform!=='win32'},async t=>{
 const f=join(await temp(t),'fixture.raw')
 await writeFile(f,'guard fixture')
 let count=0
 const get=()=>underGuard(f,async()=>++count)
 await withReadGuard([f],async guard=>{
   await assert.rejects(open(f,'r+'),/EBUSY|EPERM|EACCES/)
   assert.equal(await get(),1);assert.equal(await get(),1)
   await guard.assertHeld()
 })
 assert.equal(await get(),2)
 await writeFile(f,'guard released')
})
test('console OCR requires exact findings and treats boot prompts only as status',async()=>{
 const {compareScreen}=await import('../lib/vm/screen-ocr.js')
 const model={systems:[{system:{computerName:'LAB-HOST'},remoteDesktop:{correlatedSources:['192.0.2.15']}}],
   digest:{sha256:digest('example')},layout:{arrays:[{type:'RAID 0',complete:true}],partitions:[{swap:{state:'Hibernate (S4)'}}]}}
 const text='P6 ComputerName LAB-HOST\nCorrelated remote desktop source 192.0.2.15\nRAID © members [9,10]\nP8 S1SUSPEND Hibernate (S4)\n'+model.digest.sha256.slice(0,-1)+'z\n'
 const result=compareScreen(text,model)
 assert.equal(result.type,'offline_verifier')
 assert.deepEqual(result.checks.map(c=>c.state),['match','match','match','different','unreadable'])
 assert.equal(result.independentEvidence,false)
 assert.equal(result.checks.at(-1).value,undefined)
 assert.equal(compareScreen('Password: _\n',null).requiresAuthentication,true)
 assert.equal(compareScreen('密码： _\n',null).requiresAuthentication,true)
 assert.equal(compareScreen('loading',null).requiresAuthentication,null)
 assert.equal(compareScreen(text.replace('RAID ©','RAID 0')+model.digest.sha256,model).checks.filter(c=>c.state==='match').length,5)
})

test('fixed console comparisons preserve Tesseract warnings and never invent missing digits',async()=>{
 const {verifierFields,crossCheckConsole}=await import('../lib/vm/console-grid.js')
 const {compareScreen}=await import('../lib/vm/screen-ocr.js')
 const output={digest:{sha256:digest('example')},layout:{arrays:[{type:'RAID 1',complete:true}]}}
 const screen=compareScreen('RAID © members [8,9]\nPartition SHA-256\n???',output)
 const fixed=crossCheckConsole(screen,output,{raidLevel:'RAID 1',partitionSha256:digest('example')})
 assert.deepEqual(fixed.checks.map(x=>x.state),['match','match'])
 assert.deepEqual(fixed.checks.map(x=>x.tesseractState),['different','unreadable'])
 assert.equal(fixed.independentEvidence,false)
 const mismatch=crossCheckConsole(screen,output,{partitionSha256:digest('another')})
 assert.equal(mismatch.checks.at(-1).state,'different')
 assert.equal(mismatch.checks.at(-1).value,undefined)
 assert.deepEqual(crossCheckConsole(screen,output,{}),screen)
 const prompt=compareScreen('Password: _',output)
 assert.deepEqual(crossCheckConsole(prompt,output,{raidLevel:'RAID 1'}),prompt)
 for(const file of [Buffer.alloc(80),Buffer.from('invalid'),null,Buffer.from('89504e470d0a1a0a'.repeat(11),'hex')])
   assert.deepEqual(verifierFields(file),{})
})
test('a recorded power row requires a unique matching partition, signature and state',async()=>{
 const {crossCheckConsole}=await import('../lib/vm/console-grid.js')
 const {compareScreen}=await import('../lib/vm/screen-ocr.js')
 const item={index:3,swap:{state:'Hibernate (S4)',signature:'S2SUSPEND'}}
 const output={layout:{partitions:[item]}}
 const screen=compareScreen('P3   S2SUSPEND   unreadable',output)
 const field={index:3,signature:'S2SUSPEND',state:'Hibernate (S4)'}
 const check=(overrides={},model=output,ocr=screen)=>crossCheckConsole(ocr,model,{power:{...field,...overrides}}).checks[0]
 assert.equal(screen.checks[0].state,'unreadable')
 assert.deepEqual(check(),{key:'powerState',state:'match',reader:'console-8x16',tesseractState:'unreadable',value:item.swap.state})
 for(const bad of [{index:4},{signature:'ULSUSPEND'},{state:'unrecognized'}]){
   assert.equal(check(bad).state,'different')
   assert.equal(check(bad).value,undefined)
 }
 assert.deepEqual(check({},{layout:{partitions:[item,item]}}),screen.checks[0])
 assert.deepEqual(check({},{layout:{partitions:[{index:3,swap:{state:item.swap.state}}]}}),screen.checks[0])
 const conflict={...screen,checks:[{key:'powerState',state:'different'}]}
 assert.deepEqual(check({},output,conflict),conflict.checks[0])
 const locked=compareScreen('Password: _',output)
 assert.deepEqual(crossCheckConsole(locked,output,{power:field}),locked)
 assert.deepEqual(crossCheckConsole(screen,output,{}),screen)
})

test('a verifier screen without a requested digest can corroborate the swap header',
 {skip:!process.env.DFIR_SAMPLE_VM_SWAP_SCREEN},async()=>{
  const {verifierFields}=await import('../lib/vm/console-grid.js')
  const data=await readFile(process.env.DFIR_SAMPLE_VM_SWAP_SCREEN)
  const fields=verifierFields(data)
  assert.equal(fields.partitionSha256,undefined)
  assert.ok(Number.isSafeInteger(fields.power?.index)&&fields.power.index>0)
  assert.match(fields.power.signature,/^(?:S[12]|UL)SUSPEND$/)
  assert.equal(fields.power.state,'Hibernate (S4)')
  assert.match(fields.raidLevel,/^RAID \d{1,2}$/)
  assert.deepEqual(verifierFields(data.subarray(0,-1)),{})
})

test('approved Workstation verifier PNG decodes before any expected answer is supplied',
 {skip:!process.env.DFIR_SAMPLE_VM_SCREEN},async()=>{
 const {verifierFields}=await import('../lib/vm/console-grid.js')
 const {readFile}=await import('node:fs/promises')
 const bytes=await readFile(process.env.DFIR_SAMPLE_VM_SCREEN)
 const raw=verifierFields(bytes)
 assert.match(raw.raidLevel,/^RAID \d{1,2}$/)
 assert.match(raw.partitionSha256,/^[a-f0-9]{64}$/)
 assert.deepEqual(verifierFields(bytes.subarray(0,-1)),{})
 const mutated=Buffer.from(bytes)
 mutated[55]^=1
 assert.deepEqual(verifierFields(mutated),{})
})

test('protected preflight distinguishes an offline BootMagix mount, chain drift, busy and ready without starting a guest',
 {skip:process.platform!=='win32'||process.env.DFIR_TEST_NATIVE!=='1'},async t=>{
  const {mkdir}=await import('node:fs/promises')
  const {createVmApi}=await import('../lib/vm.js')
  const {isolatedText}=await import('../lib/vm/chain.js')
  const {fileIdentity}=await import('../lib/vm/guard.js')
  const root=await temp(t),app=process.env.APPDATA
  const top=join(root,'BootMagix','MountPoint','abcdef1234')
  const file=join(root,'subject.E01'),dir=join(root,id),vmx=join(dir,'vm.vmx'),workRoot=join(root,'workspace')
  const raw=join(top,'subject.dd'),data=Buffer.alloc(512,42)
  for(const folder of [dir,top,workRoot])await mkdir(folder,{recursive:true})
  await writeFile(file,data)
  const env={available:true,cliSha256:digest('cli'),masterSha256:digest('master'),masterRunning:true}
  const config=isolatedText('displayName = "'+id+'"\nnvme0:0.fileName = "disk0-000001.vmdk"\n',id)
  await writeFile(vmx,config)
  const base='CID=01234567\nparentCID=ffffffff\ncreateType="monolithicFlat"\nRDONLY 1 FLAT "'+raw+'" 0\n'
  await writeFile(join(dir,'disk0.vmdk'),base)
  const child=Buffer.alloc(1024)
  child.write('KDMV');child.writeBigUInt64LE(1n,12);child.writeBigUInt64LE(1n,28);child.writeBigUInt64LE(1n,36)
  child.write('CID=89abcdef\nparentCID=01234567\nparentFileNameHint="disk0.vmdk"\ncreateType="monolithicSparse"\nRW 1 SPARSE "disk0-000001.vmdk"\n',512)
  await writeFile(join(dir,'disk0-000001.vmdk'),child)
  const job=JSON.stringify({...env,id,vmx,guardVerified:true,state:'generated',started:false,accountAlert:false})
  await writeFile(join(root,id+'.json'),job)
  const binding={id,jobSha256:digest(job),vmxSha256:digest(config),baseSha256:digest(base),firstSector:digest(data)}
  const pin={...env,binding,file,outputRoot:root,allowCreate:false,sha256:digest(data),fileIdentity:await fileIdentity(file)}
  const ctx={caseId:'test',workRoot,evidencePaths:[file],evidenceHashes:[null],evidenceIdentities:[pin.fileIdentity],
    settings:{vm:{protectedSources:[pin],verifier:{file,sha256:digest(data)}}}}
  const api=createVmApi({environment:async()=>env,invoke:()=>assert.fail('preflight started a program')})
  const check=()=>api.vm('preflight',{disks:[[0]]},ctx)
  process.env.APPDATA=root
  try{
    const missing=await check()
    assert.equal(missing.ready,false)
    assert.equal(missing.chainChecked,false)
    assert.deepEqual(missing.blockers,['VM_MOUNT_OFFLINE'])
    await writeFile(raw,Buffer.alloc(512,3))
    assert.deepEqual((await check()).blockers,['VM_PROTECTED_CHAIN_CHANGED'])
    await writeFile(raw,data)
    const recovered=await check()
    assert.ok(recovered.ready&&recovered.chainChecked&&recovered.vmId===id&&recovered.directReadOnly)
    await writeFile(join(dir,'vm.vmx.lck'),'busy')
    assert.deepEqual((await check()).blockers,['VM_ALREADY_ACTIVE'])
    await writeFile(vmx,config+'\n')
    assert.deepEqual((await check()).blockers,['VM_PROTECTED_CHAIN_CHANGED'])
    assert.deepEqual(await readFile(file),data)
  }finally{if(app===undefined)delete process.env.APPDATA;else process.env.APPDATA=app}
})
