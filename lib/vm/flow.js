import {open,readFile,writeFile,realpath,lstat,copyFile,constants,rename} from 'node:fs/promises'
import {basename,dirname,join,isAbsolute} from 'node:path'
import {randomUUID} from 'node:crypto'
import {setTimeout as delay} from 'node:timers/promises'
import {requireValue as check,hashFile,same,within,locked,checked,readJSON,writeJSON,digest} from './runtime.js'
import {withReadGuard,fileIdentity} from './guard.js'
import {createOffline,machineId} from './create-offline.js'
import {checkChain,fields,smallFile,verifyIsolated,requireIdle,isolateNew} from './chain.js'
import {workstation} from './vmware.js'
import {diskRead} from '../disk.js'
import {images} from './images.js'
import {runVerifier,readSerial,verifyReport} from './verification-media.js'
import {withDiskCache} from './preload.js'
import {chooseHashPartition,findings} from './findings.js'

export function protectedProfile(ctx,args={}){
  const policy=ctx.settings?.vm
  if(!Array.isArray(policy?.protectedSources))return null
  const requested=args.disks||(ctx.evidencePaths?.length===1?[[0]]:null)
  if(!Array.isArray(requested)||requested.length!==1||requested[0]?.length!==1)return null
  const i=requested[0][0]
  if(!Number.isInteger(i)||i<0||!ctx.evidencePaths?.[i])return null
  const file=ctx.evidencePaths[i]
  const entry=policy.protectedSources.find(p=>typeof p.file==='string'&&isAbsolute(p.file)&&same(p.file,file))
  if(!entry)return null
  const identity=ctx.evidenceIdentities?.[i]
  const identityOnly=!!identity&&ctx.evidenceHashes?.[i]===null
  check(typeof entry.sha256==='string'&&/^[a-f0-9]{64}$/.test(entry.sha256),'VM_GUARDED_SOURCE_DIGEST')
  if(identityOnly)check(entry.binding?.id&&identity===entry.fileIdentity&&/^v1(:\d+){6}$/.test(identity),'VM_IDENTITY_NOT_REGISTERED')
  else check(entry.sha256===ctx.evidenceHashes?.[i],'VM_GUARDED_SOURCE_DIGEST')
  return {...entry,index:i,file,media:policy.verifier,identityOnly}
}
function engine(entry,env){
  check(env.available&&env.cliSha256&&env.cliSha256===entry.cliSha256&&env.masterSha256===entry.masterSha256,'VM_PROTECTED_ENGINE_CHANGED')
}
export function protectedStatus(entry,env){
  const blockers=[]
  try{engine(entry,env)}catch(e){blockers.push(e.code)}
  if(!entry.media?.sha256||!entry.media?.file)blockers.push('VM_VERIFIER_NOT_CONFIGURED')
  return {ready:!blockers.length,blockers,vmId:entry.binding?.id,network:'none',strategy:'windows_deny_write_and_vmware_delta',
    directReadOnly:true,diskCount:1,originalGuestLogin:false,accountPolicy:'keep',capture:'host_checkpoint',requiresNewCopy:false}
}
function localKey(entry){return 'vm-binding-'+entry.sha256+'.json'}
async function bindingFor(ctx,entry){
  if(entry.binding)return entry.binding
  try{
    const b=await readJSON(ctx.workRoot,localKey(entry))
    check(b.caseId===ctx.caseId&&b.source===entry.sha256,'VM_BINDING_SCOPE')
    return b
  }catch(e){if(e.code==='ENOENT')return null;throw e}
}
async function validateExisting(entry,binding,env){
  engine(entry,env)
  check(binding&&machineId.test(binding.id),'VM_PROTECTED_BINDING_REQUIRED')
  const dir=await checked(entry.outputRoot,join(entry.outputRoot,binding.id),true)
  const jobPath=await checked(entry.outputRoot,join(entry.outputRoot,binding.id+'.json'))
  check(await hashFile(jobPath)===binding.jobSha256,'VM_JOB_TAMPERED')
  const job=await readJSON(entry.outputRoot,binding.id+'.json')
  const vmx=await checked(dir,join(dir,'vm.vmx'))
  check(job.id===binding.id&&same(job.vmx,vmx)&&job.guardVerified&&job.state==='generated'&&
    job.started===false&&job.accountAlert===false&&job.masterSha256===env.masterSha256&&job.cliSha256===env.cliSha256,'VM_UNVERIFIED_JOB')
  const config=await smallFile(vmx)
  verifyIsolated(fields(config),binding.id)
  check(digest(config)===binding.vmxSha256,'VM_PROTECTED_CONFIGURATION_CHANGED')
  const chain=await checkChain(dir)
  check(chain.baseSha256===binding.baseSha256&&chain.firstSector===binding.firstSector,'VM_PROTECTED_CHAIN_CHANGED')
  return {id:binding.id,vmx,dir,chain,job}
}
// A live master can outlast its virtual disk mount. Check the actual registered
// chain at preflight, and check it again at use time under the machine lock.
export const preflightReasons=Object.freeze({
  VM_MOUNT_OFFLINE:'火眼原挂载已离线。请在火眼仿真中恢复同一台虚拟机的原镜像挂载，确认虚拟机已关机后重试。',
  VM_PROTECTED_CHAIN_CHANGED:'火眼虚拟机配置、父盘或差分盘与登记记录不符，请核对原绑定。',
  VM_PROTECTED_BINDING_REQUIRED:'本机尚未登记可用的火眼仿真机，也未启用首次创建。请核对来源登记。',
  VM_ALREADY_ACTIVE:'VMware 仍占用这台仿真机。若已关机，请关闭对应标签页后重试。请保留火眼挂载和锁文件。'
})
export async function protectedPreflight(ctx,entry,env){
  const state=protectedStatus(entry,env)
  if(!state.ready)return state
  const blocked=code=>({...state,ready:false,chainChecked:false,blockers:[code]})
  try{
    const binding=await bindingFor(ctx,entry)
    if(!binding)return entry.allowCreate===true?state:blocked('VM_PROTECTED_BINDING_REQUIRED')
    state.vmId=binding.id
    ctx.signal?.throwIfAborted()
    await withReadGuard([entry.file],async guard=>{
      if(entry.identityOnly)check(entry.fileIdentity===await fileIdentity(entry.file),'VM_IDENTITY_NOT_REGISTERED')
      const {dir}=await validateExisting(entry,binding,env)
      await requireIdle(dir)
      await guard.assertHeld()
    })
    ctx.signal?.throwIfAborted()
    return {...state,chainChecked:true}
  }catch(e){
    ctx.signal?.throwIfAborted()
    if(e.code==='VM_ACTIVE_LOCK_PRESENT')return blocked('VM_ALREADY_ACTIVE')
    if(e.code==='VM_MOUNT_OFFLINE'||e.code==='VM_IDENTITY_NOT_REGISTERED')return blocked(e.code)
    if(/^VM_GUARD_/.test(e.code))return blocked('READ_GUARD')
    return blocked('VM_PROTECTED_CHAIN_CHANGED')
  }
}

async function provision(ctx,entry,env,guard,signal,host){
  check(entry.allowCreate===true&&host.systems?.some(i=>i.system?.computerName),'VM_NEEDS_REGISTERED_WINDOWS_SYSTEM')
  const id='dfir-'+randomUUID()
  const job=await createOffline({env,files:[entry.file],out:entry.outputRoot,id,guard,signal,recordFile:id+'.json'})
  const {vmxSha256,chain}=await isolateNew(job)
  const b={id,vmxSha256,caseId:ctx.caseId,source:entry.sha256,firstSector:chain.firstSector,
    baseSha256:chain.baseSha256,jobSha256:await hashFile(join(entry.outputRoot,id+'.json'))}
  await writeJSON(ctx.workRoot,localKey(entry),b)
  return b
}
export async function protectedFlow(action,args,ctx,entry,env){
  check(['create','solve','capture','status','review_run'].includes(action),'VM_GUARDED_ACTION_UNAVAILABLE')
  engine(entry,env)
  check(ctx.caseId&&isAbsolute(ctx.workRoot)&&isAbsolute(entry.outputRoot)&&same(entry.outputRoot,await realpath(entry.outputRoot))&&
    !within(entry.outputRoot,entry.file)&&!entry.outputRoot.startsWith('\\\\'),'VM_OUTPUT_SCOPE')
  await images([[entry.index]],ctx)
  if(action==='solve'||action==='review_run')check(entry.media?.sha256&&entry.media?.file,'VM_ANALYZER_NOT_CONFIGURED')
  const files=[entry.file,...(action==='solve'?[entry.media.file]:[])]
  return locked('source-'+entry.sha256,()=>withReadGuard(files,async(guard,loss)=>{
    const signal=AbortSignal.any([ctx.signal,loss].filter(Boolean))
    if(entry.identityOnly){
      check(action!=='review_run'&&entry.fileIdentity===await fileIdentity(entry.file),'VM_IDENTITY_NOT_REGISTERED')
    }
    let b=await bindingFor(ctx,entry)
    if(args.vmId)check(b?.id===args.vmId,'VM_IDENTITY_CASE_MISMATCH')
    let host
    if(!b||action==='solve'||action==='review_run'){
      check(b||['create','solve'].includes(action),'VM_PROTECTED_BINDING_REQUIRED')
      host=await diskRead([entry.file],{action:'remote_sessions',prefetch:entry.prefetch===true&&action==='solve'&&args.partition!==0},{...ctx,signal})
      await guard.assertHeld()
    }
    const reused=!!b
    if(!b)b=await provision(ctx,entry,env,guard,signal,host)
    return locked('vmware-'+b.id,async()=>{
      const {id,vmx,dir,chain}=await validateExisting(entry,b,env)
      const ws=workstation(env.vmrun,vmx,id)
      const running=await ws.running()
      const state={vmId:id,running,state:running?'running':'stopped',network:'none',readOnly:true,reused,sourceSha256:entry.identityOnly?null:entry.sha256,...entry.identityOnly?{hashMode:'identity'}:{}}
      if(action==='status'||action==='create')return state
      check(!running,'VM_ALREADY_RUNNING')
      await requireIdle(dir)
      if(action==='capture'){
        check(entry.allowBoot===true,'VM_NATIVE_BOOT_NOT_ENABLED')
        const tag=randomUUID().replaceAll('-','')
        const saved=join(dir,'dfir-'+tag+'-before.vmx.txt')
        await copyFile(vmx,saved,constants.COPYFILE_EXCL)
        const ms=(args.delaySeconds??25)*1000
        check(Number.isSafeInteger(ms)&&ms>=8000&&ms<=150000,'VM_CAPTURE_DELAY')
        let frame
        try{
          await ws.start()
          await delay(ms,undefined,{signal})
          frame=await ws.capture('dfir-'+tag+'-native.png',{guard})
        }finally{
          state.stop=await ws.stop({disposable:true})
          for(let i=0;i<50;i++){try{await requireIdle(dir);break}catch(e){if(i===49)throw e;await delay(500)}}
          check(!await ws.running()&&await hashFile(saved)===b.vmxSha256,'VM_CAPTURE_RESTORE_UNSAFE')
          const temp=saved+'.tmp'
          await copyFile(saved,temp,constants.COPYFILE_EXCL)
          await rename(temp,vmx)
          check(await hashFile(vmx)===b.vmxSha256,'VM_CAPTURE_RESTORE_FAILED')
        }
        return {...state,frame,artifact:{...frame,bytes:(await lstat(frame.path)).size},restored:true}
      }
      let result
      if(action==='solve'){
        const hashPartition=args.partition??chooseHashPartition(ctx.questions,host.systems)
        const index=host.readHints
        delete host.readHints
        const partition=host.partitions.find(p=>p.index===hashPartition)
        result=await withDiskCache({file:entry.file,guard,index,partition,signal},note=>
          runVerifier({env,vmx,id,chain,media:entry.media,expected:host,guard,signal,hashPartition,
            onProgress:async p=>{
              ctx.onDisplay?.(p)
              await writeJSON(ctx.workRoot,'vm-progress-'+ctx.jobId+'.json',{...p,totalBytes:partition?.lengthBytes,cache:note(p)})
            }}))
      }else{
        // A previous result can be replayed only when a trusted, local binding pins its receipt.
        const pin=(entry.auditedRuns||[]).find(x=>x.nonce===args.nonce)
        check(pin&&/^[0-9a-f]{32}$/.test(pin.nonce),'VM_UNREGISTERED_RUN')
        const name='dfir-'+pin.nonce
        check(await hashFile(await checked(dir,join(dir,name+'-run.json')))===pin.sha256,'VM_RECEIPT_TAMPERED')
        const receipt=await readJSON(dir,name+'-run.json')
        check(receipt.id===id&&receipt.nonce===pin.nonce&&receipt.state==='complete'&&receipt.guardVerified&&receipt.restored&&
              receipt.analyzerSha256===entry.media.sha256&&receipt.subjectDescriptorSha256===b.baseSha256,'VM_RECEIPT_IDENTITY')
        const log=await checked(dir,join(dir,name+'.log'))
        check(await hashFile(log)===receipt.serialSha256,'VM_LOG_TAMPERED')
        const events=await readSerial(dir,name+'.log',pin.nonce)
        const jobPath=await checked(dir,join(dir,name+'-job.img'))
        check((await lstat(jobPath)).size===2*1024**2,'VM_QUERY_SIZE')
        const packet=await readFile(jobPath)
        check(packet.subarray(0,11).toString()==='DSH-JOB-V1\n','VM_QUERY_TAG')
        const job=JSON.parse(packet.toString('utf8',11,packet.indexOf(0)))
        check(job.nonce===pin.nonce&&job.hashPartition===receipt.hashPartition&&job.mediaBytes===chain.bytes,'VM_QUERY_SCOPE')
        const handle=await open(chain.mount,'r')
        const initial=Buffer.alloc(65536)
        try{check((await handle.read(initial,0,initial.length,0)).bytesRead===initial.length&&digest(initial)===job.diskTag,'VM_REPLAY_MEDIA_MISMATCH')}
        finally{await handle.close()}
        const output=verifyReport(events,job,host)
        check(digest(JSON.stringify(output))===receipt.reportSha256,'VM_REPORT_TAMPERED')
        result={vmId:id,mode:receipt.mode,output,frame:receipt.frame,nonce:receipt.nonce,receipt,replayed:true}
      }
      check(result.receipt.restored&&result.receipt.guardVerified,'VM_UNRESTORED')
      if(result.frame){
        const f=await checked(dir,result.frame.path)
        check(await hashFile(f)===result.frame.sha256&&/\.png$/i.test(f),'VM_FRAME_TAMPERED')
        result.artifact={...result.frame,bytes:(await lstat(f)).size}
      }
      const matched=findings(ctx.questions, result.output,host)
      return {...result,evidenceEligible:true,findings:matched,host,
        source:{evidenceId:'ev-'+(entry.index+1),sha256:entry.identityOnly?null:entry.sha256,
          ...entry.identityOnly?{hashMode:'identity',fileIdentity:entry.fileIdentity}:{}},network:'none'}
    })
  }))
}
// A simulation belongs to this case. A captured screen or replay alone cannot satisfy it.
export function matchSource(source,ev){
 if(!source||!ev||!ev.id||source.evidenceId!==ev.id)return false
 if(ev.hashMode==='identity')return ev.sha256===null&&source.sha256===null&&source.hashMode==='identity'&&
   /^v1(:\d+){6}$/.test(ev.fileIdentity)&&source.fileIdentity===ev.fileIdentity
 return !!ev.sha256&&source.sha256===ev.sha256&&!source.hashMode
}
export function matchSolve(v,ev,id){
 const r=v?.receipt
 return !!(v?.evidenceEligible===true&&v.mode==='offline-verifier'&&!v.replayed&&v.network==='none'&&
  matchSource(v.source,ev)&&v.vmId&&(!id||id===v.vmId)&&
  r?.state==='complete'&&r.guardVerified===true&&r.restored===true&&r.network==='none'&&r.originalGuestLogin===false&&
  v.nonce&&r.nonce===v.nonce&&r.id===v.vmId&&v.artifact?.resumed&&v.artifact.source==='workstation-checkpoint-display')
}
export const readyToBoot=p=>!!(p?.ready&&p.chainChecked!==false&&p.directReadOnly&&p.network==='none'&&p.accountPolicy==='keep'&&!p.requiresNewCopy)
