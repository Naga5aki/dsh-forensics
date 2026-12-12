import {join,isAbsolute} from 'node:path'
import {realpath,lstat} from 'node:fs/promises'
import {requireValue as check, invoke, same, checked, locked, writeJSON, hashFile} from './runtime.js'
import {withReadGuard} from './guard.js'

export const machineId=/^dfir-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/
const knownStages=new Set(['discovering','connecting','auth','env_check','mounting','detecting_os','detecting_ssh','detecting_account','creating','starting','done'])
const now=()=>new Date().toISOString()
const valueCode=v=>typeof v==='string'&&/^[a-z_][a-z0-9_-]{0,63}$/i.test(v)?v:null

// Vendor responses can contain login data. Only these fields can leave the callback.
export function eventSummary(e) {
  const msg=typeof e.message==='string'?e.message:''
  const summary={type:['info','progress','result','error','prompt','warning'].includes(e.type)?e.type:'unknown',
    stage:knownStages.has(e.stage)?e.stage:'unknown'}
  if(Number.isFinite(e.progress))summary.progress=Math.min(100,Math.max(0,e.progress))
  if(e.type==='error')summary.code=valueCode(e.code)
  if(e.stage==='detecting_os'||e.stage==='detecting_ssh') {
    const re=/\b(Windows|Linux|Ubuntu|Debian|CentOS|RedHat)\b/i.exec(msg)
    if(re)summary.family=re[1].toLowerCase()
  }
  if(e.stage==='detecting_account'&&Array.isArray(e.accounts))summary.detection='account_list_received'
  if(/(?:重置|清空|清除|跳过|绕过|更改).{0,14}(?:密码|登录|账户|口令)|(?:reset|clear|skip|bypass).{0,12}(?:password|login)|password.{0,10}(?:reset|clear)/i.test(msg)||
      e.clearPassword===true||e.skipPassword===true||e.ClearPassword===true||e.SkipPassword===true)summary.accountAlert=true
  return summary
}

// Only a non-started result is returned. This function never starts a guest.
export async function createOffline({env,files,out,id,signal,run=invoke,timeout=900000,role='subject',guard:held,recordFile}) {
  check(env.available&&env.masterSha256&&env.cliSha256,'VM_BOOTMAGIX_OR_VMWARE_NOT_READY')
  check(machineId.test(id)&&['subject','analyzer','fixture'].includes(role),'VM_BAD_IDENTITY')
  check(files.length>0&&files.length<=16&&files.every(p=>isAbsolute(p)&&/\.(?:raw|dd|img|e01|ex01)$/i.test(p)),'VM_BAD_IMAGE')
  const root=await realpath(out)
  check(same(root,out)&&(await lstat(root)).isDirectory(),'VM_GUARD_PATH')
  const expected=join(root,id)
  try{await lstat(expected);check(false,'VM_OUTPUT_ALREADY_EXISTS')}catch(e){if(e.code!=='ENOENT')throw e}
  const job={id,role,cliSha256:env.cliSha256,masterSha256:env.masterSha256,createdAt:now(),state:'requested',network:'none',
    changes:['deny_write_handle','keep_requested','no_start','openssh_install_disabled'],events:[]}
  async function save(){
    if(recordFile){
      check(recordFile===id+'.json','VM_BAD_RECORD_NAME')
      await writeJSON(root,recordFile,job)
    }
  }
  async function execute(guard,loss){
    check(files.every(p=>guard.files.some(held=>same(p,held))),'VM_INPUT_NOT_PROTECTED')
    await guard.assertHeld()
    signal?.throwIfAborted()
    await save()
    const args=['create',...files.flatMap(p=>['--image',p]),'--name',id,'--save-path',root,
      '--account-action','keep','--no-start','--openssh=false','--nic','','--memory','4096','--cpu','2','--timeout',String(Math.max(30,Math.floor(timeout/1000)-15))+'s']
    let terminal=null,alert=false,duplicate=false
    job.state='outcome_unknown'
    try{
      const response=await run(env.cli,args,{signal:AbortSignal.any([signal,loss].filter(Boolean)),timeout,onLine:line=>{
        const e=JSON.parse(line),v=eventSummary(e)
        if(v.accountAlert)alert=true
        if(job.events.length<256)job.events.push(v)
        if(['result','prompt','error'].includes(e.type)){
          if(terminal)duplicate=true
          terminal={type:e.type,started:e.started,id:String(e.vm?.id??''),location:e.vm?.location,status:e.status}
        }
      }})
      job.exitCode=response.code
      job.accountAlert=alert
      await guard.assertHeld()
      job.guardVerified=true
      if(duplicate)check(false,'VM_DUPLICATE_RESULT')
      if(terminal?.type==='prompt'||response.code===10)check(false,'VM_ACCOUNT_DECISION_REQUIRED')
      if(response.code||terminal?.type!=='result'||terminal.started!==false||!terminal.location)check(false,'VM_CREATE_OUTCOME_UNKNOWN')
      check(isAbsolute(terminal.location)&&same(terminal.location,expected),'VM_IDENTITY_LOCATION')
      check(/^[a-z0-9_-]{1,100}$/i.test(terminal.id),'VM_IDENTITY_NATIVE_ID')
      const dir=await checked(root,expected,true)
      const vmx=await checked(dir,join(dir,'vm.vmx'))
      job.vmx=vmx
      job.vmxSha256=await hashFile(vmx,signal)
      job.nativeId=terminal.id
      job.started=false
      job.state=alert?'quarantined':'generated'
      if(alert&&role!=='fixture')check(false,'VM_ACCOUNT_CHANGE_REPORTED')
      return job
    }catch(e){
      job.failure=valueCode(e.code)||'VM_CREATION_FAILED'
      throw e
    }finally{job.completedAt=now();await save()}
  }
  return locked('bootmagix.master',()=>held?execute(held):withReadGuard(files,execute))
}