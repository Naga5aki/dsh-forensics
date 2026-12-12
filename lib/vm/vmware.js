import {hostFrame} from './display.js'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {isAbsolute,dirname,basename,join} from 'node:path'
import {readFile,stat} from 'node:fs/promises'
import {setTimeout as delay} from 'node:timers/promises'
import {same,requireValue as check} from './runtime.js'
import {machineId} from './create-offline.js'
import {verifyIsolated,fields,smallFile} from './chain.js'

const runFile=promisify(execFile)
function decode(buf) {
  if(!buf?.length)return ''
  if(buf[0]===0xff&&buf[1]===0xfe)return buf.toString('utf16le').slice(1)
  try{return new TextDecoder('utf-8',{fatal:true}).decode(buf)}catch{return new TextDecoder('gb18030').decode(buf)}
}

export function workstation(vmrun,vmx,id){
  check(machineId.test(id)&&isAbsolute(vmx)&&basename(dirname(vmx))===id&&basename(vmx)==='vm.vmx','VM_BAD_TARGET')
  async function run(op,params=[],timeout=120000){
    const args=['-T','ws',op,...(op==='list'?[]:[vmx]),...params]
    try{
      const r=await runFile(vmrun,args,{windowsHide:true,timeout,maxBuffer:2**20,encoding:'buffer'})
      return {ok:true,text:decode(r.stdout).trim()}
    }catch(e){
      const text=(decode(e.stdout)+' '+decode(e.stderr)).replace(/[\x00-\x1f]/g,' ').slice(0,360).trim()
      const reason=e.killed?'timeout':/permission|authentication|credentials|login|authenticat|guest user|权限|身份验证/i.test(text)?'needs_authorization':
         /tools/i.test(text)?'tools_not_running':/locked|in use|使用中/i.test(text)?'locked':/not found|找不到|cannot find/i.test(text)?'missing_file':'command_failed'
      return {ok:false,reason,code:String(e.code||'error'),text}
    }
  }
  async function running(){
    const r=await run('list',[],20000)
    check(r.ok,'VMWARE_LIST_FAILED')
    const [header,...items]=r.text.split(/\r?\n/)
    check(/\d+\s*$/.test(header)&&Number(header.match(/\d+\s*$/)[0])===items.length&&items.every(p=>isAbsolute(p.trim())),'VMWARE_LIST_UNRECOGNIZED')
    const match=items.filter(p=>same(p.trim(),vmx))
    if(!match.length&&items.some(p=>p.includes(id)))check(false,'VMWARE_LIST_IDENTITY_UNCERTAIN')
    return match.length===1
  }
  async function start(){
    check(!await running(),'VM_ALREADY_RUNNING')
    verifyIsolated(fields(await smallFile(vmx)),id)
    const r=await run('start',['nogui'],180000)
    if(!r.ok)throw Object.assign(new Error('VMWARE_START_'+r.reason.toUpperCase()),{vendor:r.text})
    check(await running(),'VMWARE_START_UNCONFIRMED')
    verifyIsolated(fields(await smallFile(vmx)),id)
  }
  async function tools(){
    const r=await run('checkToolsState',[],15000)
    const value=r.text.trim().toLowerCase()
    if(['unknown','not installed'].includes(value))return value
    return r.ok&&['running','installed'].includes(value)?value:'unavailable'
  }
  async function stop({disposable=false}={}){
    if(!await running())return 'already_off'
    const r=await run('stop',['soft'],60000)
    if(r.ok)for(let i=0;i<10&&await running();i++)await delay(1000)
    if(!await running())return 'soft'
    check(disposable,'VM_SOFT_STOP_UNCONFIRMED')
    const hard=await run('stop',['hard'],60000)
    check(hard.ok&&!await running(),'VM_STOP_UNCONFIRMED')
    return 'disposable_overlay_poweroff'
  }
  async function screen(filename){
    check(/^[A-Za-z0-9_-]+\.png$/.test(filename),'VM_SCREEN_NAME')
    const path=join(dirname(vmx),filename)
    try{await stat(path);check(false,'VM_SCREEN_EXISTS')}catch(e){if(e.code!=='ENOENT')throw e}
    const r=await run('captureScreen',[path],20000)
    if(!r.ok)return {ok:false,reason:r.reason}
    const st=await stat(path)
    if(st.size<80||st.size>32*1024**2)return {ok:false,reason:'invalid_screen_size'}
    const img=await readFile(path)
    return img.subarray(0,8).toString('hex')==='89504e470d0a1a0a'?{ok:true,path,width:img.readUInt32BE(16),height:img.readUInt32BE(20)}:{ok:false,reason:'invalid_image'}
  }
  const capture=async(filename,{guard,checkDisk=true}={})=>{
    check(/^[a-z0-9_-]+\.png$/i.test(filename),'VM_SCREEN_NAME')
    return hostFrame({vmx,id,running,run,output:join(dirname(vmx),filename),checkDisk,guard})
  }
  return {running,start,tools,stop,screen,capture}
}