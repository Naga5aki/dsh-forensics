import {verifierFields,crossCheckConsole} from './console-grid.js'
// Only interpret a verified Workstation frame already registered in this case.
// OCR is supplementary. Do not turn OCR guesses or boot prompts into answers.
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {dirname} from 'node:path'
import {lstat,readFile} from 'node:fs/promises'
import {withReadGuard} from './guard.js'
import {hashFile} from '../case-store.js'
import {requireValue as check} from './runtime.js'

const exec=promisify(execFile)
export function compareScreen(raw,output){
 const text=String(raw).normalize('NFKC').replaceAll('\r','')
 const lines=text.split('\n').map(s=>s.trim().replace(/\s+/g,' ')).filter(Boolean)
 const locked=lines.some(s=>/^(?:enter (?:the )?)?(?:password|passphrase|密码|口令)\s*[:：]\s*[_*●\s]*$/i.test(s))
 const checks=[]
 const compare=(key,value,pattern)=>{
   if(!value)return
   const matches=lines.map(x=>x.match(pattern)?.[1]).filter(Boolean)
   const matched=matches.length===1&&matches[0].toLowerCase()===value.toLowerCase()
   checks.push({key,state:matched?'match':matches.length?'different':'unreadable',...(matched?{value}:{})})
 }
 if(output&&!locked){
   const hosts=(output.systems||[]).filter(r=>r.system?.computerName)
   if(hosts.length===1){
     compare('computerName',hosts[0].system.computerName,/\bComputerName\s+[-—:]?\s*([\w.-]+)$/i)
     const sources=hosts[0].remoteDesktop?.correlatedSources
     if(sources?.length===1)compare('remoteDesktopSource',sources[0],/remote desktop source\s+([\da-f:.]+)$/i)
   }
   const power=output.layout?.partitions?.filter(p=>p.swap?.state)||[]
   if(power.length===1)compare('powerState',power[0].swap.state,/\b(Hibernate \(S4\))$/i)
   const arrays=output.layout?.arrays?.filter(a=>a.complete&&a.type)||[]
   if(arrays.length===1)compare('raidLevel',arrays[0].type,/^(RAID \S+)\s+members\b/i)
   compare('partitionSha256',output.digest?.sha256,/^([a-f0-9]{64})$/i)
 }
 return {type:locked?'authentication_prompt':output?'offline_verifier':'unclassified',
   requiresAuthentication:locked?true:null,checks,independentEvidence:false,allowInput:false,
   note:locked?'原系统正在要求认证。未输入凭据，未登录。':'仅报告画面能直接确认的字段。未识别或不一致的字段应回查结构化产物，禁止按 OCR 猜测。'}
}
export async function classifyScreen(frame,output,bin,signal){
 check(frame?.resumed&&frame.source==='workstation-checkpoint-display'&&frame.bytes<=16777216,'VM_SCREEN_NOT_VERIFIED')
 check(bin?.state==='located','VM_OCR_UNAVAILABLE')
 return withReadGuard([frame.path],async(guard,loss)=>{
   const cancel=AbortSignal.any([signal,loss].filter(Boolean))
   check((await lstat(frame.path)).size===frame.bytes&&await hashFile(frame.path,cancel)===frame.sha256,'VM_FRAME_TAMPERED')
   const {stdout}=await exec(bin.path,[frame.path,'stdout','-l',output?'eng':'chi_sim+eng','--psm','6'],{
     windowsHide:true,timeout:45000,signal:cancel,maxBuffer:1048576,cwd:dirname(bin.path)})
   const ocr=compareScreen(stdout,output)
   const screen=ocr.type==='offline_verifier'?verifierFields(await readFile(frame.path)):{}
   const result=crossCheckConsole(ocr,output,screen)
   await guard.assertHeld()
   return {...result,engine:'tesseract',consoleChecks:result.checks.filter(x=>x.reader==='console-8x16').length,frameSha256:frame.sha256}
 })
}