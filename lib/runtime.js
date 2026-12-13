import * as fs from 'node:fs/promises'
import {join,dirname,basename,relative} from 'node:path'
import {randomUUID} from 'node:crypto'
import * as db from './case-store.js'
import {mergeTimeline} from './timeline.js'
import {callIdentity} from './lite-loop.js'
import {classifyQuestion,categories,categoryOf} from './route.js'
import {analyze,paths as analysisPaths} from './analysis.js'
import {classifyScreen} from './vm/screen-ocr.js'
import {discover} from './capabilities.js'
import {listSkills,skillResult,enabledPersonalSkills,searchKb} from './skill-catalog.js'
import {dashboard,record,report,tasks} from './ledger.js'
import {vendor} from './vendors.js'
import {vm,guest} from './vm.js'
import {protectedProfile,matchSolve,readyToBoot,preflightReasons} from './vm/flow.js'
import {checked as checkedVm} from './vm/runtime.js'
import {binding,boundCase,openCase,questions,validateEvidence,requireText,now,safeName,safeId,readJson,json,dataRoot,digest,artifact,getArtifact} from './boundary.js'

const current=new Map(),locks=new Map()
async function serial(key,fn){
 const prior=locks.get(key)||Promise.resolve()
 const task=prior.catch(()=>{}).then(fn)
 locks.set(key,task)
 try{return await task}finally{if(locks.get(key)===task)locks.delete(key)}
}
const local=new Set(['search','source','sqlite','tools','mount','memory','pcap','archive','app','media'])
const route=(text,c,custom=[])=>{const {id,label,tools,techSkill}=classifyQuestion(text,{evidenceKinds:c?.evidence.map(e=>e.kind)})
 const extra={memory:['dfir_mcp'],pcap:['dfir_mcp'],emulation:['dfir_vm','dfir_guest'],'mobile-app':['dfir_mcp'],'win-host':['dfir_tools','dfir_mcp']}
 // Recommendations are advisory. Only the verified open/solve path can start a VM.
 const suggested=/程序逆向|二进制格式|可执行文件格式|静态分析程序/.test(text)?'reverse':categoryOf({type:id})
 const category=c?.caseType&&c.caseType!=='auto'?c.caseType:suggested
 const typed=category!=='auto'?categories[category]:null
 const skills=typed?.skills||[techSkill]
 const personal=custom.filter(entry=>entry.category===category).slice(0,5).map(entry=>entry.id)
 return {id,label,category,skills:[...skills,...personal],tools:[...new Set([...(typed?.tools||[]),...extra[id]||[],...tools])],techSkill:typed?.skills[0]||techSkill}}
function paginate(result,key,a) {
 const items=result[key],offset=a.offset??0,limit=a.limit??25
 if(!Number.isSafeInteger(offset)||offset<0||!Number.isSafeInteger(limit)||limit<1||limit>100)throw Error('offset 非负，limit 1–100')
 return {...result,[key]:items.slice(offset,offset+limit),offset,nextOffset:offset+limit<items.length?offset+limit:null,count:items.length}
}
const summary=c=>({caseId:c.caseId,caseName:c.caseName,type:c.caseType||'auto',simulationRequired:c.caseType==='computer',timezone:c.timezone,evidence:c.evidence.map(({stamp,...e})=>e),questions:c.questions})
// A poll must not read a stale "running" line just as the worker finishes.
// Only journal transitions share this queue. Analysis runs outside it.
const readJobs=async c=>(await tasks(c)).map(r=>r.status==='running'&&!current.has(r.jobId)?{...r,status:'interrupted',hint:'进程已结束，请核实外部状态后再试'}:r)
const jobs=c=>serial(join(c.caseDir,'jobs.jsonl'),()=>readJobs(c))
const context=(c,settings,signal,jobId)=>({caseId:c?.caseId,workRoot:c?.caseDir,evidencePaths:c?.evidence.map(e=>e.path)||[],evidenceHashes:c?.evidence.map(e=>e.sha256)||[],evidenceIdentities:c?.evidence.map(e=>e.hashMode==='identity'?e.fileIdentity:null)||[],questions:c?.questions||[],settings,signal,jobId})
const rawResult=async(c,id)=>{
 const {bytes,meta,path}=await getArtifact(c,id)
 return {artifactId:meta.id,path,sha256:meta.sha256,result:JSON.parse(bytes.toString())}
}
const isVmJob=t=>['dfir_vm','dfir_emulate'].includes(t.tool)
const requiresBoot=(c,config)=>c.caseType==='computer'||c.evidence.some(e=>config?.vm?.protectedSources?.some(p=>
 typeof p.file==='string'&&relative(p.file,e.path)===''))
function blocked(code,message){throw Object.assign(Error('计算机仿真受阻。'+message),{code})}
async function requireRun(c,beforeBoot=false){
 const history=(await jobs(c)).filter(isVmJob)
 const run=history.find(t=>t.action==='solve')
 if(run?.status==='running')blocked('VM_ALREADY_ACTIVE','当前仿真仍在进行，请用 dfir_job 跟踪原任务。')
 const pre=history.slice(beforeBoot?0:history.indexOf(run)+1).find(t=>t.action==='preflight')
 if(pre?.status!=='completed'||!pre.artifactId)blocked('VM_NOT_READY','请先调用 dfir_vm preflight，确认只读、断网与账号保留条件。')
 const p=(await rawResult(c,pre.artifactId)).result
 if(!readyToBoot(p)){
  const reason=p.blockers?.[0]
  if(Object.hasOwn(preflightReasons,reason))blocked(reason,preflightReasons[reason])
  blocked('VM_NOT_READY','火眼、VMware 或原件保护预检没有通过。')
 }
 if(beforeBoot)return
 if(run?.status!=='completed'||!run.artifactId)blocked('VM_UNCONFIRMED','必须先通过 dfir_vm solve 完成本案仿真，不能以静态结果替代。')
 const {meta,bytes}=await getArtifact(c,run.artifactId)
 if(meta.jobId!==run.jobId||meta.evidence!==true||meta.origin!=='simulation'||
   !matchSolve(JSON.parse(bytes.toString()),c.evidence[0],p.vmId))blocked('VM_UNCONFIRMED','缺少与本案检材一致的关机、恢复和截图回执。')
}
export function createRuntime({dataDir=dataRoot,settings:overrides}={}) {
 const settings=()=>overrides??readJson(join(dataDir,'settings.json'),{})
 async function panel(scope) {
   const c=await boundCase(dataDir,scope)
   await validateEvidence(c,scope,await settings(),dataDir)
   return {...await dashboard(c,{verify:true}),jobs:(await jobs(c)).slice(0,25),
     skillCount:listSkills().length+enabledPersonalSkills(dataDir).length,evidence:c.evidence.map(({id,kind,size,sha256,hashMode})=>({id,kind,size,sha256,hashMode}))}
 }
 async function execute(c,tool,a,scope,config) {
   const {background,requestId,...params}=a
   if(requestId!==undefined)requireText(requestId,'请求编号',120)
   const cacheable=local.has(tool)&&!c.evidence.some(e=>e.stamp.main.dir)&&params.action!=='python'
   const key=await callIdentity(tool,params,{sourceVersions:[c.caseId,digest(json(c.evidence)),digest(json(config))]})
   const ticket=requestId?digest(c.caseId+':'+requestId):null
   const table=join(c.caseDir,'jobs.jsonl')
   const prepared=await serial(table,async()=>{
     const history=await readJobs(c)
     const prior=history.find(r=>ticket&&r.ticket===ticket||!ticket&&cacheable&&r.key===key&&['completed','running'].includes(r.status))
     if(prior) {
       if(prior.key!==key)throw Error('同一请求编号的参数不同')
       if(prior.status==='completed')return {done:{...await rawResult(c,prior.artifactId),jobId:prior.jobId,cached:true}}
       return {done:prior}
     }
     if([...current.values()].filter(j=>j.caseId===c.caseId).length>=3)throw Error('同案最多同时运行 3 项，请用 dfir_job 查看进度')
     const jobId=randomUUID(),controller=new AbortController()
     const row={tool:'dfir_'+tool,action:a.action,jobId,key,ticket,status:'running',at:now()}
     await db.appendJsonl(table,row)
     current.set(jobId,{caseId:c.caseId,controller})
     return {row,controller}
   })
   if(prepared.done)return prepared.done
   const {row,controller}=prepared
   const {jobId}=row
   const signal=scope.signal&&!background?AbortSignal.any([scope.signal,controller.signal]):controller.signal
   const ctx=context(c,config,signal,jobId)
   if(tool==='mount'&&params.action==='partition_sha256')ctx.onPartitionProgress=scope.onPartitionProgress
   ctx.onDisplay=receipt=>{
     const task=current.get(jobId)
     if(task&&receipt.frame?.resumed&&receipt.frame.source==='workstation-checkpoint-display'){
       task.display={...receipt.frame,vmId:receipt.id,phase:receipt.lastEvent}
     }
   }
   async function run(){
     try{
       signal.throwIfAborted()
       scope.onJob?.({jobId,tool:'dfir_'+tool,action:params.action})
       let result
       if(tool==='mcp')result=await vendor(params.action,params,ctx)
       else if(tool==='vm'||tool==='emulate')result=await vm(params.action,params,ctx)
       else if(tool==='guest')result=await guest(params.action,params,ctx)
       else result=await analyze(tool,c,params,ctx)
       signal.throwIfAborted()
       await validateEvidence(c,{...scope,signal},config,dataDir)
       signal.throwIfAborted()
       current.get(jobId).committing=true
       const vmResult=['vm','emulate'].includes(tool)&&['solve','review_run'].includes(params.action)&&result.evidenceEligible===true
       if(['vm','emulate'].includes(tool)&&params.action==='solve'&&requiresBoot(c,config)&&!matchSolve(result,c.evidence[0]))
         blocked('VM_UNCONFIRMED','仿真没有完整结束，请先核查任务、关机和恢复状态。')
       if(vmResult){
         const staticRef=await artifact(c,{tool:'mount',jobId,key,evidence:true,origin:'local'},json({tool:'disk_probe',source:result.source,data:result.host}))
         delete result.host
         result.staticArtifactId=staticRef.artifactId
       }
       const evidence=vmResult||(local.has(tool)&&params.action!=='python'&&!!result.source)||tool==='mcp'&&a.action==='call'&&result.evidenceEligible===true||tool==='guest'&&params.action==='exec'
       const ref=await artifact(c,{tool,jobId,key,evidence,origin:tool==='guest'||vmResult?'simulation':tool==='mcp'?params.backend:'local'},json(result))
       if(vmResult)await serial(c.caseDir,async()=>{
         const existing=await db.readAnswers(c.caseDir)
         for(const match of result.findings){
           if(existing.has(match.questionId))continue
           await record(c,{questionId:match.questionId,answer:match.answer,status:'candidate',basis:match.basis,references:[
             {artifactId:ref.artifactId,quote:match.guestQuote},{artifactId:result.staticArtifactId,quote:match.hostQuote}
           ]},false)
         }
       })
       await serial(table,()=>db.appendJsonl(table,{...row,status:'completed',artifactId:ref.artifactId,at:now()}))
       return {jobId,...ref,result}
     }catch(err){
       await serial(table,()=>db.appendJsonl(table,{...row,status:signal.aborted?'cancelled':'failed',error:String(err.message).slice(0,600),at:now()}))
       throw err
     }finally{current.delete(jobId)}
   }
   const task=run()
   if(!background)return task
   task.catch(()=>{})
   return row
 }
 async function call(name,a={},scope={}) {
   if(!/^dfir_[a-z]+$/.test(name))throw Error('未知工具')
   const tool=name.slice(5),config=await settings()
   scope.signal?.throwIfAborted()
   if(scope.review&&tool==='mcp'&&['plugins tasks create','submit_starmem_job'].includes(a.tool))throw Error('复核会话不创建分析任务')
   if(scope.review&&['save','close','python','share'].includes(a.action))throw Error('复核会话不允许修改状态或运行脚本')
   if(scope.review&&(['answer','note','submission'].includes(tool)||tool==='open'&&!a.reviewCaseId||tool==='artifact'&&a.action==='write'||tool==='job'&&a.action==='cancel'||['vm','emulate','guest'].includes(tool)&&!['status','preflight','list','probe','last_screen','read_screen'].includes(a.action)))throw Error('复核模式不允许该操作')
   if(tool==='skill')return skillResult(a,dataDir)
   if(['kb','wiki'].includes(tool))return searchKb(requireText(a.query),{topK:a.limit})
   if(tool==='route')return route(requireText(a.text),undefined,enabledPersonalSkills(dataDir))
   if(tool==='tools'&&['find','probe','list',undefined].includes(a.action)&&!a.evidenceId){
     return discover(a,config,scope.signal)
   }
   if(tool==='mcp'&&['status','schema','list'].includes(a.action))return vendor(a.action,a,context(null,config,scope.signal))
   if(tool==='open')return serial(binding(dataDir,scope),async()=>{
     if(a.reviewCaseId){
       if(!scope.review)throw Error('只在dsh-forensics · 复核会话中绑定现有案件')
       const dest=binding(dataDir,scope)
       if(await readJson(dest,null))throw Error('已有案件绑定')
       const dir=join(dataDir,safeId(a.reviewCaseId)),src=await readJson(join(dir,'review.json'))
       if(src.caseId!==a.reviewCaseId||src.workspace!==await fs.realpath(scope.workspace))throw Error('仅可复核同一工作区明确分享的案件')
       await fs.writeFile(dest,json({...src,sessionId:scope.sessionId,reviewOnly:true}),{flag:'wx'})
       return summary(await boundCase(dataDir,scope))
     }
     const prev=await readJson(binding(dataDir,scope),null)
     if(prev?.reviewOnly)throw Error('仅可复核')
     if(prev&&a.newCase){
       const old=await boundCase(dataDir,scope)
       if([...current.values()].some(j=>j.caseId===old.caseId))throw Error('原案件仍有活动任务')
       await vendor('close',{backend:'lovelycarve.cli'},context(old,config,scope.signal))
     }
     const type=categoryOf(a)
     const created=await openCase(dataDir,scope,{...a,type},config)
     if(type!=='computer'&&requiresBoot(created,config)){
       created.caseType='computer'
       await db.writeJson(join(created.caseDir,'case.json'),created)
     }
     return summary(created)
   })
   if(['vm','emulate'].includes(tool)&&a.action==='preflight'&&!a.disks&&(!scope.sessionId||!await readJson(binding(dataDir,scope),null)))return vm('preflight',{},context(null,config,scope.signal))
   if(!scope.review&&(await readJson(binding(dataDir,scope),null))?.reviewOnly)throw Error('只可通过dsh-forensics · 复核访问')
   const c=await boundCase(dataDir,scope)
   if(tool==='job'){
     const rows=await jobs(c)
     if(!a.jobId)return {jobs:rows.slice(0,50)}
     const job=rows.find(r=>r.jobId===safeId(a.jobId))
     if(!job)throw Error('该任务不属于当前案件')
     if(job.status==='running'&&['dfir_vm','dfir_emulate'].includes(job.tool)&&a.action!=='cancel'){
       const state=await readJson(join(c.caseDir,'vm-progress-'+safeId(job.jobId)+'.json'),null)
       if(state)return {...job,progress:{phase:state.state,event:state.lastEvent,processedBytes:state.progressBytes,totalBytes:state.totalBytes,cache:state.cache,vmId:state.id,screenAvailable:!!current.get(job.jobId)?.display}}
     }
     if(a.action==='output'&&job.artifactId)return rawResult(c,job.artifactId)
     if(a.action==='cancel'&&current.get(job.jobId)?.caseId===c.caseId){
       if(current.get(job.jobId).committing)return {...job,status:'finishing'}
       current.get(job.jobId).controller.abort()
       return {...job,status:'cancellation_requested'}
     }
     return job
   }
   await validateEvidence(c,scope,config,dataDir,tool==='verify'||tool==='submission'||tool==='checkpoint'&&a.action==='resume')
   if(['tools','source'].includes(tool)&&(a.action==='hash'||tool==='source'&&!a.action)&&c.evidence.some(e=>e.hashMode==='identity'))
     throw Error('本次未计算整盘哈希。需要完整摘要请使用默认校验重新开案。')
   if(requiresBoot(c,config)){
     const control=tool==='vm'||tool==='emulate'
     if(control&&a.action==='solve'){
       if(c.evidence.length!==1||!protectedProfile(context(c,config),a))blocked('VM_SOURCE_NOT_REGISTERED','请先核对唯一的已登记只读源。')
       await requireRun(c,true)
     }else if(control&&!['preflight','status','list','capture'].includes(a.action))
       blocked('VM_UNCONFIRMED','请使用 dfir_vm preflight 和 solve。历史运行不能替代本次仿真。')
     else if(local.has(tool)||tool==='mcp'&&a.action==='call'||tool==='answer'&&a.status!=='blocked'||
             tool==='verify'||tool==='submission'||tool==='guest'&&!['probe','last_screen','read_screen','screenshot'].includes(a.action))
       await requireRun(c)
   }
   if(tool==='guest'&&['last_screen','read_screen','screenshot','probe'].includes(a.action)){
     const subject=protectedProfile(context(c,config))
     if(subject&&subject.binding?.id&&a.vmId!==subject.binding.id)throw Error('VM_IDENTITY_CASE_MISMATCH')
     const history=await jobs(c)
     const live=history.find(t=>t.status==='running'&&current.get(t.jobId)?.display?.vmId===a.vmId)
     if(live&&!a.jobId&&!['probe','read_screen'].includes(a.action)){
       const {vmId,phase,...frame}=current.get(live.jobId).display
       if(!frame.path.endsWith('.png')||basename(dirname(frame.path))!==vmId)throw Error('VM_SCREEN_PATH')
       await checkedVm(dirname(frame.path),frame.path)
       const bytes=(await fs.lstat(frame.path)).size
       if(bytes>16777216||await db.hashFile(frame.path,scope.signal)!==frame.sha256)throw Error('VM_FRAME_TAMPERED')
       return {jobId:live.jobId,result:{vmId,phase,artifact:{...frame,bytes},recorded:true,interactive:false,running:true}}
     }
     if(subject&&a.action==='screenshot')throw Error('当前没有正在运行的采集画面。查看已保存图像请用 dfir_guest last_screen，需要临时启动原系统并取图请用 dfir_vm capture。')
     if(subject&&a.action==='probe'){
       if(live)return {jobId:live.jobId,result:{vmId:a.vmId,mode:'offline-verifier',running:true,screenAvailable:true,originalGuestLogin:false}}
       const status=await vm('status',{vmId:a.vmId},context(c,config,scope.signal))
       return {result:{...status,mode:'host_checkpoint',originalGuestLogin:false,sshReady:false}}
     }
     if(a.action==='last_screen'||a.action==='read_screen'){
     if(a.jobId!==undefined)safeId(a.jobId)
     for(const task of history){
       if(a.jobId&&task.jobId!==a.jobId)continue
       if(!['dfir_vm','dfir_emulate'].includes(task.tool)||task.status!=='completed'||!task.artifactId)continue
       const r=await rawResult(c,task.artifactId)
       const frame=r.result?.artifact
       if(!frame||r.result.vmId!==a.vmId||!frame.resumed||frame.source!=='workstation-checkpoint-display')continue
       if(basename(dirname(frame.path))!==a.vmId)throw Error('VM_SCREEN_PATH')
       await checkedVm(dirname(frame.path),frame.path)
       if(!frame.path.endsWith('.png')||frame.bytes>16777216||await db.hashFile(frame.path,scope.signal)!==frame.sha256)throw Error('控制台截图丢失或摘要变化')
       const analysis=a.action==='read_screen'?await classifyScreen(frame,r.result.output,analysisPaths(config).ocr,scope.signal):undefined
       return {jobId:task.jobId,artifactId:r.artifactId,result:{vmId:a.vmId,artifact:frame,interactive:false,recorded:true,analysis}}
     }
     throw Error('当前案件还没有这台虚拟机的已校验截图')
     }
   }
   if(tool==='scope'){
     if(a.action==='share'){
       if(scope.review)throw Error('复核员不能继续分享')
       const {caseId,workspace,evidenceHash}=await readJson(binding(dataDir,scope))
       if(caseId!==c.caseId)throw Error('案件已切换')
       await db.writeJson(join(c.caseDir,'review.json'),{caseId,workspace,evidenceHash})
       return {reviewCaseId:caseId}
     }
     if(a.questions){
       if(scope.review)throw Error('复核员不能修改题单')
       return serial(c.caseDir,async()=>{
         const latest=await boundCase(dataDir,scope)
         if(latest.caseId!==c.caseId)throw Error('案件已切换')
         latest.questions=questions([...latest.questions,...a.questions])
         await db.writeJson(join(c.caseDir,'case.json'),latest)
         return summary(latest)
       })
     }
     return paginate(summary(c),'questions',a)
   }
   if(tool==='triage'){
     const custom=enabledPersonalSkills(dataDir)
     return paginate({routes:c.questions.map(q=>({questionId:q.id,...route(q.text,c,custom)})),evidence:summary(c).evidence},'routes',a)
   }
   if(tool==='checkpoint'){
     const p=join(c.caseDir,'checkpoint.json')
     if(a.action==='save')await db.writeJson(p,{caseId:c.caseId,at:now(),next:a.next||'',evidenceHash:digest(json(c.evidence))})
     const saved=await readJson(p,null)
     if(saved&&(saved.caseId!==c.caseId||saved.evidenceHash!==digest(json(c.evidence))))throw Error('检查点与当前检材不符')
     return paginate({saved,...await dashboard(c,{verify:true}),jobs:(await jobs(c)).slice(0,20)},'rows',a)
   }
   if(tool==='answer'||tool==='verify')return serial(c.caseDir,()=>record(c,a,tool==='verify'))
   if(tool==='check')return paginate(await dashboard(c,{verify:true}),'rows',a)
   if(['report','writeup','submission'].includes(tool))return report(c,tool)
   if(tool==='note'&&a.text){
     await db.appendNote(c.caseDir,{kind:a.occurredAt?'timeline':'note',text:requireText(a.text),occurredAt:a.occurredAt,source:a.source,evidenceRef:a.evidenceRef})
     return {recorded:true}
   }
   if(tool==='note')return paginate({notes:await db.readNotes(c.caseDir)},'notes',a)
   if(tool==='timeline')return paginate(await mergeTimeline({notes:await db.readNotes(c.caseDir)}),'entries',a)
   if(tool==='artifact'){
     if(a.action==='write')return artifact(c,{tool,evidence:false},requireText(a.text,'产物文本',1048576),safeName(a.name))
     const {meta,bytes}=await getArtifact(c,a.artifactId)
     const off=a.offset??0
     if(!Number.isSafeInteger(off)||off<0)throw Error('offset 无效')
     const s=bytes.toString()
     return {meta,text:s.slice(off,off+12000),nextOffset:s.length>off+12000?off+12000:null}
   }
   if(local.has(tool)||['vm','guest','emulate','mcp'].includes(tool))return execute(c,tool,a,scope,config)
   throw Error('未知取证工具')
 }
 return {call,panel}
}
