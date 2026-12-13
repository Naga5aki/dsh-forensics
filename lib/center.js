/**
 * dsh-forensics 与 DSH 的本机接口。
 * POST /api/dsh-forensics/center  credentials: 'same-origin'
 * Headers { 'Content-Type':'application/json', 'X-DSH-Forensics':'1' }
 *   {action:'catalog'} => {products:[{id,name,categories,description,actions:[{id,title}],backend?}]}
 * 除只读软件目录外，每次请求需携带当前工作区中主助手会话的 sessionId。
 *   {sessionId,action:'health'}               => local dependencies, hashes and filtered adapter states only
 *   {sessionId,action:'pick'}                 => {files:[{path,name,size,kind}]} 取消返回空数组
 *   {sessionId,action:'sources'}              => {files:[{path,name,size,kind}]} 仅限操作员登记的单文件
 *   {sessionId,action:'import'}               => {name,questions:[{id,text}]} 取消返回 {name:'',questions:[]}
 *   {sessionId,action:'start',requestId:crypto.randomUUID(),caseName,
 *     mode:'vm'|'analyze'|'prepare',type:'auto'|'computer'|'pcap'|'mobile'|'memory'|'database'|'media'|'linux-server'|'timeline'|'misc'等,
 *     evidence:[{path}],questions:[{id,text}],platform:'auto'|'windows'|'linux'|'mac'}
 *     => {run:Run}  vm 一键本地仿真、采集、复核与导出；analyze 离线题型分析；prepare 只开案
 *   {sessionId,action:'poll'} => {run:Run|null} 运行时每 1.5 秒。完成后重新取 GET state
 *   {sessionId,action:'cancel',runId} => {run:Run}
 *   Run = {runId, status:'running'|'cancelling'|'completed'|'failed'|'cancelled',
 *          phase,message,processedBytes,totalBytes,completedSteps,totalSteps,
 *          caseId?,jobId?,vmId?,screenAvailable?,events:[{at,text}],warnings:string[],
 *          startedAt,endedAt?,exports?:[{kind,artifactId}],error?}
 *   {sessionId,action:'screen',runId} => {image:'data:image/png;base64,...',sha256}
 *   {sessionId,action:'export',runId,kind:'submission'|'writeup'|'report'} => {text,name}
 * 错误状态 4xx/5xx {error:'稳定英文码',message:'可显示的中文'}
 * 原 GET /api/dsh-forensics/state?sessionId=... 不变。开案完成后按此读取 rows/jobs/evidence。
 * 仅本机工具，不向模型发送任何检材。模型深度研判用独立的明确按钮调用原生会话 prompt。
 * 计算机题必须 start(mode:'vm')，其他题型使用 analyze，无须手工复制。
 */
export const CENTER_PATH='/api/dsh-forensics/center'

import {preflightReasons} from './vm/flow.js'
import {basename,join} from 'node:path'
import {readFile} from 'node:fs/promises'
import {randomUUID} from 'node:crypto'
import {dataRoot,digest,json,getArtifact,boundCase,readJson,requireText,identity,now} from './boundary.js'
import {inferKind} from './case-store.js'
import {categoryOf,categories} from './route.js'
import {products,productStates} from './products.js'
import {checkResources} from './capabilities.js'
import {makeFlow,modes} from './center-flow.js'
import {nativePick,picked,readQuestions,parseQuestions} from './center-import.js'
export const messages=Object.freeze({
 DENIED:'请先选择dsh-forensics 主助手会话。复核会话仅供查看和独立核验。',
 SESSION_CHANGED:'会话或工作区已切换，请回到原会话。',
 BAD_INPUT:'请核对题号、题目、检材和分析方式。',
 DUPLICATE_INPUT:'同一检材只需要选择一次。',
 NO_INPUT:'请选择本案检材。',
 FILES_ONLY:'请直接选择普通检材文件。',
 SELECTION_LIMIT:'单次最多选择 32 个检材。',
 SELECTION_INVALID:'不支持目录、链接或受保护的配置文件。',
 SELECTION_CHANGED:'检材在选择后发生变化，请重新选择。',
 NO_QUESTIONS:'题单为空或无法识别，请核对格式再导入。',
 QUESTION_SIZE:'题单过大，请分批导入。单文件上限 16 MiB。',
 QUESTION_FORMAT:'支持 Word、Excel、CSV、TSV、TXT、Markdown、JSON 和文本型 PDF。',
 IMPORT_PYTHON:'未找到本机 Python，请检查磁盘取证环境。',
 IMPORT_READ_FAILED:'本机选择器或文档读取未完成，请检查环境和题单格式。',
 PICKING:'文件选择窗口已经打开。',
 UNKNOWN_RUN:'任务未找到或已结束。请返回原取证会话。',
 BUSY:'当前会话已有取证任务，请等待结束或申请取消。',
 REQUEST_MISMATCH:'同一请求的检材或题单已改变，请使用新的任务编号。',
 CASE_ALREADY_BOUND:'当前会话已绑定其他检材或题单。请新建dsh-forensics 主助手会话，原案不会被覆盖。',
 CASE_CHANGED:'当前案卷或已记录的答案已改变，本次操作停止。',
 SOURCE_CHANGED:'原件或引用与登记时不一致，未导出本次结果。',
 NO_READER_RESULT:'本机工具未取得可用结果，请检查文件格式、依赖和选项。',
 VM_IDENTITY_NOT_REGISTERED:'文件身份未登记或不匹配。请核对已绑定的镜像、文件标识、大小和时间。',
 VM_REQUIRED:'此检材已登记为计算机仿真源。请选择计算机并启动仿真。',
 VM_ONE_SOURCE:'本机自动仿真目前需要一个已登记的计算机镜像。分段和多盘请先由dsh-forensics 主助手核对顺序。',
 VM_SOURCE_NOT_REGISTERED:'仿真受阻。请登记此镜像的摘要及火眼只读绑定。计算机题须完成仿真后才能继续。',
 ...preflightReasons,
 VM_NOT_READY:'仿真受阻。火眼或 VMware 尚未就绪，或只读和隔离条件未通过。',
 VM_UNCONFIRMED:'仿真回执、关机恢复或证据归属未通过核验，请检查当前任务。',
 VM_SCREEN_UNCONFIRMED:'未取得与本次任务一致的关机状态和截图回执。',
 VM_PARTITION_MISMATCH:'宿主与来宾的分区范围或 SHA-256 不一致，请人工复核。',
 NO_SCREEN:'本次任务尚未生成可核对的画面。',
 NO_EXPORT:'本次任务尚无可导出的已校验结果。',
 SCOPE:'检材未获当前会话授权。请使用本机文件选择器，或选择已登记的原件或项目内文件。',
 READ_GUARD:'无法锁定原件的只读访问，请先核对文件和占用状态。',
 PICK_CLOSED:'没有选择文件。',
 RUN_FAILED:'操作未完成。请检查本机环境、检材完整性及案卷中的任务。'
})
function codeOf(e) {
 const note=String(e?.message||'')
 for(const k of [note,e?.code])if(Object.hasOwn(messages,k))return k
 if(/拒绝|检材须|附属文件路径|检材必须|安全路径|网络路径|拒绝链接/.test(note))return 'SCOPE'
 if(/题号|题单|题目|取值不符|未声明的参数|案件名|检材路径/.test(note))return 'BAD_INPUT'
 if(/检材发生变化|原件哈希|证据摘要/.test(note))return 'SOURCE_CHANGED'
 if(/VM_GUARD/.test(note+' '+e?.code))return 'READ_GUARD'
 if(/^VM_/.test(e?.code||note))return 'VM_UNCONFIRMED'
 if(['ENOENT','ENOTDIR','EACCES','EPERM'].includes(e?.code))return 'SCOPE'
 return 'RUN_FAILED'
}
import {reply,readPost} from './http.js'
const bad=(error,status=400)=>reply({error,message:messages[error]},status)
const ensure=(ok,msg='BAD_INPUT')=>{if(!ok)throw Error(msg)}
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i
const exact=(v,fields)=>ensure(v&&typeof v==='object'&&!Array.isArray(v)&&
 Object.keys(v).every(k=>fields.includes(k)))
export function plan(body) {
 exact(body,['sessionId','action','requestId','caseName','mode','type','evidence','questions','platform','category','skipWholeHash'])
 ensure(typeof body.requestId==='string'&&uuid.test(body.requestId))
 const {mode,type='auto',platform='auto'}=body
 ensure(['prepare','vm','analyze'].includes(mode)&&modes.includes(type)&&['auto','windows','linux','mac'].includes(platform))
 ensure(Array.isArray(body.evidence)&&body.evidence.length>=1&&body.evidence.length<=32,'NO_INPUT')
 const evidence=body.evidence.map(r=>{
  if(typeof r==='string')return {path:requireText(r,'检材路径',4096)}
  exact(r,['path','name','kind','size'])
  return {path:requireText(r.path,'检材路径',4096)}
 })
 const caseName=requireText(body.caseName||'本机取证','案件名',150).trim()
 if(body.category!==undefined)ensure(typeof body.category==='string'&&Object.hasOwn(categories,body.category))
 const request={mode,type,platform,evidence,caseName,questions:parseQuestions(body.questions),category:body.category}
 if(body.category==='computer')request.mode='vm'
 if(categoryOf(request)==='computer')Object.assign(request,{mode:'vm',type:'computer'})
 if(body.skipWholeHash!==undefined)ensure(typeof body.skipWholeHash==='boolean')
 if(body.skipWholeHash===true){
   ensure(request.mode==='vm'&&evidence.length===1,'VM_ONE_SOURCE')
   request.skipWholeHash=true
 }
 return request
}
const validSession=(initial,target)=>initial&&target?.preset==='forensics'&&initial.session===target.session&&initial.workspace===target.workspace
async function progressOf(state,runtime,scope){
 const pub={...state.public}
 if(pub.status==='running'&&pub.phase==='vm'&&state.vmJob){
  const job=await runtime.call('dfir_job',{action:'status',jobId:state.vmJob},scope)
  if(job.progress){
   const v=job.progress
   if(v.vmId&&pub.vmId)ensure(v.vmId===pub.vmId,'VM_UNCONFIRMED')
   if(v.vmId&&/^dfir-[a-z0-9-]+$/i.test(v.vmId))pub.vmId=v.vmId
   pub.screenAvailable=!!v.screenAvailable
   if(Number.isSafeInteger(v.totalBytes)&&v.totalBytes>0){
    pub.totalBytes=v.totalBytes
    pub.processedBytes=Math.min(v.totalBytes,Math.max(0,v.processedBytes||0))
   }
   const label={boot:'取证系统正在启动',bound:'核对只读介质',layout:'识别分区与阵列',systems:'定位系统与主机名',hashing:'计算系统分区 SHA-256',digest:'核对来宾摘要',complete:'读取完成，核对关机和配置恢复'}
   const k=String(v.event||v.phase)
   if(Object.hasOwn(label,k))pub.message=label[k]
  }
 }
 return {run:pub}
}
async function screen(state,runtime,scope){
 const p=state.public
 ensure(state.vmJob&&(p.phase==='vm'||p.screenAvailable)&&!['failed','cancelled'].includes(p.status),'NO_SCREEN')
 const snap=(await progressOf(state,runtime,scope)).run
 ensure(snap.vmId&&snap.screenAvailable,'NO_SCREEN')
 const result=await runtime.call('dfir_guest',{action:p.phase==='vm'?'screenshot':'last_screen',vmId:snap.vmId,
  ...p.phase==='vm'?{}:{jobId:state.vmJob}},scope)
 ensure(result.jobId===state.vmJob&&result.result.vmId===snap.vmId,'NO_SCREEN')
 const info=result.result.artifact
 ensure(info?.resumed&&info.source==='workstation-checkpoint-display'&&info.bytes<=16777216,'NO_SCREEN')
 const data=await readFile(info.path)
 ensure(data.length===info.bytes&&digest(data)===info.sha256&&data.subarray(0,8).toString('hex')==='89504e470d0a1a0a','NO_SCREEN')
 return {image:'data:image/png;base64,'+data.toString('base64'),sha256:info.sha256}
}
async function localExport(state,runtime,scope,root,kind){
 const pub=state.public
 ensure(pub.status==='completed'&&(pub.skipWholeHash?pub.identityMatched===true:pub.sourceMatched===true)&&['report','writeup','submission'].includes(kind),'NO_EXPORT')
 const ref=pub.exports?.find(x=>x.kind===kind)
 ensure(ref,'NO_EXPORT')
 const c=await boundCase(root,scope)
 ensure(c.caseId===pub.caseId,'CASE_CHANGED')
 const live=await runtime.panel(scope)
 ensure(live.caseId===pub.caseId&&!live.rows.some(r=>r.status==='invalid_evidence')&&
  digest(json(live.rows))===state.finalRows,'CASE_CHANGED')
 const {meta,bytes}=await getArtifact(c,ref.artifactId)
 ensure(meta.tool===kind&&bytes.length<=16*1024**2,'NO_EXPORT')
 return {name:'dfir-'+kind+'-'+pub.runId.slice(0,8)+(kind==='submission'?'.json':'.md'),text:bytes.toString('utf8')}
}
export function makeCenterRoute(ctx,runtime,scopeFor,{root=dataRoot,settings,select=nativePick}={}){
 const connection=ctx.get('connection')
 const slots=new WeakMap()
 const live=new Set()
 const route={
  path:CENTER_PATH,methods:['POST'],requestBody:'buffered',
  async fetch(request) {
   try{
    const body=await readPost(connection,request,4*1024**2,bad)
    if(body instanceof Response)return body
    if(body.action==='catalog'){
     exact(body,['action'])
     return reply({products})
    }
    const sid=requireText(body.sessionId,'会话',512)
    const initial=scopeFor(ctx,sid)
    if(!initial||initial.preset!=='forensics')return bad('DENIED',403)
    const {session,workspace}=initial
    const scope={sessionId:sid,workspace}
    let slot=slots.get(session)
    if(slot?.workspace!==workspace){
     if(slot?.state?.active)slot.state.controller.abort()
     slot={workspace,files:new Map(),history:new Map()}
     slots.set(session,slot)
    }
    const assertCurrent=()=>{
     ensure(slots.get(session)===slot&&validSession(initial,scopeFor(ctx,sid)),'SESSION_CHANGED')
    }
    const send=value=>{assertCurrent();return reply(value)}
    const config=async()=>settings??await readJson(join(root,'settings.json'),{})
    const action=body.action
    const current=slot.state
    if(action==='health'){
     exact(body,['sessionId','action'])
     if(slot.probing)return bad('BUSY',409)
     slot.probing=true
     try{
      const {tools,verifiedHashes,auto}=checkResources()
      const {executables,backends,virtual}=await runtime.call('dfir_tools',{action:'probe'},{...scope,signal:request.signal})
      const missing=Object.entries(executables).filter(([,item])=>item.state!=='located').map(([name])=>name)
      const programs={total:Object.keys(executables).length,missing}
      const vm={bootmagix:!!virtual?.cli,master:!!virtual?.masterRunning,vmware:!!virtual?.vmrun}
      const adapters=backends.map(({id,state,callableCount})=>({id,state,count:Number.isSafeInteger(callableCount)?callableCount:0}))
      return send({at:now(),tools,skills:verifiedHashes,auto,programs,vm,adapters,
        products:productStates({executables,backends,virtual})})
     }finally{slot.probing=false}
    }
    if(action==='sources'){
     exact(body,['sessionId','action'])
     const cfg=await config(),files=[]
     for(const path of [...new Set(Array.isArray(cfg.evidenceFiles)?cfg.evidenceFiles:[])].slice(0,128)){
      let item
      try{item=await identity(path,scope,cfg,root)}catch{continue}
      if(item.dir||item.path!==path)continue
      files.push({path,name:basename(path),size:item.size,kind:inferKind(path)})
     }
     return send({files})
    }
    if(action==='pick'||action==='import'){
     exact(body,['sessionId','action'])
     if(slot.choosing)return bad('PICKING',409)
     if(current?.active)return bad('BUSY',409)
     slot.choosing=true
     try{
      const cfg=await config()
      const files=await select(action==='import'?'questions':'evidence',request.signal,cfg)
      assertCurrent()
      ensure(Array.isArray(files)&&files.length<=(action==='import'?1:32),'SELECTION_LIMIT')
      const scoped={...scope,signal:request.signal}
      if(action==='import'){
       if(!files.length)return send({name:'',questions:[]})
       return send(await readQuestions(files[0],scoped,cfg,root))
      }
      const rows=[]
      for(const path of files)rows.push(await picked(path,scoped,cfg,root))
      assertCurrent()
      const expires=Date.now()+3600000
      for(const st of rows)slot.files.set(st.path,{st,expires})
      while(slot.files.size>128)slot.files.delete(slot.files.keys().next().value)
      return send({files:rows.map(({path,size})=>({path,name:basename(path),size,kind:inferKind(path)}))})
     }finally{slot.choosing=false}
    }
    if(action==='poll'){
     exact(body,['sessionId','action','runId'])
     if(!current)return send({run:null})
     if(body.runId&&body.runId!==current.public.runId)return bad('UNKNOWN_RUN',404)
     return send(await progressOf(current,runtime,scope))
    }
    if(action==='start'){
     const input=plan(body)
     const requestHash=digest(json(input))
     const previous=slot.history.get(body.requestId)
     if(previous){
      if(previous.hash!==requestHash)return bad('REQUEST_MISMATCH',409)
      if(previous.runId!==current?.public.runId)return bad('UNKNOWN_RUN',409)
      return send(await progressOf(current,runtime,scope))
     }
     if(slot.choosing||current?.active)return bad('BUSY',409)
     const cfg=await config()
     assertCurrent()
     if(slot.choosing||slot.state!==current||slot.state?.active)return bad('BUSY',409)
     const selection=new Map()
     for(const {path} of input.evidence){
      const entry=slot.files.get(path)
      if(entry&&entry.expires>Date.now())selection.set(path,entry.st)
     }
     const run={runId:randomUUID(),status:'running',phase:'queued',message:'等待本机读取',processedBytes:0,
      totalBytes:0,completedSteps:0,totalSteps:0,events:[],warnings:[],readers:[],startedAt:now(),mode:input.mode,type:input.type,skipWholeHash:input.skipWholeHash===true}
     const controller=new AbortController()
     const state={public:run,controller,active:true}
     slot.state=state
     live.add(controller)
     slot.history.set(body.requestId,{runId:run.runId,hash:requestHash})
     while(slot.history.size>128)slot.history.delete(slot.history.keys().next().value)
     const start=makeFlow({runtime,root,config:cfg,scope,input,state,selection,signal:controller.signal,assertCurrent})
     state.work=Promise.resolve().then(start).then(async()=>{
      assertCurrent()
      controller.signal.throwIfAborted()
      const final=await runtime.panel(scope)
      ensure(final.caseId===run.caseId,'CASE_CHANGED')
      state.finalRows=digest(json(final.rows))
      controller.signal.throwIfAborted()
      run.status='completed'
     }).catch(error=>{
      const code=codeOf(error)
      run.status=controller.signal.aborted?'cancelled':'failed'
      run.error=controller.signal.aborted?'CANCELLED':code
      run.message=controller.signal.aborted?'任务已取消。停止后请核查虚拟机的最终状态。':messages[code]
      run.events.push({at:now(),text:run.message})
      delete run.exports
     }).finally(()=>{state.active=false;run.endedAt=now();live.delete(controller);delete state.work})
     return send({run})
    }
    if(['cancel','screen','export'].includes(action)){
     exact(body,['sessionId','action','runId',...action==='export'?['kind']:[]])
     if(!current||current.public.runId!==body.runId)return bad('UNKNOWN_RUN',404)
     if(action==='cancel'){
      if(current.active){
       current.public.status='cancelling'
       current.public.message='已请求取消，等待本机任务安全结束。'
       current.controller.abort()
      }
      return send({run:current.public})
     }
     if(action==='screen')return send(await screen(current,runtime,scope))
     return send(await localExport(current,runtime,scope,root,body.kind))
    }
    return bad('BAD_INPUT')
   }catch(error){
    const code=codeOf(error)
    return bad(code,code==='SESSION_CHANGED'?409:code==='DENIED'||code==='SCOPE'?403:400)
   }
  }
 }
 return {route,close:()=>{for(const controller of live)controller.abort()}}
}
