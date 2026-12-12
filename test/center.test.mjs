import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,mkdir,readFile,writeFile,rm,realpath} from 'node:fs/promises'
import {dirname,basename,join} from 'node:path'
import {tmpdir} from 'node:os'
import {randomUUID,createHash} from 'node:crypto'
import {setTimeout as delay} from 'node:timers/promises'
import {makeCenterRoute,CENTER_PATH} from '../lib/center.js'
import {scopeFor} from '../lib/index.js'
import {parseQuestions} from '../lib/center-import.js'
import {initialActions,chooseCandidates,matchesPartition} from '../lib/center-flow.js'
import {createRuntime} from '../lib/runtime.js'
import {definitions,validate} from '../lib/definitions.js'
import {countPcap} from '../lib/center-pcap.js'
import {pcap} from './fixtures.mjs'

test('independent classic PCAP traversal declines malformed lengths and other formats',async t=>{
 const {source}=await lab(t)
 const data=pcap()
 await writeFile(source,data)
 assert.equal(await countPcap(source,data.length),2)
 await writeFile(source,data.subarray(0,-1))
 assert.equal(await countPcap(source,data.length-1),null)
 data.writeUInt32BE(0x0a0d0d0a,0)
 await writeFile(source,data)
 assert.equal(await countPcap(source,data.length),null)
})

const defaults={mode:'analyze',type:'auto',caseName:'练习',evidence:[{path:'read.txt'}],
 questions:[{id:'A1',text:'整个输入文件的 SHA-256 是多少？'},{id:'B2',text:'作者是谁？'}]}
async function lab(t) {
 const temp=await realpath(tmpdir())
 const main=await mkdtemp(join(temp,'dfir-center-tests-'))
 const root=join(main,'data')
 const workspace=join(main,'project')
 const outside=join(main,'other.txt')
 const source=join(workspace,'read.txt')
 const sample='A locally generated file for the UI test.'
 await mkdir(workspace)
 await mkdir(root)
 await writeFile(source,sample)
 await writeFile(outside,sample)
 const state={workspace,current:{id:'s1'},preset:'forensics',chosen:[outside]}
 const runtime=createRuntime({dataDir:root,settings:{}})
 const services={sessions:{get:id=>state.current.id===id?state.current:null},
  agentPresets:{presetForSession:()=>state.preset},workingDirectory:{get:()=>state.workspace},
  connection:{requestRejection:()=>state.denied}}
 const {route,close}=makeCenterRoute({get:k=>services[k]},runtime,scopeFor,
  {root,settings:{},select:async()=>state.select?state.select():state.chosen})
 t.after(async()=>{
  close()
  assert.equal(dirname(await realpath(main)),temp)
  assert(basename(main).startsWith('dfir-center-tests-'))
  await rm(main,{recursive:true,force:true,maxRetries:5})
 })
 async function post(action,args={},options={}){
  const response=await route.fetch(new Request('http://localhost'+CENTER_PATH,{
   method:'POST',headers:{'content-type':'application/json','x-dsh-forensics':'1',...options},
   body:JSON.stringify({action,sessionId:state.current.id,...args})
  }))
  assert.match(response.headers.get('cache-control'),/no-store/)
  return {status:response.status,...await response.json()}
 }
 const launch=(args={})=>post('start',{...defaults,requestId:randomUUID(),...args})
 const finish=async(runId)=>{
  for(let i=0;i<240;i++){
   const {run}=await post('poll',{runId})
   if(!['running','cancelling'].includes(run.status))return run
   await delay(65)
  }
  assert.fail('test timed out')
 }
 return {main,root,workspace,source,sample,outside,state,post,launch,finish,runtime}
}
test('center only accepts authenticated same-origin, narrowly typed controls in a matching owner session',async t=>{
 const {state,post,launch}=await lab(t)
 assert.equal((await post('poll',{}, {'sec-fetch-site':'cross-site'})).status,403)
 assert.equal((await post('poll',{}, {'x-dsh-forensics':''})).status,403)
 assert.equal((await post('poll',{}, {'content-type':'text/plain'})).status,403)
 for(const denied of [401,403]){
  state.denied=denied
  assert.equal((await post('poll')).status,denied)
 }
 state.denied=undefined
 assert.equal((await post('poll',{sessionId:'other'})).status,403)
 for(const p of ['forensics-review','general','forensics-old']){
  state.preset=p
  assert.equal((await launch()).status,403)
 }
 state.preset='forensics'
 for(const input of [{script:'none'},{workspace:'elsewhere'},{type:'xx'},{mode:'login'},{evidence:[{path:'else',cmd:'ignored'}]},{evidence:[]},{questions:[{id:'1',text:'a'},{id:'1',text:'b'}]}])assert.equal((await launch(input)).status,400)
 assert.equal((await post('unlisted')).status,400)
 assert.equal((await post('poll')).run,null)
})
test('one click reads a local file, rehashes, exports only supported answers and isolates sessions',async t=>{
 const {state,post,launch,finish,source,sample,workspace,runtime}=await lab(t)
 const key=randomUUID()
 const first=await launch({requestId:key})
 assert.equal(first.status,200)
 const {runId}=first.run
 assert.equal((await launch({requestId:key})).run.runId,runId)
 assert.equal((await launch({requestId:key,caseName:'different'})).status,409)
 assert.equal((await launch()).status,409)
 const done=await finish(runId)
 assert.equal(done.status,'completed',JSON.stringify(done))
 assert.equal(done.verified,1)
 assert.equal(done.sourceMatched,true)
 assert.equal(done.exports.length,3)
 const view=await runtime.panel({sessionId:state.current.id,workspace})
 assert.deepEqual(view.rows.map(x=>x.status),['verified','blocked'])
 const sub=await post('export',{runId,kind:'submission'})
 assert.deepEqual(JSON.parse(sub.text),[{id:'A1',answer:createHash('sha256').update(sample).digest('hex')}])
 assert.equal((await post('export',{runId,kind:'../other'})).status,400)
 assert.equal((await post('screen',{runId})).status,400)
 const owner=state.current
 state.current={id:'s2'}
 assert.equal((await post('poll')).run,null)
 assert.equal((await post('export',{runId,kind:'report'})).status,404)
 state.current=owner
 assert.equal((await post('poll')).run.runId,runId)
 const re=await launch({questions:[{id:'a',text:'New question'}]})
 assert.equal((await finish(re.run.runId)).error,'CASE_ALREADY_BOUND')
 assert.equal((await readFile(source,'utf8')),sample)
})
test('a native selection authorizes the exact file only, confined to the originating case',async t=>{
 const {state,post,launch,finish,outside,runtime,workspace}=await lab(t)
 const evidence=[{path:outside}]
 const denied=await launch({evidence,mode:'prepare'})
 assert.equal((await finish(denied.run.runId)).error,'SCOPE')
 const picked=await post('pick')
 assert.equal(picked.files[0].path,outside)
 const start=await launch({evidence:picked.files,mode:'prepare'})
 assert.equal((await finish(start.run.runId)).status,'completed')
 assert.equal((await runtime.panel({workspace,sessionId:'s1'})).evidence.length,1)
 state.current={id:'s2'}
 const next=await launch({evidence:picked.files,mode:'prepare'})
 assert.equal((await finish(next.run.runId)).error,'SCOPE')
 await post('pick')
 await writeFile(outside,'A different file size.')
 const changed=await launch({evidence,mode:'prepare'})
 assert.equal((await finish(changed.run.runId)).error,'SELECTION_CHANGED')
 await assert.rejects(runtime.panel({workspace,sessionId:'s1'}),/检材发生变化/)
})
test('the file picker refuses stale replies and ignores actions stored in question files',async t=>{
 const {main,post,state}=await lab(t)
 const questions=join(main,'quiz.json')
 await writeFile(questions,JSON.stringify({action:'start',evidence:[{path:'not-this'}],questions:[{id:'3',text:'测试',answer:'ignore me'}]}))
 state.chosen=[questions]
 const out=await post('import')
 assert.deepEqual(out.questions,[{id:'3',text:'测试'}])
 assert.equal(out.action,undefined)
 assert.equal(out.evidence,undefined)
 state.select=async()=>{state.preset='general';return [questions]}
 assert.equal((await post('pick')).status,409)
 state.preset='forensics'
 assert.equal((await post('poll')).run,null)
 assert.deepEqual(parseQuestions('检材 2  原题 01\n问题内容\nA. 甲\nB. 乙\nQ02. 下一题'),[{id:'Q01',text:'问题内容\nA. 甲\nB. 乙'},{id:'Q02',text:'下一题'}])
})
test('explicit cancellation, VM preflight and mismatch checks fail closed', async t=>{
 const {post,launch,finish}=await lab(t)
 const first=await launch()
 assert.equal((await post('cancel',{runId:first.run.runId})).status,200)
 const done=await finish(first.run.runId)
 assert.equal(done.status,'cancelled')
 assert(!done.exports)
 const denied=await launch({mode:'vm'})
 assert.equal((await finish(denied.run.runId)).error,'VM_SOURCE_NOT_REGISTERED')
 const guest={index:3,offsetBytes:4096,lengthBytes:8192,sha256:'a'.repeat(64)}
 const ev={id:'x',sha256:'b'.repeat(64)}
 const source={evidenceId:ev.id,sha256:ev.sha256}
 const other={tool:'disk_probe',source,data:{partitionDigest:{...guest}},readOnly:'windows_share_read'}
 assert(matchesPartition(guest,other,source,ev))
 for(const [key,value] of [['index',2],['offsetBytes',3],['lengthBytes',2],['sha256','b'.repeat(64)]]){
  assert(!matchesPartition({...guest,[key]:value},other,source,ev))
 }
 assert(!matchesPartition(guest,other,{...source,evidenceId:'y'},ev))
})
test('typed workflows produce valid reader calls and do not turn ambiguous questions into answers',()=>{
 for(const [file,type,expected] of [['x.jpg','media','media'],['x.mem','memory','memory'],['x.db','auto','sqlite'],['x.e01','computer','mount'],['x.pcap','pcap','pcap'],['x.apk','mobile','app'],['x.tar','phone','archive'],['x.evtx','auto','tools'],['x.eml','auto','tools'],['x.zip','auto','archive'],['x.pdf','auto','tools'],['x.exe','reverse','tools']]){
  const actions=initialActions(type,{path:file,id:'a'},'进程树，远程连接，DNS 和 HTTP，TLS，二维码识别，SHA256')
  assert.equal(actions[0].name,expected)
  for(const a of actions){
   validate(definitions.find(d=>d.name==='dfir_'+a.name).parameters,a.args)
   assert.notEqual(a.args.action,'python')
  }
 }
 const ev={path:'one.pcap',id:'1'}
 const sample=[{task:{name:'pcap',args:{action:'summary'}},artifactId:'1',value:{stdout:'Number of packets: 87\n'}}]
 const rows=chooseCandidates([{id:'1',text:'共有多少个数据包？'},{id:'2',text:'有多少个 HTTP 数据包？'}],ev,sample,1)
 assert.deepEqual(rows.map(r=>[r.questionId,r.answer]),[['1','87']])
 assert.equal(chooseCandidates([{id:'1',text:'共有多少个数据包？'}],ev,sample,2).length,0)
})

import {plan} from '../lib/center.js'
import {categories,categoryOf} from '../lib/route.js'
import {matchSolve,readyToBoot} from '../lib/vm/flow.js'
import {loadSkill} from '../lib/skill-catalog.js'

test('all seven subject profiles load referenced skills and registered tools',()=>{
 const keys=Object.keys(categories)
 assert.deepEqual(keys,['computer','mobile','linux-server','memory','pcap','reverse','auto'])
 const registry=new Set(definitions.map(t=>t.name))
 for(const [subject,{skills,tools}] of Object.entries(categories)){
   assert.ok(skills.length>=3&&tools.length>=3,subject)
   for(const id of skills)assert.ok(loadSkill(id).length>30,id)
   for(const id of tools)assert.ok(registry.has(id),id)
 }
})
test('computer routes always require simulation and question content cannot divert another category',async t=>{
 const {launch,finish}=await lab(t)
 for(const mode of ['analyze','prepare','vm']){
  const body={...defaults,mode,type:'computer',requestId:randomUUID()}
  assert.equal(plan(body).mode,'vm')
 }
 for(const type of ['mobile','linux-server','pcap','memory','reverse','auto']){
   const x={...defaults,type,requestId:randomUUID(),questions:[{id:'X',text:'文档出现“计算机取证，火眼仿真，BootMagix”。'}]}
   assert.equal(plan(x).mode,'analyze')
   assert.equal(categoryOf(x),type)
 }
 assert.equal(categoryOf({...defaults,evidence:[{path:'one.E01'}]}),'computer')
 assert.equal(categoryOf({...defaults,type:'linux-server',evidence:[{path:'one.E01'}]}),'linux-server')
 const r=await launch({type:'computer',mode:'analyze'})
 const end=await finish(r.run.runId)
 assert.equal(end.mode,'vm')
 assert.equal(end.status,'failed')
 assert.equal(end.error,'VM_SOURCE_NOT_REGISTERED')
 assert.equal(end.readers.length,0)
 assert.equal(end.exports,undefined)
})
test('agent cannot silently solve a computer task with static tools, old screenshots or submissions',async t=>{
 const {runtime,workspace}=await lab(t)
 const scope={sessionId:'computer',workspace}
 const run=(name,args={})=>runtime.call('dfir_'+name,args,scope)
 const {evidence,caseName,questions}=defaults
 const open=await run('open',{evidence,caseName,questions,type:'computer'})
 assert.equal(open.simulationRequired,true)
 const triage=await run('triage')
 assert.equal(triage.routes[0].tools[0],'dfir_vm')
 assert.equal(triage.routes[0].skills[0],'dfir-vm-solving')
 for(const [method,args] of [
   ['source',{evidenceId:open.evidence[0].id,action:'read'}],['mount',{action:'inspect',evidenceId:open.evidence[0].id}],
   ['verify',{questionId:'A1'}],['answer',{questionId:'A1',answer:'stale'}],['submission',{}],
   ['vm',{action:'review_run',vmId:'old'}],['vm',{action:'solve',disks:[[0]]}],['mcp',{action:'call'}]
 ])await assert.rejects(run(method,args),/计算机仿真受阻/)
 await run('answer',{questionId:'A1',status:'blocked',basis:'未取得本案仿真回执。'})
 assert.equal((await run('check')).rows[0].status,'blocked')
 assert.equal((await run('job',{action:'list'})).jobs.length,0)
})
test('matching requires source, guest nonce, native display, protection, isolation and shutdown restoration',()=>{
 const ev={id:'E1',sha256:'1'.repeat(64)}
 const pre={ready:true,directReadOnly:true,network:'none',accountPolicy:'keep',requiresNewCopy:false}
 assert.ok(readyToBoot(pre))
 for(const bad of [{ready:false},{directReadOnly:false},{network:'hostonly'},{accountPolicy:'other'},{requiresNewCopy:true}])
   assert.equal(readyToBoot({...pre,...bad}),false)
 const v={vmId:'vm',mode:'offline-verifier',nonce:'c'.repeat(32),network:'none',source:{evidenceId:'E1',sha256:ev.sha256},
  artifact:{resumed:true,source:'workstation-checkpoint-display'},evidenceEligible:true}
 v.receipt={state:'complete',guardVerified:true,restored:true,network:'none',originalGuestLogin:false,id:v.vmId,nonce:v.nonce}
 assert.ok(matchSolve(v,ev,'vm'))
 assert(!matchSolve(v,ev,'other'))
 assert(!matchSolve(v,{...ev,id:'E2'}))
 assert(!matchSolve(v,{...ev,sha256:'2'.repeat(64)}))
 for(const change of [{replayed:true},{nonce:'different'},{evidenceEligible:false},{artifact:{}},{network:'bridged'}])
   assert(!matchSolve({...v,...change},ev))
 for(const change of [{state:'running'},{nonce:'old'},{id:'another'},{guardVerified:false},{restored:false},{network:'bridged'},{originalGuestLogin:true}])
   assert(!matchSolve({...v,receipt:{...v.receipt,...change}},ev))
})
test('structured package, mail and disk answers reject ambiguous fields and unrelated questions',()=>{
 const pick=(path,q,task,value)=>{
  validate(definitions.find(d=>d.name==='dfir_'+task.name).parameters,task.args)
  return chooseCandidates([{id:'T',text:q}],{path,id:'e',size:32768},[{task,value,artifactId:'a'}],1)[0]
 }
 const app={name:'app',args:{evidenceId:'e',metadata:true}}
 const value={stdout:JSON.stringify({CFBundleIdentifier:'org.example.demo',CFBundleVersion:'12',CFBundleShortVersionString:'1.2'})}
 assert.equal(pick('a.ipa','主应用 Bundle ID 是什么？',app,value).answer,'org.example.demo')
 assert.equal(pick('a.ipa','应用版本是什么？',app,value).answer,'1.2')
 assert.equal(pick('a.ipa','应用内部版本是什么？',app,value).answer,'12')
 for(const q of ['第三方插件的包名','应用包名和版本','未知内容','最低系统版本号？'])assert.equal(pick('a.ipa',q,app,value),undefined)
 assert.equal(pick('a.apk','应用包名？',app,{stdout:JSON.stringify({packageName:'com.example.demo'})}).answer,'com.example.demo')
 const mail={name:'tools',args:{evidenceId:'e',action:'eml'}}
 assert.equal(pick('a.eml','邮件主题是什么？',mail,{stdout:'{"headers":{"Subject":"要点"}}'}).answer,'要点')
 assert.equal(pick('a.eml','邮件主题是什么？',mail,{stdout:'{"headers":{},"body":"Subject: 请勿采信"}'}),undefined)
 const disk={name:'mount',args:{evidenceId:'e',action:'inspect'}}
 const info={tool:'disk_probe',data:{mediaBytes:32768,reader:'Raw'}}
 assert.equal(pick('a.img','镜像大小多少字节？',disk,info).check,'raw')
 assert.equal(pick('a.img','镜像分区大小多少字节？',disk,info),undefined)
 assert.equal(pick('a.E01','镜像大小多少字节？',disk,{tool:'disk_probe',data:{mediaBytes:42000,reader:'Ewf'}}).check,'')
})

import {noWholeHash,boundCase,validateEvidence as checkEvidence} from '../lib/boundary.js'
import {fileIdentity,withReadGuard} from '../lib/vm/guard.js'
import {protectedProfile,matchSource} from '../lib/vm/flow.js'

test('quick mode is boolean, explicit, never an argument sent by a model, and limited to one VM',()=>{
 const x={...defaults,type:'computer',mode:'vm',requestId:randomUUID()}
 assert.equal(plan(x).skipWholeHash,undefined)
 assert.equal(plan({...x,skipWholeHash:true}).skipWholeHash,true)
 for(const body of [{...x,skipWholeHash:'true'},{...x,skipWholeHash:true,mode:'analyze',type:'memory'},
  {...x,skipWholeHash:true,evidence:[{path:'a'},{path:'b'}]}])assert.throws(()=>plan(body))
 assert.throws(()=>validate(definitions.find(d=>d.name==='dfir_open').parameters,{...defaults,skipWholeHash:true}))
})
test('metadata-only source never pretends to be a verified full hash and detects stale identities',async t=>{
 const {workspace,source,sample,root}=await lab(t)
 const key=await fileIdentity(source)
 const expected=createHash('sha256').update(sample).digest('hex')
 const pin={file:source,binding:{id:'test-vm'},fileIdentity:key,sha256:expected}
 const config={vm:{protectedSources:[pin]}}
 const rt=createRuntime({dataDir:root,settings:config})
 const open={caseName:'练习',evidence:[{path:source}],type:'computer',questions:defaults.questions}
 let bytes=0
 const quick={sessionId:'quick',workspace,[noWholeHash]:true,onBytes:n=>{bytes+=n}}
 const detail=async()=>{
  const v=await rt.call('dfir_open',open,quick)
  assert.equal(bytes,0)
  const e=v.evidence[0]
  assert.equal(e.sha256,null)
  assert.equal(e.hashMode,'identity')
  assert.equal(e.fileIdentity,key)
  const saved=await boundCase(root,quick)
  await checkEvidence(saved,quick,config,root,true)
  const ctx={settings:config,evidencePaths:[source],evidenceHashes:[null],evidenceIdentities:[key]}
  assert.equal(protectedProfile(ctx).identityOnly,true)
  assert.throws(()=>protectedProfile({...ctx,evidenceIdentities:[key+'0']}))
  assert.throws(()=>protectedProfile({...ctx,evidenceIdentities:[]}))
  assert.ok(matchSource({evidenceId:e.id,sha256:null,hashMode:'identity',fileIdentity:key},e))
  assert.equal(matchSource({evidenceId:e.id,sha256:expected},e),false)
  assert.equal(matchSource({evidenceId:e.id,sha256:null},e),false)
  const report=await rt.call('dfir_report',{},quick)
  assert.match(await readFile(report.path,'utf8'),/未计算整盘哈希/)
  await assert.rejects(rt.call('dfir_source',{action:'hash',evidenceId:e.id},quick),/未计算整盘哈希/)
 }
 if(process.platform==='win32')await withReadGuard([source],async handle=>{await detail();await handle.assertHeld()})
 else await detail()
 const normal=await rt.call('dfir_open',open,{...quick,sessionId:'normal',[noWholeHash]:false})
 assert.equal(normal.evidence[0].sha256,expected)
 assert.equal(normal.evidence[0].hashMode,undefined)
 assert.equal(bytes,Buffer.byteLength(sample))
 await writeFile(source,sample+'!')
 await assert.rejects(rt.panel(quick),/检材发生变化|SOURCE_CHANGED/)
 await assert.rejects(rt.call('dfir_open',open,{...quick,sessionId:'altered'}),/SOURCE_CHANGED/)
})
test('the same metadata binding must agree on both sides of the partition comparison',()=>{
 const ev={id:'ev-1',sha256:null,hashMode:'identity',fileIdentity:'v1:23:87:5000:123:123:123'}
 const source={evidenceId:ev.id,sha256:null,hashMode:'identity',fileIdentity:ev.fileIdentity}
 const g={index:1,offsetBytes:512,lengthBytes:3072,sha256:'f'.repeat(64)}
 const host={tool:'disk_probe',source,readOnly:'windows_share_read',data:{partitionDigest:g}}
 assert.ok(matchesPartition(g,host,source,ev))
 for(const x of [{...source,fileIdentity:'v1:23:86:5000:123:123:123'},{...source,hashMode:'full'},{...source,sha256:g.sha256},{...source,evidenceId:'ev-2'}]){
  assert(!matchesPartition(g,host,x,ev))
  assert(!matchesPartition(g,{...host,source:x},source,ev))
 }
})
