import {test} from 'node:test'
import assert from 'node:assert/strict'
import * as fs from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {DatabaseSync} from 'node:sqlite'
import {createRuntime} from '../lib/runtime.js'

export async function fixture(t) {
  const root=await fs.mkdtemp(join(tmpdir(),'DSH 案件 '))
  t.after(()=>fs.rm(root,{force:true,recursive:true}))
  const workspace=join(root,'work'), dataDir=join(root,'cases')
  await fs.mkdir(workspace)
  await fs.writeFile(join(workspace,'证据.txt'),'登录\n2026-12-08 12:09:13 唯一编号 A167\n')
  const scope={sessionId:'session-one',workspace}
  const runtime=createRuntime({dataDir})
  const call=(id,a={},s=scope)=>runtime.call('dfir_'+id,a,s)
  const open=()=>call('open',{caseName:'练习',evidence:[{path:'证据.txt'}],questions:[{id:'1',text:'编号？'}]})
  return {root,dataDir,workspace,call,scope,runtime,open}
}
test('case survives restart, evidence links, invalidation, isolated sessions',async t=>{
  const {dataDir,workspace,scope,call,open}=await fixture(t)
  const c=await open()
  assert.match(c.evidence[0].sha256,/^[0-9a-f]{64}$/)
  await assert.rejects(call('scope',{}, {...scope,sessionId:'other'}))
  await assert.rejects(call('answer',{questionId:'0',answer:'X'}))
  const r=await call('search',{evidenceId:'ev-1',query:'编号'})
  assert.match(JSON.stringify(r),/A167/)
  const cached=await call('search',{evidenceId:'ev-1',query:'编号'})
  assert.equal(r.artifactId,cached.artifactId)
  const answer={questionId:'1',answer:'A167',basis:'证据日志中记录的唯一编号',references:[{artifactId:r.artifactId,quote:'唯一编号 A167'}]}
  await assert.rejects(call('answer',{...answer,references:[{artifactId:r.artifactId,quote:'假的引用'}]}))
  await call('answer',answer)
  await call('verify',{questionId:'1',method:'回查日志原文',quote:'唯一编号 A167',verdict:'verified'})
  assert.equal((await call('check')).verified,1)
  await call('checkpoint',{action:'save'})
  const again=createRuntime({dataDir})
  assert.equal((await again.call('dfir_checkpoint',{action:'resume'},scope)).caseId,c.caseId)
  await call('answer',{...answer,answer:'A166'})
  assert.equal((await call('check')).verified,0)
  await assert.rejects(call('verify',{questionId:'1',method:'test',verdict:'verified'}))
  const report=await call('report')
  assert.match(await fs.readFile(report.path,'utf8'),/A166/)
  await fs.appendFile(join(workspace,'证据.txt'),'changed')
  await assert.rejects(call('search',{evidenceId:'ev-1',query:'编号'}),/变更|变化/)
})
test('reject escapes, foreign case ids and accidental overwrites',async t=>{
  const {root,workspace,scope,call,open}=await fixture(t)
  await fs.writeFile(join(root,'outside'),'not evidence')
  await fs.symlink(root,join(workspace,'jump'),'junction')
  for(const p of ['../outside','jump/outside']) await assert.rejects(call('open',{caseName:'bad',evidence:[{path:p}]}))
  await open()
  await assert.rejects(call('artifact',{action:'read',artifactId:'../../outside'}))
  await assert.rejects(call('artifact',{action:'write',name:'../../证据.txt',text:'x'}))
  const note=await call('artifact',{action:'write',name:'记录.txt',text:'一段文字'})
  await assert.rejects(call('artifact',{action:'read',artifactId:note.artifactId},{...scope,sessionId:'two'}))
  assert.match(JSON.stringify(await call('artifact',{action:'read',artifactId:note.artifactId})),/一段文字/)
  await assert.rejects(call('scope',{}, {...scope,workspace:root}))
})
test('sqlite copy, WAL, pagination, read-only authorizer',async t=>{
  const {workspace,call}=await fixture(t)
  const db=new DatabaseSync(join(workspace,'cache.db'))
  try{
  db.exec("PRAGMA journal_mode=WAL; CREATE TABLE a (x TEXT); INSERT INTO a VALUES ('山'),('水');")
  await call('open',{caseName:'db',evidence:[{path:'cache.db'}]})
  const a={action:'query',evidenceId:'ev-1',sql:'select * from a order by rowid',limit:1,offset:1}
  assert.match(JSON.stringify(await call('sqlite',a)),/水/)
  for(const sql of ['delete from a',"attach 'other.db' as other","select load_extension('foo')"])await assert.rejects(call('sqlite',{...a,sql}))
  assert.equal(db.prepare('select count(*) n from a').get().n,2)
  }finally{db.close()}
})
test('review requires same project, opt-in, and cannot overwrite answers or checkpoint',async t=>{
  const {scope,call,open}=await fixture(t)
  const c=await open(),s={...scope,sessionId:'reviewer',review:true}
  await assert.rejects(call('open',{reviewCaseId:c.caseId},s))
  const share=await call('scope',{action:'share'})
  await call('open',share,s)
  await assert.rejects(call('answer',{questionId:'1'},s))
  await assert.rejects(call('checkpoint',{action:'save'},s))
  await assert.rejects(call('tools',{action:'python',evidenceId:'ev-1',script:'print(1)'},s))
  const r=await call('search',{query:'编号',evidenceId:'ev-1',requestId:'search1'})
  await assert.rejects(call('search',{query:'另一个词',evidenceId:'ev-1',requestId:'search1'}))
  const quote='唯一编号 A167'
  await call('answer',{questionId:'1',answer:'A167',basis:'原文',references:[{artifactId:r.artifactId,quote}]})
  await call('verify',{questionId:'1',method:'原文复核',quote,verdict:'verified'},s)
  assert.equal((await call('submission')).exported,1)
  await fs.appendFile(r.path,'!')
  assert.equal((await call('check')).verified,0)
  assert.equal((await call('submission')).exported,0)
})
test('jobs complete and persist, metadata cannot become evidence',async t=>{
  const {call,open}=await fixture(t)
  await open()
  const {jobId}=await call('search',{background:true,query:'编号',evidenceId:'ev-1'})
  let done
  for(let i=0;i<200;i++){
    done=await call('job',{jobId})
    if(done.status!=='running')break
    await new Promise(r=>setTimeout(r,5))
  }
  assert.equal(done.status,'completed')
  const r=await call('job',{jobId,action:'output'})
  await assert.rejects(call('answer',{questionId:'1',answer:'null',basis:'x',references:[{artifactId:r.artifactId,quote:'null'}]}))
})
test('concurrent polls distinguish short jobs from orphaned journal entries',async t=>{
  const {call,open,dataDir}=await fixture(t)
  const {caseId}=await open()
  const orphan='00000000-0000-4000-8000-000000000001'
  await fs.appendFile(join(dataDir,caseId,'jobs.jsonl'),JSON.stringify({jobId:orphan,status:'running'})+'\n')
  assert.equal((await call('job',{jobId:orphan})).status,'interrupted')
  for(let n=0;n<10;n++){
    const job=await call('search',{background:true,evidenceId:'ev-1',query:'编号'+n})
    let states
    for(let i=0;i<32;i++){
      states=await Promise.all(Array.from({length:5},()=>call('job',{jobId:job.jobId})))
      assert(states.every(x=>['running','completed'].includes(x.status)))
      if(states.every(x=>x.status==='completed'))break
    }
    assert(states.every(x=>x.status==='completed'&&x.artifactId))
  }
})
test('directory files cannot bypass sensitive paths',async t=>{
 const {workspace,call}=await fixture(t)
 await fs.mkdir(join(workspace,'e'))
 await fs.writeFile(join(workspace,'e','.env'),'fixture')
 await call('open',{caseName:'dir',evidence:[{path:'e'}]})
 await assert.rejects(call('source',{evidenceId:'ev-1',action:'read',relativePath:'.env'}))
})
test('60-row paging, evidence-neutral discovery and timeline preservation',async t=>{
 const {call,open}=await fixture(t)
 await open()
 await call('scope',{questions:Array.from({length:59},(_,i)=>({id:String(i+2),text:'流量帧 '+i}))})
 assert.equal((await call('scope',{offset:58})).questions[1].id,'60')
 assert.equal((await call('triage',{offset:50})).routes.length,10)
 assert.equal((await call('check',{offset:25})).nextOffset,50)
 assert.equal((await call('tools',{action:'find',query:'sevenzip'})).inventory.page[0].id,'archive')
 assert.equal((await call('skill',{id:'dfir-vm-solving'})).id,'dfir-vm-solving')
 const row={text:'设备上线',occurredAt:'2026-12-11T09:00:00+08:00',source:'测试'}
 await call('note',row)
 await call('note',row)
 assert.equal((await call('timeline')).count,1)
 assert.match(await fs.readFile((await call('writeup')).path,'utf8'),/设备上线/)
})
