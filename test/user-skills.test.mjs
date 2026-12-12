import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,rm,writeFile,link,readFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {makeSkillsRoute,SKILLS_PATH} from '../lib/user-skills.js'
import {listSkills,loadSkill,registerSkillProvider} from '../lib/skill-catalog.js'
import {createRuntime} from '../lib/runtime.js'

const draft={action:'save',id:'trace-proof',title:'取证复核模板',description:'复核自有流量记录。',category:'pcap',
  body:'# 流量复核\n\n逐条核对。TRAINING_ONLY_8127\n\n[离线资料](https://example.invalid/lesson)'}
async function fixture(t,rejection=()=>undefined){
  const root=await mkdtemp(join(tmpdir(),'dsh-personal-skill-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  const host={get:()=>({requestRejection:rejection})}
  const route=makeSkillsRoute(host,{listSkills,loadSkill},root)
  assert.equal(route.path,SKILLS_PATH)
  const request=async(data,options={})=>{
    const headers={'X-DSH-Forensics':'1','content-type':'application/json',...options.headers}
    const response=await route.fetch(new Request('http://localhost'+SKILLS_PATH,{
      method:options.method||'POST',headers,body:options.method==='GET'?undefined:options.raw??JSON.stringify(data)
    }))
    assert.match(response.headers.get('cache-control'),/no-store/)
    return {status:response.status,...await response.json()}
  }
  const rt=createRuntime({dataDir:root,settings:{}})
  return {root,request,call:rt.call}
}
test('personal skills persist, update the provider, route by category and respect disable/delete',async t=>{
  const {root,request,call}=await fixture(t)
  const controller=new AbortController()
  let provider,revisionCount=0
  const release=registerSkillProvider({skills:{registerProvider:fn=>{
    provider=fn({signal:controller.signal,invalidate:()=>revisionCount++})
    return ()=>controller.abort()
  }}},root)
  const before=await request({action:'list'})
  assert.equal(before.skills.length,129)
  assert(before.skills.every(x=>x.source==='builtin'&&x.enabled&&!('body' in x)))
  const builtin=before.skills.find(x=>x.id==='dfir-vm-solving')
  assert.equal(builtin.category,'computer')
  assert.equal((await request({action:'read',id:builtin.id})).skill.body,loadSkill(builtin.id))
  assert.equal((await request({...draft,id:builtin.id})).status,403)
  const id=draft.id
  const {skill}=await request(draft)
  assert(skill.enabled&&skill.source==='user')
  assert.equal(revisionCount,1)
  const listed=await request({action:'list'})
  assert.equal(listed.skills.length,130)
  assert.equal(listed.skills[0].body,undefined)
  const native=(await provider.list()).find(x=>x.name===id)
  assert.equal(native.source,'user')
  assert.equal(native.resourceBase.kind,'opaque')
  assert.equal((await provider.get(native)).content,draft.body)
  assert.equal((await call('dfir_skill',{id})).content,draft.body)
  assert.equal((await call('dfir_skill',{query:'training_only_8127'})).items[0].id,id)
  assert.equal((await call('dfir_skill',{query:id})).items[0].body,undefined)
  assert.equal((await call('dfir_skill',{query:'取证复核模板'})).total,130)
  assert((await call('dfir_route',{text:'分析 PCAP 流量中 DNS 数据包的个数'})).skills.includes(id))
  assert(!(await call('dfir_route',{text:'取证内存镜像中进程名称'})).skills.includes(id))
  assert.equal((await request(draft)).status,409)
  const revision=skill.revision
  const results=await Promise.all(['甲','乙'].map(body=>request({...draft,body,revision})))
  assert.deepEqual(results.map(x=>x.status).sort(),[200,409])
  const saved=results.find(x=>x.status===200).skill
  assert.notEqual(saved.revision,revision)
  assert.equal((await request({action:'read',id})).skill.body,saved.body)
  assert.equal((await createRuntime({dataDir:root,settings:{}}).call('dfir_skill',{id})).content,saved.body)
  await assert.rejects(provider.get(native),/Unknown skill/)
  assert.equal((await request({action:'delete',id,revision})).status,409)
  const off=(await request({action:'toggle',id,enabled:false,revision:saved.revision})).skill
  assert.equal(off.enabled,false)
  assert(!(await provider.list()).some(x=>x.name===id))
  assert(!(await call('dfir_skill',{query:id})).items.some(x=>x.id===id))
  await assert.rejects(call('dfir_skill',{id}),/disabled/)
  const edited=(await request({...draft,revision:off.revision})).skill
  assert.equal(edited.enabled,false)
  const on=(await request({action:'toggle',id,enabled:true,revision:edited.revision})).skill
  assert.equal((await provider.list()).find(x=>x.name===id).locator,on.revision)
  assert.equal((await request({action:'delete',id,revision:on.revision})).deleted,id)
  assert.equal((await request({action:'read',id})).status,404)
  assert.equal((await request({...draft,revision:on.revision})).status,409)
  await assert.rejects(call('dfir_skill',{id}),/disabled/)
  assert.equal(revisionCount,6)
  release()
  await request({...draft,id:'example-new'})
  assert.equal(revisionCount,6)
})
test('personal skills reject unauthenticated, cross-site, malformed and oversized input',async t=>{
  const {request}=await fixture(t)
  assert.equal((await (await fixture(t,()=>401)).request(draft)).status,401)
  assert.equal((await request(draft,{headers:{'sec-fetch-site':'cross-site'}})).status,403)
  assert.equal((await request(draft,{headers:{'x-dsh-forensics':'0'}})).status,403)
  assert.equal((await request(draft,{headers:{'content-type':'text/plain'}})).status,403)
  assert.equal((await request(draft,{method:'GET'})).status,405)
  assert.equal((await request(draft,{raw:'{'})).status,400)
  assert.equal((await request({...draft,body:'x'.repeat(430000)})).status,413)
  for(const patch of [
    {id:'../../foo'},{id:'Upper'},{id:'a--b'},{id:'a'.repeat(65)},{id:'dfir:dfir-case-intake'},
    {body:' '},{category:'toString'},{category:'unknown'},{body:'人'.repeat(22000)},
    {path:'C:/example'},{url:'https://example.invalid'},{action:'__proto__'},{enabled:1},
    {description:'two\nlines'},{title:'bad\x00char'},{body:'\u202ebidi'},{body:'\ud800'},
    {action:'save',revision:'x'},{title:'x'.repeat(81)},{description:'y'.repeat(401)}
  ])assert.equal((await request({...draft,...patch})).status,400,String(Object.keys(patch)[0]))
  assert.equal((await request({action:'delete',id:'absent'})).status,400)
  assert.equal((await request({action:'toggle',id:'absent',enabled:true})).status,400)
  assert.equal((await request({action:'list'})).skills.length,129)
})
test('personal store refuses linked files and leaves built-in methods usable',async t=>{
  const {root,request,call}=await fixture(t)
  const target=join(root,'untouched.dat')
  await writeFile(target,'not a database')
  await link(target,join(root,'user-skills.sqlite'))
  assert.equal((await request(draft)).status,503)
  assert.equal(await readFile(target,'utf8'),'not a database')
  assert.equal((await call('dfir_skill',{id:'dfir-case-intake'})).content,loadSkill('dfir-case-intake'))
})