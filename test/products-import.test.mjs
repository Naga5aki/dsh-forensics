import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,rm,readdir} from 'node:fs/promises'
import {existsSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {makeCenterRoute,CENTER_PATH} from '../lib/center.js'
import {makeSkillsRoute,SKILLS_PATH} from '../lib/user-skills.js'
import {listSkills,loadSkill} from '../lib/skill-catalog.js'
import {categories} from '../lib/route.js'
import {productStates} from '../lib/products.js'
import {thunderHealth,staticFields,readThunder} from '../lib/vendors/thunder.js'
import {diskPaths} from '../lib/disk.js'
import {initialActions,chooseCandidates,compareApp} from '../lib/center-flow.js'
import {zip} from './fixtures.mjs'

const ctx={get:key=>key==='connection'?{requestRejection:()=>undefined}:undefined}
async function post(route,data,site='same-origin'){
  const response=await route.fetch(new Request('http://localhost'+route.path,{method:'POST',
    headers:{'Content-Type':'application/json','X-DSH-Forensics':'1','Sec-Fetch-Site':site},body:JSON.stringify(data)}))
  assert.match(response.headers.get('cache-control'),/no-store/)
  return {status:response.status,...await response.json()}
}

test('product catalog is authenticated, independent of any case and contains concrete operations only',async()=>{
  let called=false
  const {route}=makeCenterRoute(ctx,{call(){called=true}},()=>{called=true})
  assert.equal(route.path,CENTER_PATH)
  assert.equal((await post(route,{action:'catalog'},'cross-site')).status,403)
  assert.equal((await post(route,{action:'catalog',path:'other'})).status,400)
  const {products,status}=await post(route,{action:'catalog'})
  assert.equal(called,false)
  assert.equal(status,200)
  assert.equal(products.length,new Set(products.map(x=>x.id)).size)
  assert.doesNotMatch(JSON.stringify(products),/dfir_|SKILL\.md|[\\\/]Users[\\\/]|"path":|"skills":/)
  assert.deepEqual([...new Set(products.flatMap(row=>row.categories))].sort(),Object.keys(categories).sort())
  for(const p of products){
    assert(p.name&&p.description&&p.actions.length&&p.categories.length)
    assert.equal(p.actions.length,new Set(p.actions.map(x=>x.id)).size)
    for(const op of p.actions)assert(op.id&&op.title)
  }
  const counts={}
  for(const p of products){
    const id=p.backend??p.id
    if(['honglian.cli','lovelycarve.cli'].includes(id)||id.endsWith('.mcp'))counts[id]=(counts[id]||0)+p.actions.length
  }
  assert.deepEqual(counts,{'myos.mcp':8,'honglian.cli':12,'lovelycarve.cli':23,'lovelyspark.mcp':11,'lovelymem.mcp':11})
})
test('LovelyMem v3 reports a checked version or a clear mismatch without disclosing process details',()=>{
  const id='lovelymem.mcp'
  const row=extra=>productStates({executables:{},virtual:{},backends:[
    {id,path:'private',state:'schema_verified',serviceVersion:'3.3.1',...extra}
  ]}).find(p=>p.id===id)
  assert.deepEqual(row({}),{id,state:'schema_verified',version:'3.3.1'})
  assert.deepEqual(row({state:'unavailable',reason:'lovelymem_mismatch'}),{id,state:'lovelymem_mismatch'})
  assert.deepEqual(row({state:'unavailable',reason:'service_offline'}),{id,state:'service_offline'})
  assert(!JSON.stringify(row({serviceVersion:'3.4.1\nprivate'})).includes('private'))
})

test('probe distinguishes individual products and does not turn a located executable into a verified service',async()=>{
  const snapshot={backends:[
    {id:'honglian.cli',components:['ges','thunder'],state:'located',thunderState:'service_offline'},
    {id:'myos.mcp',dbus:'unavailable',state:'schema_verified'}],
    executables:{archive:{state:'located',path:'omitted'}},virtual:{cli:true,masterRunning:false,vmrun:false}}
  const rows=productStates(snapshot)
  const state=id=>rows.find(x=>x.id===id)?.state
  assert.equal(state('ges.cli'),'located')
  assert.equal(state('sqlite.cli'),'missing')
  assert.equal(state('thunder.cli'),'service_offline')
  assert.equal(state('myos.mcp'),'service_offline')
  assert.equal(state('vmware.control'),'missing')
  assert.equal(state('bootmagix.cli'),'service_offline')
  assert.equal(state('archive'),'located')
  assert.equal(state('vol'),'unknown')
  assert(!JSON.stringify(rows).includes('omitted'))
  for(const thunderPort of [1,90000,'localhost:9112',0.5])
    await assert.rejects(thunderHealth({settings:{vendors:{thunderPort}}},{}),/port/)
})

const python=diskPaths().python
const native={skip:!existsSync(python)&&!process.env.DFIR_TEST_NATIVE}
const unpack=(route,bytes)=>post(route,{action:'unpack',archive:bytes.toString('base64')})
async function library(t){
  const root=await mkdtemp(join(tmpdir(),'dsh-skill-bundle-'))
  t.after(()=>rm(root,{recursive:true,force:true,maxRetries:3}))
  const route=makeSkillsRoute(ctx,{listSkills,loadSkill},root)
  assert.equal(route.path,SKILLS_PATH)
  return {root,route}
}
function bundle(program){
  return execFileSync(python,['-I','-B','-S','-c',[
    'import sys,io,zipfile,warnings','warnings.filterwarnings("ignore",category=UserWarning)',
    'raw=io.BytesIO()','z=zipfile.ZipFile(raw,"w",zipfile.ZIP_DEFLATED)',program,
    'z.close()','sys.stdout.buffer.write(raw.getvalue())'
  ].join('\n')],{windowsHide:true,timeout:10000,maxBuffer:9*1024**2})
}

test('ZIP preview handles folders, deflate, non-ASCII, BOM, and exported names without writing or activating',native,async t=>{
  const {route,root}=await library(t)
  const bytes=bundle([
    'z.writestr("训练/",b"")','z.writestr("训练/SKILL.md","\\ufeff# 注册表\\n第一条")',
    'z.writestr("more/demo.SKILL.md","second")','z.writestr("setup.py","raise Exception()")',
    'z.writestr("readme.md","third")','z.writestr("__MACOSX/SKILL.md","skip")',
    'z.writestr(".cache/SKILL.md","skip")','z.writestr("Node_Modules/SKILL.md","skip")'
  ].join('\n'))
  const result=await unpack(route,bytes)
  assert.equal(result.status,200,JSON.stringify(result))
  assert.equal(result.skipped,5)
  assert.deepEqual(result.files,[{path:'训练/SKILL.md',text:'# 注册表\n第一条'},{path:'more/demo.SKILL.md',text:'second'}])
  assert.equal((await post(route,{action:'list'})).skills.length,listSkills().length)
  assert.deepEqual(await readdir(root),[])
  assert.equal((await unpack(route,zip('abc/SKILL.md','text'))).files[0].text,'text')
  assert.equal((await unpack(route,zip('other.txt','x'.repeat(500000)))).skipped,1)
})
test('ZIP preview rejects unsafe paths, malformed data, links, duplicate names, encryption and CRC mismatches',native,async t=>{
  const {route,root}=await library(t)
  for(const name of ['../SKILL.md','A/../SKILL.md','d:/SKILL.md','//a/SKILL.md','file\\SKILL.md','bad./SKILL.md',
    'x\u0000y/SKILL.md','NUL/SKILL.md','a//SKILL.md','q\u202e/SKILL.md','a/SKILL.md:ads']){
    const r=await unpack(route,zip(name,'x'))
    assert.equal(r.error,'ARCHIVE_INVALID',name)
  }
  const crc=zip('SKILL.md','text')
  crc[38]^=1
  const encrypted=zip('SKILL.md','text')
  encrypted[6]=encrypted[crc.indexOf(Buffer.from('504b0102','hex'))+8]=1
  for(const bytes of [crc,encrypted,Buffer.from('not a zip'),zip('SKILL.md',Buffer.from([0xff])),
    bundle('a=zipfile.ZipInfo("SKILL.md");a.create_system=3;a.external_attr=0o120777<<16;z.writestr(a,"target")'),
    bundle('z.writestr("a/SKILL.md","a");z.writestr("A/skill.md","b")')]){
    assert.equal((await unpack(route,bytes)).error,'ARCHIVE_INVALID')
  }
  assert.deepEqual(await readdir(root),[])
})
test('ZIP preview enforces separate byte, count, and format limits',native,async t=>{
  const {route,root}=await library(t)
  for(const bytes of [bundle('z.writestr("SKILL.md","a"*81921)'),
    bundle('for i in range(257):z.writestr(str(i)+"/SKILL.md","a")'),
    bundle('for i in range(52):z.writestr(str(i)+"/SKILL.md","a"*81920)'),
    bundle('for i in range(8193):z.writestr(str(i)+".txt","x")')])
    assert.equal((await unpack(route,bytes)).error,'ARCHIVE_INVALID')
  assert.equal((await unpack(route,Buffer.alloc(8*1024*1024+1))).error,'ARCHIVE_INVALID')
  assert.equal((await post(route,{action:'unpack',archive:'abc_'})).error,'ARCHIVE_INVALID')
  assert.equal((await post(route,{action:'unpack',path:'SKILL.md'})).status,400)
  assert.equal((await post(route,{action:'unpack',archive:'a'},'cross-site')).status,403)
  assert.equal((await post(route,{action:'list',archive:'a'.repeat(430000)})).status,413)
  assert.deepEqual(await readdir(root),[])
  await writeFile(join(root,'settings.json'),JSON.stringify({disk:{python:'bad'}}))
  assert.equal((await unpack(route,zip('SKILL.md','ok'))).error,'IMPORT_PYTHON')
})

test('APPAnalysis needs a pinned local APK and unambiguous result identity',async t=>{
  const {root}=await library(t),file=join(root,'demo.apk')
  await writeFile(file,Buffer.from('demo'))
  const source={index:0,sha256:'1'.repeat(64),cid:7,aid:3,size:4}
  const ctx={caseId:'test',evidencePaths:[file],evidenceHashes:[source.sha256]}
  await assert.rejects(readThunder(ctx,{},'thunder.detail'),/bind/)
  await assert.rejects(readThunder(ctx,{},'thunder.other'),/unsupported/)
  const common={cid:7,aid:3,evidence_type:'APK'}
  const usable={support:{supported:true}}
  const detail={...common,detail:{...usable,file_hash:{sha256:source.sha256},basic:{
    app_name:'Lab',package_name:'org.example.test',app_version:'1.2',size_bytes:4,analysis:'success',other:'omit'}}}
  assert.deepEqual(staticFields('detail',detail,source),{appName:'Lab',versionName:'1.2',packageName:'org.example.test'})
  for(const patch of [{cid:8},{aid:4},{size:7},{sha256:'2'.repeat(64)}])
    assert.throws(()=>staticFields('detail',detail,{...source,...patch}),/scope/)
  const extended={...common,third_party:{...usable,sdks:null,clues:null}}
  const incomplete=staticFields('third-party',extended,source)
  assert(!incomplete.complete&&incomplete.sdks===null&&incomplete.clues===null)
  assert.throws(()=>staticFields('third-party',{...common,third_party:{...usable}},source),/invalid/)
  extended.third_party.sdks=[]
  extended.third_party.clues=[]
  assert.equal(staticFields('third-party',extended,source).complete,true)
  const permissions={...common,permissions:{...usable,counts:{normal:2,danger:0,signature:0,other:0},
    items:[{name:'read.demo',level:'N',hidden:'ignore'}]}}
  assert.throws(()=>staticFields('permissions',permissions,source),/incomplete/)
  permissions.permissions.counts.normal=1
  assert.deepEqual(staticFields('permissions',permissions,source),{count:1,permissions:[{name:'read.demo',level:'N'}]})
})

test('APK fields require independent matching values, not just the same quantity',()=>{
  const task={name:'app',args:{metadata:true}}
  const ev={path:'sample.apk'}
  const value={stdout:JSON.stringify({program:'zipfile + aapt',packageName:'org.example.app',versionName:'1.2',versionCode:'23',
    permissionCount:2,permissionNames:['feature.a','feature.b']})}
  const find=text=>chooseCandidates([{id:'1',text}],ev,[{task,value,artifactId:'aapt'}],1)[0]
  assert(initialActions('reverse',ev,'主应用的包名？').some(e=>e.name==='app'&&e.args.metadata))
  for(const text of ['共申请了几项危险权限','统计其中用户授予的权限数量','系统权限有多少','应用的包名和版本','APK 的第三方 SDK 版本'])
    assert.equal(find(text),undefined,text)
  assert.equal(find('内部版本号是什么？').appField,undefined)
  const field=find('应用的包名是什么？')
  compareApp(field,{packageName:'org.example.app'},'thunder')
  assert.equal(field.check,'app')
  assert.equal(field.references.length,2)
  const version=find('应用版本是什么？')
  compareApp(version,{versionName:'1.3'},'thunder')
  assert(version.conflict&&!version.check)
  const total=()=>find('这个 APK 申请了多少项权限？')
  const hit=total(),mismatch=total()
  compareApp(hit,{permissions:[{name:'feature.b'},{name:'feature.a'}],count:2},'thunder')
  assert.equal(hit.check,'permissions')
  assert.equal(hit.references.length,2)
  compareApp(mismatch,{permissions:[{name:'feature.c'},{name:'feature.a'}],count:2},'thunder')
  assert(mismatch.conflict&&!mismatch.check)
})
