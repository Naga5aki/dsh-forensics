import * as fs from 'node:fs/promises'
import {resolve,join,relative,isAbsolute,parse,dirname,basename} from 'node:path'
import {randomUUID,createHash} from 'node:crypto'
import {homedir} from 'node:os'
import * as store from './case-store.js'

import {fileIdentity} from './vm/guard.js'
// An explicit operator choice on the current task only. Never accepted from model arguments.
export const noWholeHash=Symbol('operator-requested identity check')
export const dataRoot=join(homedir(),'.dsh-forensics')
// Created by the host picker, never by a serialized tool argument.
export const pickedFiles=Symbol('operator-selected regular files')
export function allowSingles(settings,entries) {
  return entries?.length ? {...settings,evidenceFiles:[...(settings.evidenceFiles||[]),...entries]} : settings
}
export const now=()=>new Date().toISOString()
export const digest=x=>createHash('sha256').update(x).digest('hex')
export const json=x=>JSON.stringify(x,(_,v)=>typeof v==='bigint'?String(v):v)
export function requireText(x,label='参数',max=65536) {
  if(typeof x!=='string'||!x.trim()||x.length>max||x.includes('\0')) throw Error(label+' 无效')
  return x
}
export const within=(root,p)=>{const r=relative(root,p);return !isAbsolute(r)&&r!=='..'&&!r.startsWith('..\\')&&!r.startsWith('../')}
export async function readJson(path,fallback) {
  try{return JSON.parse(await fs.readFile(path,'utf8'))}catch(e){if(e.code==='ENOENT'&&fallback!==undefined)return fallback;throw e}
}
export function safeName(s) {
  requireText(s,'文件名',180)
  if(!/^[\p{L}\p{N}_-][\p{L}\p{N}_. -]*$/u.test(s)||/[ .]$/.test(s)||/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(s)) throw Error('非法文件名')
  return s
}
export function safeId(id) {
  if(!/^[a-f0-9-]{36}$/.test(String(id)))throw Error('ID 无效')
  return id
}
export async function inside(base,part) {
  const p=join(base,part)
  if(!within(base,p)||!within(await fs.realpath(base),await fs.realpath(p)))throw Error('拒绝越界路径')
  if((await fs.lstat(p)).isSymbolicLink())throw Error('拒绝链接')
  return p
}
export async function resolveInput(path,scope,settings,root) {
  requireText(path,'检材路径',4096)
  if(/^[\\/]{2}|(?:^|[\\/])\.\.(?:[\\/]|$)|:(?![\\/])/.test(path))throw Error('拒绝网络路径、数据流或父目录')
  const absolute=resolve(scope.workspace,path)
  const p=await fs.realpath(absolute)
  const allowed=[scope.workspace,...(settings.evidenceRoots||[])]
  if(within(root,p)||within(p,root)||reserved(p)||reserved(absolute)||relative(p,absolute)!=='')throw Error('拒绝链接、案件存储、配置或凭据目录')
  // Grant access to one operator-selected file, never its parent or siblings.
  for(const file of Array.isArray(settings.evidenceFiles)?settings.evidenceFiles:[]) {
    if(typeof file!=='string'||!isAbsolute(file)||relative(file,absolute)!==''||reserved(file))continue
    const st=await fs.lstat(file)
    if(st.isFile()&&st.nlink===1&&relative(await fs.realpath(file),p)==='')return p
  }
  for(const base of allowed) {
    if(!isAbsolute(base)||parse(base).root===resolve(base)||resolve(base)===homedir())continue
    if(!within(resolve(base),absolute))continue
    const canonical=await fs.realpath(base)
    if(within(canonical,p))return p
  }
  throw Error('检材须在本会话项目或 settings.json 中的 evidenceFiles 或 evidenceRoots 内')
}
const reserved=p=>/(^|[\\/])(\.dsh(-forensics)?|\.codex|\.ssh|\.aws|\.git|\.env(\.[^\\/]*)?)([\\/]|$)/i.test(p)
export async function identity(path,scope,settings,root) {
  const p=await resolveInput(path,scope,settings,root)
  const st=await fs.stat(p)
  if(!st.isDirectory()&&(!st.isFile()||st.nlink!==1))throw Error('检材必须是普通文件或目录，拒绝多重链接')
  return {path:p,dir:st.isDirectory(),mtimeMs:st.mtimeMs,size:st.size,ino:st.ino,dev:st.dev}
}
export async function stamp(path,scope,settings,root) {
  const main=await identity(path,scope,settings,root)
  const sidecars=[]
  if(!main.dir&&/\.(sqlite3?|db|db3)$/i.test(main.path))for(const suffix of ['-wal','-shm','-journal']) {
    try{const side=await identity(main.path+suffix,scope,settings,root)
      if(side.path!==main.path+suffix||side.dir)throw Error('数据库附属文件路径异常')
      sidecars.push(side)
    }catch(e){if(e.code!=='ENOENT')throw e}
  }
  return {main,sidecars}
}
export async function validateEvidence(c,scope,settings,root,full=false) {
  // The exact list is part of the evidence digest in this case's session binding.
  const selected=c.evidence.filter(e=>e.operatorSelected===true&&!e.stamp.main.dir).map(e=>e.path)
  settings=allowSingles(settings,selected)
  for(const ev of c.evidence) {
    if(json(await stamp(ev.path,scope,settings,root))!==json(ev.stamp))throw Error('检材发生变化，请重新开案 '+ev.id)
    if(ev.hashMode==='identity'){
      const pin=settings.vm?.protectedSources?.find(x=>typeof x.file==='string'&&relative(x.file,ev.path)==='')
      if(c.caseType!=='computer'||c.evidence.length!==1||ev.sha256!==null||!pin?.binding?.id||
         pin.fileIdentity!==ev.fileIdentity||ev.fileIdentity!==await fileIdentity(ev.path))throw Error('SOURCE_CHANGED')
    }
    if(full&&ev.sha256&&await store.hashFile(ev.path,scope.signal)!==ev.sha256)throw Error('原件哈希变化 '+ev.id)
    if(full)for(const s of ev.companions||[])if(await store.hashFile(s.path,scope.signal)!==s.sha256)throw Error('附属文件变化')
  }
}
export async function inputFile(c,args) {
  const ev=c.evidence.find(e=>e.id===args.evidenceId)
  if(!ev)throw Error('指定本案 evidenceId，例如 ev-1')
  if(!ev.stamp.main.dir) {
    if(args.relativePath)throw Error('只在目录检材下指定相对路径')
    return ev
  }
  const sub=requireText(args.relativePath,'目录内相对路径',2000)
  if(isAbsolute(sub)||sub.includes(':')||sub.split(/[\\/]/).includes('..'))throw Error('子路径越界')
  const path=await inside(ev.path,sub),st=await fs.stat(path)
  if(!st.isFile()||st.nlink!==1||reserved(path)||relative(path,await fs.realpath(path))!=='')throw Error('请选择目录内的普通文件，拒绝链接和敏感配置')
  return {id:ev.id,path,sha256:await store.hashFile(path,args.signal),size:st.size,kind:store.inferKind(path),child:true}
}
export function questions(rows) {
  if(!Array.isArray(rows)||rows.length>5000)throw Error('题单须为数组，最多5000题')
  const ids=new Set()
  return rows.map(q=>{
    const id=requireText(q.id,'题号',80).trim(),text=requireText(q.text,'题目',16000)
    if(ids.has(id)||/^Q?0+$/i.test(id))throw Error('重复或无效题号 '+id)
    ids.add(id);return {id,text}
  })
}
export async function artifact(c,meta,content,filename='result.json') {
  requireText(filename,'文件名',120)
  const id=randomUUID(),dir=await inside(c.caseDir,'artifacts')
  const name=id+'-'+safeName(filename)
  const path=join(dir,name)
  await fs.writeFile(path,content,{flag:'wx'})
  const info={...meta,id,name,sha256:digest(content),bytes:Buffer.byteLength(content),at:now(),caseId:c.caseId}
  await fs.writeFile(join(dir,id+'.json'),json(info),{flag:'wx'})
  return {artifactId:id,path,sha256:info.sha256}
}
export async function getArtifact(c,id) {
  const dir=await inside(c.caseDir,'artifacts')
  const meta=await readJson(await inside(dir,safeId(id)+'.json'))
  if(meta.caseId!==c.caseId||meta.id!==id||!meta.name.startsWith(id+'-'))throw Error('产物归属错误')
  const path=await inside(dir,safeName(meta.name))
  const bytes=await fs.readFile(path)
  if(digest(bytes)!==meta.sha256)throw Error('产物哈希变化')
  return {meta,path,bytes}
}
export function binding(root,s) {
  const id=requireText(s.sessionId,'宿主会话',512)
  if(!isAbsolute(s.workspace))throw Error('缺少可信工作区')
  return join(root,'bindings',digest(id)+'.json')
}
export async function boundCase(root,scope) {
  const b=await readJson(binding(root,scope),null)
  if(!b||b.workspace!==await fs.realpath(scope.workspace)||b.sessionId!==scope.sessionId)throw Object.assign(Error('当前会话或工作区未绑定案件，请先用 dfir_open 开案'),{code:'NO_CASE'})
  const dir=await inside(root,safeId(b.caseId))
  const c=await readJson(await inside(dir,'case.json'))
  if(c.caseDir!==dir||c.caseId!==b.caseId||digest(json(c.evidence))!==b.evidenceHash)throw Error('检材清单或案件归属异常')
  for (const entry of await fs.readdir(dir,{withFileTypes:true}))if(entry.isSymbolicLink()||(entry.isFile()&&(await fs.stat(join(dir,entry.name))).nlink!==1))throw Error('案件目录含链接，拒绝访问')
  return c
}
export async function openCase(root,scope,a,settings) {
  const b=binding(root,scope)
  if(!a.newCase&&await readJson(b,null))throw Error('已绑定案件。使用 dfir_scope 查看，确需另案时设置 newCase=true')
  const qs=questions(a.questions||[])
  const evidence=[], stamps=[]
  const selected=scope[pickedFiles]||new Map()
  settings=allowSingles(settings,[...selected.keys()])
  if(!Array.isArray(a.evidence)||!a.evidence.length||a.evidence.length>1024)throw Error('至少登记一项检材')
  for(const item of a.evidence) {
    const st=await stamp(item.path,scope,settings,root)
    if(selected.has(st.main.path)&&(st.main.dir||json(st.main)!==json(selected.get(st.main.path))))throw Error('选择的检材已改变，请重新选择')
    if(evidence.some(e=>e.path===st.main.path))throw Error('重复检材')
    stamps.push(st);evidence.push({path:st.main.path,kind:item.kind})
  }
  let registeredIdentity
  if(scope[noWholeHash]===true){
    if(a.type!=='computer'||evidence.length!==1||stamps[0].main.dir)throw Error('VM_ONE_SOURCE')
    const pin=settings.vm?.protectedSources?.find(x=>typeof x.file==='string'&&relative(x.file,evidence[0].path)==='')
    if(!pin?.binding?.id||!pin.fileIdentity)throw Error('VM_IDENTITY_NOT_REGISTERED')
    registeredIdentity=await fileIdentity(evidence[0].path)
    if(registeredIdentity!==pin.fileIdentity)throw Error('SOURCE_CHANGED')
  }
  const dir=join(root,randomUUID())
  await fs.mkdir(dirname(b),{recursive:true})
  await fs.mkdir(dir)
  const c=await store.createCase({baseDir:scope.workspace,caseDir:dir,caseName:requireText(a.caseName,'案件名',150),evidence,questions:qs,timezone:a.timezone,signal:scope.signal,onBytes:scope.onBytes,registeredIdentity})
  if(a.type)c.caseType=a.type
  for(const [i,ev] of c.evidence.entries()) {
    ev.stamp=stamps[i];ev.companions=[]
    if(selected.has(ev.path))ev.operatorSelected=true
    for(const side of ev.stamp.sidecars)ev.companions.push({path:side.path,sha256:await store.hashFile(side.path,scope.signal)})
  }
  await validateEvidence(c,scope,settings,root)
  await store.writeJson(join(dir,'case.json'),c)
  await store.writeJson(b,{sessionId:scope.sessionId,workspace:await fs.realpath(scope.workspace),caseId:c.caseId,evidenceHash:digest(json(c.evidence))})
  return c
}
