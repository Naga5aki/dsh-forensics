/**
 * dsh-forensics — POST /api/dsh-forensics/skills
 * Same-origin authenticated DSH connection, Content-Type application/json,
 * X-DSH-Forensics: 1. No session or open case required.
 * {action:'unpack',archive:base64} => {files:[{path,text}],skipped} preview only, ZIP <= 8 MiB.
 * {action:'list'} => {skills:[{id,title,description,category,source:'builtin'|'user',enabled,revision?}]}
 * {action:'read',id} => {skill:{...metadata,body}}
 * {action:'save',id,title,description,category,body,revision?,enabled?} => {skill:{...metadata,body}}
 * {action:'toggle',id,enabled,revision} => {skill:{...metadata,body}}
 * {action:'delete',id,revision} => {deleted:id} (user-owned entries only)
 * Only user entries are writable. Include the last revision on updates or deletes.
 * ID [a-z0-9]+(-[a-z0-9]+)*, 1..64. User entry defaults enabled.
 * category: computer | mobile | linux-server | memory | pcap | reverse | auto.
 * title 1..80 characters, description 1..400, body plain Markdown 1..65536 UTF-8 bytes.
 * Read SKILL.md or *.SKILL.md via a file, folder or ZIP. Only explicit saves are persisted.
 * The backend accepts no file paths or URLs. Errors => {error,message}; 409 stale revision.
 */
export const SKILLS_PATH='/api/dsh-forensics/skills'

import {createRequire} from 'node:module'
import {lstatSync,mkdirSync,realpathSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {randomUUID} from 'node:crypto'
import {unpackSkills} from './center-import.js'
import {dataRoot,readJson} from './boundary.js'
import {readPost,reply} from './http.js'
import {categories} from './route.js'

const require=createRequire(import.meta.url)
const fields={
  unpack:['archive'],list:[],read:['id'],save:['id','title','description','body','category','revision','enabled'],
  toggle:['id','enabled','revision'],delete:['id','revision']
}
const messages={
  BAD_INPUT:'请检查技能内容、分类和字段长度。',
  BAD_ID:'标识限 1–64 位小写字母和数字，单个连字符可以分隔各段。',
  DENIED:'请在本机已登录的 dsh-forensics 页面操作。',
  BUILTIN:'内置技能仅供查阅。如需修改，请使用新标识另存一份。',
  NOT_FOUND:'未找到该技能，请刷新列表。',
  CONFLICT:'技能已更新、已移除或标识重复。请刷新后重新核对。',
  LIMIT:'已达到 256 个个人技能上限。',
  ARCHIVE_INVALID:'ZIP 读取失败。请使用 UTF-8 的 SKILL.md，检查路径、重名、加密与大小限制。',
  IMPORT_PYTHON:'ZIP 预览需要本地 Python，请检查 disk.python，或直接选择技能文件夹。',
  BUSY:'正在预览另一个压缩包，请稍后重试。',
  STORAGE:'无法读取或更新个人技能库。请检查本机目录和文件权限。'
}
const bad=(error,status=400)=>reply({error,message:messages[error]},status)
const validId=x=>typeof x==='string'&&x.length<=64&&/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(x)
const validRevision=x=>typeof x==='string'&&/^[a-f0-9-]{36}$/.test(x)
function validText(s,max,multiline=false) {
  return typeof s==='string'&&s.trim().length>0&&s.isWellFormed()&&
    !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(s)&&
    (multiline?Buffer.byteLength(s)<=max:s.length<=max&&!/[\r\n\t\u2028\u2029]/.test(s))
}
function validCard(r,requireBody=true) {
  return typeof r.category==='string'&&Object.hasOwn(categories,r.category)&&validId(r.id)&&
    validText(r.title,80)&&validText(r.description,400)&&(!requireBody||validText(r.body,65536,true))
}
const listeners=new Map()
export function watchUserSkills(root,control) {
  if(!control?.signal||typeof control.invalidate!=='function')return
  const set=listeners.get(root)??new Set()
  listeners.set(root,set)
  set.add(control)
  control.signal.addEventListener('abort',()=>{
    set.delete(control)
    if(!set.size)listeners.delete(root)
  },{once:true})
}

// One small local catalog. No file names from requests, script hooks, network or
// background watcher. The transaction and revision check cover concurrent windows.
function transact(root,write,run) {
  const dir=resolve(root), file=join(dir,'user-skills.sqlite')
  if(write)mkdirSync(dir,{recursive:true,mode:0o700})
  const folder=lstatSync(dir,{throwIfNoEntry:false})
  if(!folder)return
  if(!folder.isDirectory()||folder.isSymbolicLink()||realpathSync(dir)!==dir)throw Error('unsafe directory')
  for(const suffix of ['','-journal','-wal','-shm']){
    const f=file+suffix, s=lstatSync(f,{throwIfNoEntry:false})
    if(s&&(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||s.size>48*1024*1024||realpathSync(f)!==f))
      throw Error('unsafe file')
    if(!s&&!suffix&&!write)return
  }
  const {DatabaseSync}=require('node:sqlite')
  const db=new DatabaseSync(file,{readOnly:!write,allowExtension:false,enableDoubleQuotedStringLiterals:false})
  try{
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=1400; PRAGMA temp_store=MEMORY')
    if(write)db.exec('BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS skills ('+
      'id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,category TEXT NOT NULL,'+
      'body TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision TEXT NOT NULL) STRICT')
    const result=run(db)
    if(write)db.exec('COMMIT')
    return result
  }finally{db.close()}
}
function card(row) {
  if(!row||!validCard(row,row.body!==undefined)||!validRevision(row.revision)||![0,1].includes(row.enabled))throw Error('invalid skill data')
  return {id:row.id,title:row.title,description:row.description,category:row.category,source:'user',
    enabled:!!row.enabled,revision:row.revision,...(row.body===undefined?{}:{body:row.body})}
}
const one=(db,id)=>db.prepare('SELECT * FROM skills WHERE id=?').get(id)
export function userSkills(root=dataRoot,all=false,includeBodies=false) {
  return transact(root,false,db=>{
    const columns=includeBodies?'*':'id,title,description,category,enabled,revision'
    const rows=db.prepare('SELECT '+columns+' FROM skills'+(all?'':' WHERE enabled=1')+' ORDER BY id LIMIT 257').all()
    if(rows.length>256)throw Error('invalid skill data')
    return rows.map(card)
  })??[]
}
export function userSkill(root,id,all=false) {
  if(!validId(id))return
  return transact(root,false,db=>{
    const row=one(db,id)
    if(row&&(all||row.enabled))return card(row)
  })
}
function edit(root,b) {
  const result=transact(root,true,db=>{
    const before=one(db,b.id)
    if(before?b.revision!==before.revision:b.revision!=null)return bad('CONFLICT',409)
    if(!before&&b.action!=='save')return bad('NOT_FOUND',404)
    if(b.action==='delete'){
      db.prepare('DELETE FROM skills WHERE id=?').run(b.id)
      return {deleted:b.id}
    }
    const next=randomUUID()
    if(b.action==='toggle'){
      db.prepare('UPDATE skills SET enabled=?,revision=? WHERE id=?').run(+b.enabled,next,b.id)
    }else{
      if(!before&&db.prepare('SELECT COUNT(*) AS n FROM skills').get().n>=256)return bad('LIMIT',409)
      db.prepare('INSERT OR REPLACE INTO skills(id,title,description,category,body,enabled,revision) VALUES (?,?,?,?,?,?,?)')
        .run(b.id,b.title.trim(),b.description.trim(),b.category,b.body.replace(/\r\n?/g,'\n').trim(),
          b.enabled===undefined?(before?.enabled??1):Number(b.enabled),next)
    }
    return {skill:card(one(db,b.id))}
  })
  if(result instanceof Response)return result
  for(const control of listeners.get(root)??[]){
    try{control.invalidate()}catch{/* Disposing an agent must not roll back a completed save. */}
  }
  return reply(result)
}
export function makeSkillsRoute(ctx,{listSkills,loadSkill},root=dataRoot) {
  const connection=ctx.get('connection')
  let reading=false
  const catalog=listSkills().map(row=>{
    const category=Object.keys(categories).find(key=>categories[key].skills.includes(row.id))??
      ({host:'computer',vm:'computer',disk:'linux-server',mobile:'mobile',binary:'reverse',traffic:'pcap',memory:'memory'})[row.domain]??'auto'
    return {id:row.id,title:row.title||row.id,description:row.description,
      category,source:'builtin',enabled:true,autoDiscover:!!row.autoDiscover}
  })
  const builtins=new Map(catalog.map(row=>[row.id,row]))
  return {path:SKILLS_PATH,methods:['POST'],requestBody:'buffered',async fetch(request){
    try{
      const b=await readPost(connection,request,416*1024,bad,{action:'unpack',limit:11*1024**2})
      if(b instanceof Response)return b
      if(typeof b.action!=='string'||!Object.hasOwn(fields,b.action)||
         Object.keys(b).some(k=>k!=='action'&&!fields[b.action].includes(k)))return bad('BAD_INPUT')
      if(b.action==='unpack'){
        if(reading)return bad('BUSY',409)
        reading=true
        try{
          const settings=await readJson(join(root,'settings.json'),{})
          return reply(await unpackSkills(b.archive,settings,request.signal))
        }catch(err){return err?.message==='IMPORT_PYTHON'?bad('IMPORT_PYTHON',503):bad('ARCHIVE_INVALID')}
        finally{reading=false}
      }
      if(b.action==='list'){
        const custom=userSkills(root,true)
        return reply({skills:[...custom,...catalog]})
      }
      if(!validId(b.id))return bad('BAD_ID')
      const builtin=builtins.get(b.id)
      if(b.action==='read'){
        const skill=builtin?{...builtin,body:loadSkill(b.id)}:userSkill(root,b.id,true)
        return skill?reply({skill}):bad('NOT_FOUND',404)
      }
      if(builtin)return bad('BUILTIN',403)
      if((b.action==='save'&&!validCard(b))||
         ((b.action==='toggle'||b.enabled!==undefined)&&typeof b.enabled!=='boolean')||
         ((b.action!=='save'||b.revision!=null)&&!validRevision(b.revision)))return bad('BAD_INPUT')
      return edit(root,b)
    }catch{return bad('STORAGE',503)}
  }}
}
