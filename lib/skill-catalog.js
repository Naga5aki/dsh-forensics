import {userSkills,userSkill,watchUserSkills} from './user-skills.js'
import {dataRoot} from './boundary.js'
import { readFileSync, realpathSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, join, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = realpathSync(fileURLToPath(new URL('../', import.meta.url)))
const entries = JSON.parse(readFileSync(join(root, 'resources/skills.lock.json'), 'utf8'))
const byId = new Map()
const valid = /^[a-z0-9-]+$/
for (const skill of entries) {
  const {id, namespace, path} = skill
  if (byId.has(id) || !valid.test(id) || !valid.test(namespace) ||
      path !== 'resources/skills/' + namespace + '/' + id + '/SKILL.md') {
    throw new Error('Invalid skill manifest')
  }
  byId.set(id, skill)
  byId.set(namespace + ':' + id, skill)
}

function locate(skill) {
  const file = join(root, skill.path)
  if (!file.startsWith(root + sep) || realpathSync(file) !== file) {
    throw new Error('Skill resource outside package or relocated')
  }
  return file
}
export function listSkills() {
  return structuredClone(entries)
}
export function loadSkill(id) {
  const skill = byId.get(id)
  if (!skill) throw new Error('Unknown skill ID')
  const bytes = readFileSync(locate(skill))
  if (createHash('sha256').update(bytes).digest('hex') !== skill.sha256) {
    throw new Error('Skill content changed: ' + skill.id)
  }
  const text = bytes.toString('utf8')
  if (!text.startsWith('---\n') || !text.includes('\n---\n')) throw new Error('Invalid skill header')
  return text.slice(text.indexOf('\n---\n') + 5).trim()
}

// Bigrams let short Chinese queries match method titles without a native tokenizer.
function terms(text) {
  const tokens = new Set()
  for (const word of String(text).slice(0, 4096).toLowerCase().match(/[a-z0-9_]+|[\u3400-\u9fff]+/g) ?? []) {
    if (/^[a-z0-9_]/.test(word)) tokens.add(word)
    else for (let i = 1; i < word.length; i++) tokens.add(word.slice(i - 1, i + 1))
  }
  return tokens
}
function rank(query, records, limit) {
  const q = String(query ?? '').trim().toLowerCase()
  const keys = terms(q)
  if (!keys.size) return []
  const matches = []
  for (const row of records) {
    const title = terms([row.id, row.title, row.description, row.domain, row.section].join(' '))
    const body = terms([row.text ?? row.body, ...(row.tools ?? []), ...(row.requiredCapabilities ?? [])].join(' '))
    let score = q === row.id ? 1000 : 0
    for (const token of keys) score += title.has(token) ? 4 : body.has(token) ? 1 : 0
    if (score) matches.push({row, score})
  }
  matches.sort((a,b) => b.score - a.score || a.row.id.localeCompare(b.row.id))
  return matches.slice(0, Number.isSafeInteger(limit) ? Math.max(0,Math.min(limit,129)) : 10)
}
export function searchSkills(query, limit = 10, extra = []) {
  const records=[...extra,...entries]
  const n=Number.isSafeInteger(limit)?Math.max(0,Math.min(limit,129)):10
  const rows=String(query??'').trim()
    ?rank(query,records,n).map(({row})=>row):records.slice(0,n)
  return structuredClone(rows.map(({body,...row})=>row))
}
export function skillResult({id,query,limit},root=dataRoot) {
  if(id){
    if(byId.has(id))return {id,content:loadSkill(id)}
    const custom=userSkill(root,id)
    if(!custom)throw Error('Unknown skill ID or disabled skill')
    return {id:custom.id,source:'user',category:custom.category,title:custom.title,
      revision:custom.revision,content:custom.body}
  }
  const extra=userSkills(root,false,!!query)
  return {items:searchSkills(query||'',limit,extra),total:entries.length+extra.length}
}
export function enabledPersonalSkills(root=dataRoot) {
  // A broken personal database must not disable the built-in evidence readers.
  try{return userSkills(root)}catch{return []}
}

let methods
export function searchKb(query, {topK = 3, artifact, kind} = {}) {
  methods ??= JSON.parse(readFileSync(join(root, 'kb/index.json'), 'utf8')).chunks
  const subset = methods.filter(row =>
    (!artifact || row.artifacts.includes(artifact)) && (kind !== 'tool' || row.tools.length))
  const hits = kind === 'writeup' ? [] : rank(query, subset, Math.min(topK, 10))
  const items = hits.map(({row,score}) => ({
    id:row.id, title:row.title, summary:row.text, file:row.file, source:row.file,
    event:row.event, section:row.section, artifact:row.artifacts.join(','), tools:[...row.tools], score
  }))
  return {available:true, total:subset.length, items, note:'本地方法索引，仅用于定位。答案需引用本案证据。'}
}

function candidate(entry) {
  const file = locate(entry)
  return {
    name:entry.id, description:entry.description,
    provider:'forensics', source:'bundled', rank:entry.tier === 'core' ? 10 : 0,
    invocation:{modelInvocable:true, userInvocable:true},
    resourceBase:{kind:'directory', path:dirname(file)}, locator:pathToFileURL(file)
  }
}
function personal(entry) {
  return {
    name:entry.id,description:entry.title+' · '+entry.description,provider:'forensics',
    source:'user',rank:-1,invocation:{modelInvocable:true,userInvocable:true},
    resourceBase:{kind:'opaque',description:'Local Markdown only. No linked resources or scripts.'},
    locator:entry.revision
  }
}
export function registerSkillProvider(ctx,root=dataRoot) {
  return ctx.skills.registerProvider(control=>{
    watchUserSkills(root,control)
    return {
      name:'forensics',
      list:async()=>[
        ...entries.filter(entry=>entry.autoDiscover).map(candidate),
        ...enabledPersonalSkills(root).filter(x=>!byId.has(x.id)).map(personal)
      ],
      async get(item) {
        const entry=byId.get(item?.name)
        if(entry?.autoDiscover)return {...candidate(entry),content:loadSkill(entry.id)}
        if(!entry){
          const custom=userSkill(root,item?.name)
          if(custom&&item?.locator===custom.revision)return {...personal(custom),content:custom.body}
        }
        throw new Error('Unknown skill for this provider')
      }
    }
  })
}
