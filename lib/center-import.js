// Only the local operator can select files. Question files are parsed as data.
import {execFile} from 'node:child_process'
import {dirname,basename,extname,isAbsolute} from 'node:path'
import {fileURLToPath} from 'node:url'
import {readFile,realpath,lstat} from 'node:fs/promises'
import {diskPaths} from './disk.js'
import {questions,identity,allowSingles,json} from './boundary.js'
import {isolate} from './analysis.js'
const reader=fileURLToPath(new URL('./center_import.py',import.meta.url))
const maxFile=16*1024**2
const maxText=3*1024**2
const run=(file,args,input,signal,timeout=20000,maxBuffer=maxText)=>new Promise((resolve,reject)=>{
 const child=execFile(file,args,{cwd:dirname(file),windowsHide:true,shell:false,encoding:'utf8',signal,
   timeout,maxBuffer},(error,out)=>error?reject(new Error('IMPORT_READ_FAILED')):resolve(out.replace(/^\uFEFF/,'')))
 child.stdin.on('error',()=>{})
 child.stdin.end(input)
})
const picker=fileURLToPath(new URL('./center_picker.py',import.meta.url))
async function localPython(config){
 const python=diskPaths(config).python
 if(!isAbsolute(python)||/^[\\/]{2}/.test(python)||await realpath(python)!==python||!(await lstat(python)).isFile())throw Error('IMPORT_PYTHON')
 return python
}

// ZIP input is sent only on stdin to the same isolated local Python as Office import.
export async function unpackSkills(archive,config,signal){
 if(typeof archive!=='string'||!archive.length||archive.length>11184812||archive.length%4)
   throw Error('ARCHIVE_INVALID')
 const bytes=Buffer.from(archive,'base64')
 if(bytes.length>8*1024**2||bytes.toString('base64')!==archive)throw Error('ARCHIVE_INVALID')
 const python=await localPython(config).catch(()=>{throw Error('IMPORT_PYTHON')})
 const out=await run(python,['-I','-B','-S',reader,'skills'],bytes,signal,12000,10*1024**2)
 return JSON.parse(out)
}

export async function nativePick(kind,signal,config){
 if(process.platform!=='win32')throw Error('WINDOWS_REQUIRED')
 if(!['evidence','questions'].includes(kind))throw Error('SELECTION_INVALID')
 const out=await run(await localPython(config),['-I','-B',picker,kind],'',signal,180000)
 const files=JSON.parse(out)
 if(!Array.isArray(files)||files.length>(kind==='questions'?1:32))throw Error('SELECTION_LIMIT')
 return files
}
export async function picked(path,scope,config,root){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('SELECTION_INVALID')
 const st=await identity(path,scope,allowSingles(config,[path]),root)
 if(st.dir||st.path!==path)throw Error('SELECTION_INVALID')
 return st
}
function idOf(x){
 const s=String(x??'').trim()
 return /^(?:[Qq])?\d+$/.test(s)?'Q'+s.replace(/^q/i,'').padStart(2,'0'):s
}
function textRows(text){
 const lines=text.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)
 const out=[],raw=[]
 let item
 for(const line of lines){
  const t=line.replace(/^#{1,6}\s+/,'')
  const m=t.match(/^(?:检材\s*\S+\s+)?(?:原题|题号|问题|Q|第)\s*[:：]?\s*([1-9]\d*|0\d+)\s*(?:题)?(?:(?:[.、:：)）]\s*|\s+)(.*))?$/i)
    ||t.match(/^(\d{1,5})[.、:：)）]\s*(?!\d)(.+)$/)
  if(m){
   item={id:idOf(m[1]),text:(m[2]||'').trim()}
   out.push(item)
  }else if(item)item.text+=(item.text?'\n':'')+line
  else raw.push(line)
 }
 if(out.length)return out
 const simple=[]
 for(const line of raw){
  if(simple.length&&/^[A-H][.、．)）]\s*/i.test(line))simple.at(-1).text+='\n'+line
  else simple.push({id:idOf(simple.length+1),text:line})
 }
 return simple
}
function fromTable(rows){
 const src=rows.filter(r=>Array.isArray(r)&&r.some(x=>String(x).trim()))
 if(src.length===0)return []
 const hdr=src[0].map(s=>String(s).trim().toLowerCase())
 const id=hdr.findIndex(s=>/^(id|questionid|序号|编号|题号)$/.test(s))
 const txt=hdr.findIndex(s=>/^(text|question|题目|问题|题干|题目内容)$/.test(s))
 if(txt!==-1){
  const opts=hdr.map((k,i)=>({k,i})).filter(x=>/^(?:选项)?[a-h]$/.test(x.k)&&x.i!==txt)
  return src.slice(1).map((r,n)=>({id:idOf(id===-1?n+1:r[id]),
    text:[r[txt],...opts.filter(x=>r[x.i]).map(x=>x.k.slice(-1).toUpperCase()+'. '+r[x.i])].join('\n').trim()}))
 }
 if(src.every(r=>r.length>=2&&/^Q?\d+$/i.test(r[0].trim())))return src.map(r=>({id:idOf(r[0]),text:r[1].trim()}))
 return textRows(src.map(r=>r.join(' ')).join('\n'))
}
export function parseQuestions(source){
 const input=typeof source==='string'?textRows(source):source
 if(!Array.isArray(input)||!input.length||input.length>5000)throw Error('NO_QUESTIONS')
 const items=input.map((x,i)=>typeof x==='string'?{id:idOf(i+1),text:x}:{id:String(x?.id??idOf(i+1)),text:x?.text??x?.question})
 return questions(items)
}
export async function readQuestions(file,scope,config,root){
 const st=await picked(file,scope,config,root)
 if(st.size>maxFile||st.size===0)throw Error('QUESTION_SIZE')
 const ext=extname(file).slice(1).toLowerCase()
 let rows
 if(['docx','xlsx','csv','tsv'].includes(ext)){
  const python=await localPython(config)
  const table=JSON.parse(await run(python,['-I','-B',reader,ext],await readFile(file),scope.signal))
  rows=fromTable(table)
 }else if(ext==='pdf'){
  const pdf=await isolate({path:file},{action:'pdftotext'},{settings:config,signal:scope.signal})
  rows=textRows(pdf.stdout)
 }else if(['txt','json','md'].includes(ext)){
  const raw=await readFile(file)
  if(raw.length>maxText)throw Error('QUESTION_SIZE')
  let s
  try{s=new TextDecoder(raw[0]===255&&raw[1]===254?'utf-16le':'utf-8',{fatal:true}).decode(raw)}
  catch{s=new TextDecoder('gb18030',{fatal:true}).decode(raw)}
  if(ext==='json'){
   const doc=JSON.parse(s)
   rows=Array.isArray(doc)?doc:doc.questions
  }else rows=textRows(s)
 }else throw Error('QUESTION_FORMAT')
 if(json(st)!==json(await picked(file,scope,config,root)))throw Error('SELECTION_CHANGED')
 const items=parseQuestions(rows)
 if(Buffer.byteLength(json(items))>maxText)throw Error('QUESTION_SIZE')
 return {name:basename(file),questions:items}
}
