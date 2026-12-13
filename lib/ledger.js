import {join} from 'node:path'
import {randomUUID} from 'node:crypto'
import * as db from './case-store.js'
import {getArtifact,artifact,requireText,json,inputFile} from './boundary.js'
import {mergeTimeline,renderTimeline} from './timeline.js'

export async function tasks(c) {
 const rows=await db.readJsonl(join(c.caseDir,'jobs.jsonl'))
 return [...new Map(rows.map(row=>[row.jobId,row])).values()].reverse()
}
async function confirm(c,reference,full) {
 const {artifactId,quote}=reference
 const {bytes,meta}=await getArtifact(c,artifactId)
 if(!meta.evidence)throw Error('该产物不能作为原始证据引用')
 const data=JSON.parse(bytes.toString())
 if(full&&data.source?.relativePath){
   const file=await inputFile(c,data.source)
   if(!data.source.sha256||file.sha256!==data.source.sha256)throw Error('目录检材中的引用文件发生变化')
 }
 const contains=x=>x!=null&&(typeof x==='object'?Object.values(x).some(contains):String(x).includes(quote))
 requireText(quote,'证据原文',2000)
 // SQL, user-supplied parameters, and local paths cannot establish a fact.
 const body=meta.tool==='search'?data.matches.map(m=>m.excerpt):
     meta.tool==='sqlite'?data.rows:['guest','vm','emulate'].includes(meta.tool)?data.output:
     meta.tool==='mount'&&data.tool==='disk_probe'?data.data:
     meta.tool==='memory'&&data.processCount!=null?[data.stdout,data.processCount]:
     meta.tool==='app'&&data.components?data.components:
     meta.tool==='mcp'&&data.tool==='thunder.third-party'&&!data.result?.complete?data.result?.components:
     meta.tool==='mcp'&&data.tool==='query_phone_forensics_results_overview'&&data.result?.statistics?.statisticsFile==='missing'?data.result.statistics.counts:
     meta.tool==='mcp'&&data.tool==='query_starmem_report'&&data.result?.reportedFields?data.result.reportedFields:
     meta.tool==='mcp'&&data.tool==='query_starmem_report'&&data.result?.plugin==='linux.ir'&&data.result?.provenance?.guardVerified?
       {rows:data.result.page?.rows?.map(r=>r.data),count:data.result.processListComplete?data.result.page?.total:null}:
     meta.tool==='mcp'?(data.backend==='lovelycarve.cli'?data.result?.result:data.result):
     data.windows??data.text??data.stdout??data.sha256
 if(!contains(body))throw Error('证据产物没有这段原文')
 return {artifactId,quote,sha256:meta.sha256,origin:meta.origin,derived:meta.tool==='sqlite'&&!!data.sql}
}
export async function record(c,a,verify=false) {
 const questionId=requireText(a.questionId,'题号',80)
 if(!c.questions.some(x=>x.id===questionId))throw Error('未登记该题号')
 const latest=(await db.readAnswers(c.caseDir)).get(questionId)
 if(!verify) {
   const status=a.status||'candidate'
   if(!['candidate','blocked','conflict'].includes(status))throw Error('状态须为 candidate / blocked / conflict')
   const refs=a.references||[]
   if(!Array.isArray(refs)||refs.length>32||(!refs.length&&status==='candidate'))throw Error('候选答案需引用本案工具产物')
   const references=[]
   for(const ref of refs)references.push(await confirm(c,ref,true))
   const row={questionId,status,basis:requireText(a.basis,'依据或阻塞原因'),references,revision:randomUUID(),
      answer:status==='candidate'?requireText(a.answer,'答案',4096):a.answer||''}
   await db.appendAnswer(c.caseDir,row)
   return row
 }
 if(!latest)throw Error('先登记候选答案')
 const {verdict,method,quote}=a
 requireText(method,'复核方法',2000)
 if(!['verified','conflict','insufficient'].includes(verdict))throw Error('复核结论无效')
 if(verdict==='verified') {
   if(latest.status!=='candidate'||!latest.references.some(r=>!r.derived&&r.quote===quote&&quote.includes(latest.answer)))throw Error('需提供包含答案的独立原文，SQL 派生结果须另找原文佐证')
   for(const r of latest.references)if((await confirm(c,r,true)).sha256!==r.sha256)throw Error('证据摘要发生变化')
 }
 const row={questionId,verdict,method,quote,answerHash:db.answerHash(latest)}
 await db.appendVerification(c.caseDir,row)
 return row
}
export async function dashboard(c,{verify=false}={}) {
 const [answers,checks]=await Promise.all([db.readAnswers(c.caseDir),db.readLatestVerifications(c.caseDir)])
 const rows=[]
 for(const q of c.questions){
   const a=answers.get(q.id),v=checks.get(q.id)
   const current=a&&v&&db.answerHash(a)===v.answerHash
   let status=current?v.verdict:a?.status||'pending'
   if(status==='verified'&&verify){
     try{for(const r of a.references)if((await confirm(c,r,true)).sha256!==r.sha256)throw Error('digest')}
     catch{status='invalid_evidence'}
   }
   rows.push({...q,...a,status,method:current?v.method:undefined})
 }
 return {caseId:c.caseId,caseName:c.caseName,timezone:c.timezone,total:rows.length,answered:rows.filter(r=>r.answer).length,verified:rows.filter(r=>r.status==='verified').length,rows}
}
const escapeMd=s=>String(s||'').replace(/([\\*`#_<>|[\]()!])/g,'\\$1').replace(/[\r\n]+/g,' ')
export async function report(c,type) {
 const d=await dashboard(c,{verify:true})
 if(type==='submission') {
   const ready=d.rows.filter(r=>r.status==='verified').map(r=>({id:r.id,answer:r.answer}))
   return {exported:ready.length,excluded:d.total-ready.length,localOnly:true,...await artifact(c,{tool:type},json(ready),'answers.json')}
 }
 const text=['# '+escapeMd(c.caseName),'','本地复核记录 · '+d.verified+' / '+d.total+' 题有原文支持 · '+escapeMd(c.timezone),'','## 检材清单',
 ...c.evidence.map(e=>'- '+e.id+' · '+escapeMd(e.kind)+' · '+e.size+' B · '+(e.hashMode==='identity'?'未计算整盘哈希。仅核对文件身份、大小和时间，无法据此证明内容逐字节一致。':e.sha256||'目录，按引用文件核验'))]
 for(const r of d.rows){
   text.push('','## '+escapeMd(r.id)+'　'+escapeMd(r.text),'','**'+escapeMd(r.status)+'**　'+escapeMd(r.answer),'',escapeMd(r.basis))
   for(const ref of r.references||[])text.push('','> '+escapeMd(ref.quote),'','产物 '+ref.artifactId+' · SHA-256 '+ref.sha256)
   if(r.method)text.push('','复核方法　'+escapeMd(r.method))
 }
 if(type==='writeup'){
   const notes=await db.readNotes(c.caseDir)
   const tl=await mergeTimeline({notes})
   text.push('','## 时间线','',renderTimeline(tl.entries).replaceAll('<','&lt;'),'','## 工作记录',...notes.filter(n=>n.kind!=='timeline').map(n=>'- '+escapeMd(n.text)))
 }
 return artifact(c,{tool:type},text.join('\n')+'\n',type+'.md')
}
