/** Repeatable runtime soak. Test records are synthetic. No model service or external case is used. */
import {mkdtemp,rm,realpath,writeFile,readFile,appendFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import {gzipSync,gunzipSync} from 'node:zlib'
import {createRuntime} from '../lib/runtime.js'
import {definitions,validate} from '../lib/definitions.js'
import assert from 'node:assert/strict'
const duration=Number(process.argv[2]||7200)
assert.ok(Number.isSafeInteger(duration)&&duration>=1&&duration<=86400)
const log=resolve(process.argv[3])
const start=Date.now(),root=await realpath(await mkdtemp(join(tmpdir(),'dsh-soak-')))
const logrow=async(data)=>appendFile(log,JSON.stringify({seconds:Math.round((Date.now()-start)/1000),at:new Date(),...data})+'\n')
const dataDir=join(root,'testdata')
const counts={verified:0,restored:0,cancelled:0,replayed:0,compressed:0}
const calls=new Map()
const defs=new Map(definitions.map(d=>[d.name,d.parameters]))
const mk=async(tag)=>{
 let rt=createRuntime({dataDir})
 const scope={workspace:root,sessionId:'soak-'+tag}
 async function call(id,args={}){
   const name='dfir_'+id
   validate(defs.get(name),args)
   const r=await rt.call(name,args,scope)
   calls.set(name,(calls.get(name)||0)+1)
   return r
 }
 const path=join(root,tag+'.txt')
 const nSteps=120
 const questions=Array.from({length:nSteps},(_,i)=>({id:String(i+1),text:'Find entry '+tag+(i+1)}))
 const content=questions.map(q=>'ENTRY['+q.id+']='+tag+'-'+q.id+'\n').join('')
 const buf=Buffer.alloc(32*1024**2,32);buf.write(content)
 await writeFile(path,buf)
 const {caseId}=await call('open',{caseName:'soak-'+tag,evidence:[{path}],questions})
 let last=0
 return async(tick,final)=>{
  const index=tick%nSteps+1
  const name='ENTRY['+index+']=',value=tag+'-'+index
  const request={query:name,evidenceId:'ev-1',limit:1}
  const match=await call('search',request)
  assert.ok(match.result.matches[0].excerpt.includes(name+value))
  if(tick<nSteps){
    await call('answer',{questionId:String(index),answer:value,basis:'record id and value',references:[{artifactId:match.artifactId,quote:name+value}]})
    await call('verify',{questionId:String(index),method:'compare original entry',verdict:'verified',quote:name+value})
    last++;counts.verified++
  }
  if(tick%10===0||final){
    const checkpoint=await call('checkpoint',{action:'save',next:'next '+last})
    const compact=gzipSync(JSON.stringify(checkpoint))
    const restored=JSON.parse(gunzipSync(compact))
    counts.compressed++
    rt=createRuntime({dataDir})
    const recovered=await call('checkpoint',{action:'resume'})
    assert.equal(recovered.verified,last)
    assert.equal(recovered.caseId,caseId)
    assert.deepEqual(recovered.saved,restored.saved)
    counts.restored++
    const again=await call('search',request)
    assert.equal(again.artifactId,match.artifactId)
    assert.equal(again.cached,true)
    counts.replayed++
    const list=JSON.parse(await readFile((await call('submission')).path,'utf8'))
    assert.equal(list.length,last)
    assert.ok(list.every(r=>r.answer.startsWith(tag+'-')))
  }
  if(tick%20===0){
    const j=await call('search',{query:'ABSENT_MARKER_'+tick,evidenceId:'ev-1',background:true})
    const cancel=await call('job',{action:'cancel',jobId:j.jobId})
    assert.equal(cancel.status,'cancellation_requested')
    let state
    for(let i=0;i<120;i++){
      state=(await call('job',{action:'status',jobId:j.jobId})).status
      if(state!=='running')break
      await delay(100)
    }
    assert.equal(state,'cancelled')
    counts.cancelled++
  }
 }
}
try{
 await writeFile(log,'',{flag:'wx'})
 await logrow({state:'starting',duration})
 const trials=await Promise.all(['one','two'].map(mk))
 for(let tick=0;;tick++){
   const final=Date.now()-start>=duration*1000
   await Promise.all(trials.map(step=>step(tick,final)))
   await logrow({state:final?'complete':'running',tick,counts,calls:Object.fromEntries(calls),rss:process.memoryUsage().rss})
   if(final)break
   await delay(Math.max(10,Math.min(60000*(tick+1),duration*1000)+start-Date.now()))
 }
 console.log(JSON.stringify(counts))
}catch(e){
 await logrow({state:'failed',error:e.message.slice(0,500)})
 throw e
}finally{await rm(root,{recursive:true,force:true,maxRetries:3})}