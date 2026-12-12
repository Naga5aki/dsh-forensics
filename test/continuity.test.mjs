import {test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,mkdir,writeFile,rm,readFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {createRuntime} from '../lib/runtime.js'
test('two concurrent cases, 30 searches each, restart, cache recovery, verification and local exports',async t=>{
 const base=await mkdtemp(join(tmpdir(),'dfir-continuity-'))
 const dataDir=join(base,'ledger')
 t.after(()=>rm(base,{recursive:true,force:true}))
 async function exercise(tag){
   const workspace=join(base,tag)
   await mkdir(workspace)
   const scope={sessionId:tag,workspace}
   const questions=Array.from({length:30},(_,n)=>({id:String(n+1),text:'record '+(n+1)}))
   const line=q=>'ENTRY['+q.id+']='+tag+'-value-'+q.id
   const text=questions.map(q=>line(q)+'\n').join('')
   const p=join(workspace,'log.txt')
   await writeFile(p,text)
   let runtime=createRuntime({dataDir})
   const call=(id,a)=>runtime.call('dfir_'+id,a,scope)
   const {caseId}=await call('open',{caseName:tag,questions,evidence:[{path:'log.txt'}]})
   const ids=new Set()
   for(const q of questions){
     const a={query:'ENTRY['+q.id+']',evidenceId:'ev-1'}
     const first=await call('search',a)
     assert.ok(first.result.matches[0].excerpt.includes(line(q)))
     ids.add(first.artifactId)
     if(q.id==='15'){
       await call('checkpoint',{action:'save',next:'q15 verify'})
       runtime=createRuntime({dataDir})
       assert.equal((await call('checkpoint',{action:'resume'})).caseId,caseId)
       assert.equal((await call('search',a)).artifactId,first.artifactId)
     }
     await call('answer',{questionId:q.id,answer:tag+'-value-'+q.id,basis:'match line',references:[{artifactId:first.artifactId,quote:line(q)}]})
     await call('verify',{questionId:q.id,quote:line(q),method:'check record identifier',verdict:'verified'})
   }
   assert.equal(ids.size,30)
   const card=await runtime.panel(scope)
   assert.equal(card.verified,30)
   const exported=JSON.parse(await readFile((await call('submission',{})).path))
   assert.equal(exported.length,30)
   assert.ok(exported.every(row=>row.answer.startsWith(tag+'-value-')))
   assert.equal(await readFile(p,'utf8'),text)
   return ids
 }
 const [one,two]=await Promise.all(['one','two'].map(exercise))
 for(const id of one)assert.equal(two.has(id),false)
})
