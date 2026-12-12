import {programs} from './programs.mjs'
import test from 'node:test'
import {vendor,closeVendors} from '../lib/vendors.js'
import {readFile,lstat,mkdir,copyFile,realpath,rm,mkdtemp} from 'node:fs/promises'
import {join,dirname,basename} from 'node:path'
import {tmpdir} from 'node:os'
import {randomUUID,createHash} from 'node:crypto'
import assert from 'node:assert/strict'
const fixture=process.env.DFIR_SAMPLE_EWF
test('LovelyCarve returns the E01 header and only the associated analysis run',{skip:!fixture},async()=>{
 const st=await lstat(fixture)
 assert(st.isFile()&&st.size<=16*1024**2)
const root=await realpath(await mkdtemp(join(tmpdir(),'dsh-lc-ewf-')))
const evidence=join(root,'evidence'),sample=join(evidence,'sample.E01')
const ctx={settings:programs,workRoot:join(root,'work'),caseId:randomUUID(),evidencePaths:[evidence],signal:AbortSignal.timeout(120000)}
const rows=[]
const call=async(tool,args={})=>{
  const reply=await vendor('call',{tool,backend:'lovelycarve.cli',arguments:args},ctx)
  const o=reply.result
  rows.push({tool,ok:true})
  return o
}
const hash=async()=>createHash('sha256').update(await readFile(sample)).digest('hex')
try{
 await mkdir(ctx.workRoot);await mkdir(evidence)
 await copyFile(fixture,sample)
 const sha256=await hash()
 assert.equal(sha256,createHash('sha256').update(await readFile(fixture)).digest('hex'))
 const open=await call('images open',{evidenceIndex:0})
 await call('tasks wait')
 const args={function:'org.ljnljn.ewf-header/ewf_header',path:'/evidence/sample.E01'}
 await assert.rejects(call('plugins tasks create',{...args,nodeId:'unsupported'}))
 const job=await call('plugins tasks create',args)
 const twice=await call('plugins tasks create',args)
 assert(twice.reused&&twice.result.taskId===job.result.taskId)
 await call('tasks wait')
 const task=await call('tasks get',{taskId:job.result.taskId})
 const tree=await call('analysis tree get')
 const flatten=nodes=>(nodes??[]).flatMap(x=>[x,...flatten(x.children)])
 const leaf=flatten(tree.result).find(x=>x.artifactType==='ewf.segment')
 assert(leaf?.runId&&leaf.imageId===open.result.id)
 const {runId}=leaf
 await assert.rejects(call('analysis runs get',{runId:'run_wrong'}))
 await assert.rejects(call('analysis records list',{runId,recordType:'unrelated',limit:3}))
 const run=await call('analysis runs get',{runId})
 const rec=await call('analysis records list',{runId,recordType:'ewf.segment',limit:3})
 assert.equal(await hash(),sha256)
 assert.equal(task.result.imageId,open.result.id)
 assert.equal(task.result.id,job.result.taskId)
 assert.equal(task.result.error,null)
 assert.equal(run.result.runId,runId)
 assert.equal(run.result.analyzer,'ewf_header')
 assert.equal(run.result.inputs[0].size,st.size)
 assert.equal(rec.result.total,1)
 const item=rec.result.items[0]
 const data=[item,...Object.values(item)].find(it=>it&&typeof it==='object'&&Object.hasOwn(it,'media_size_bytes'))
 assert(data)
 const {file_size,format,media_size_bytes,sector_count,sector_size,volume_checksum_ok,segment_number}=data
 assert.equal(file_size,st.size);assert.equal(format,'ewf1')
 assert(media_size_bytes>0);assert.equal(sector_count*sector_size,media_size_bytes)
 assert.equal(volume_checksum_ok,true);assert.equal(segment_number,1)
 assert.equal(rows.length,9)
}finally{
 await closeVendors()
 assert(basename(root).startsWith('dsh-lc-ewf-')&&dirname(root)===await realpath(tmpdir()))
 await rm(root,{recursive:true,force:true,maxRetries:3})
}
})