import {test} from 'node:test'
import assert from 'node:assert/strict'
import {pathToFileURL} from 'node:url'
import {join} from 'node:path'
import {apply} from '../lib/preset-entry.js'
const host=process.env.DSH_HOST_ROOT||join(process.env.ProgramFiles||'C:/Program Files','DeepSeek Harness/resources/app/dsh')
import {existsSync} from 'node:fs'
const path=join(host,'node_modules/@deepseek-ai/dsh-tools/lib/index.js')
test('DSH scoped provider, input boundaries, model-neutral discovery',async()=>{
 const tools=[],prompts=[],providers=[]
 const ctx={tools:{register:t=>tools.push(t),view:()=>({visible:new Map([['external',{}]])}),guard:g=>assert.ok(g({name:'external'})),restrict:r=>assert.deepEqual(r,{deny:['external']})},systemPrompt:{section:t=>prompts.push(t),context:t=>prompts.push(t)},skills:{registerProvider:p=>providers.push(p)},get:()=>({get:()=>process.cwd()})}
 apply(ctx,{})
 assert.equal(tools.length,32)
 assert.equal(new Set(tools.map(t=>t.name)).size,32)
 assert.equal(providers.length,1)
 assert.equal(prompts.length,2)
 const exec={agent:{session:{id:'abc'}}}
 const lookup=n=>tools.find(t=>t.name==='dfir_'+n)
 const r=await lookup('route').execute({text:'网络流量 DNS'},exec)
 assert.equal(r.id,'pcap')
 assert.equal(lookup('route').output.render({},r)[0].type,'text')
 await assert.rejects(lookup('open').execute({caseDir:'C:/bad'},exec))
 await assert.rejects(lookup('scope').execute({},{}))
})
test('all schemas accepted by installed DSH runtime',{skip:!existsSync(path)},async()=>{
 const lib=await import(pathToFileURL(path))
 const tools=[]
 apply({tools:{register:t=>tools.push(t),view:()=>({visible:new Map()}),guard(){}},skills:{registerProvider(){}},systemPrompt:{section(){},context(){}}},{})
 for(const t of tools){
  lib.assertObjectJsonSchema(t.parameters)
  lib.assertSupportedJsonSchema(t.output.schema)
  assert.deepEqual(lib.validateJsonSchemaValue(t.output.schema,{ok:true},''),[])
 }
})
