import {programs} from './programs.mjs'
import {zip,pcap,png,disk} from './fixtures.mjs'
import {paths} from '../lib/analysis.js'
import {diskPaths} from '../lib/disk.js'
import {spawn} from 'node:child_process'
import {promisify} from 'node:util'
import {execFile} from 'node:child_process'
import {mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
import assert from 'node:assert/strict'
const bin=join(process.env.DSH_HOST_ROOT||join(process.env.ProgramFiles||'C:/Program Files','DeepSeek Harness/resources/app/dsh'),'node_modules/@deepseek-ai/dsh/lib/bin.js')
const install=fileURLToPath(new URL('../tools/install.mjs',import.meta.url))
const temp=await mkdtemp(join(tmpdir(),'dfir-lab-'))
const extended=process.argv.includes('--exercise')
const env={...process.env,DSH_EXTEND:extended?'1':'0',USERPROFILE:temp,HOME:temp,DSH_HOME:temp}
const profile=join(temp,'profiles/lab')
const probe=join(profile,'node_modules/dfir-test-probe')
async function plugin(ctx){
 const result=[]
 const extended=process.env.DSH_EXTEND==='1'
 const allCalls=new Set()
 let primary
 try{
   const {homedir}=await import('node:os')
   const {resolve}=await import('node:path')
   if(resolve(homedir())!==resolve(process.env.DSH_HOME))throw Error('test home mismatch')
   const list=await ctx.agentPresets.list()
   for(const id of ['forensics','forensics-review']){
     const preset=list.find(row=>row.id===id)
     if(!preset||preset.broken)throw Error(id+' broken '+preset?.broken)
     const {agent}=await ctx.agents.create({
       sessionId:'session-'+crypto.randomUUID(),meta:{cwd:process.cwd(),agentPreset:id},
       agentOptions:{provider:'test',model:'no-request'},setup:async child=>{await ctx.agentPresets.mount(child,id)}
     })
     const names=[...ctx.tools.view(agent).visible.keys()]
     const fire=async(key,args={})=>{
       const r=await ctx.tools.get('dfir_'+key,agent).execute(args,{agent,signal:AbortSignal.timeout(120000)})
       if(!r||r.error)throw Error('no output for '+key)
       allCalls.add('dfir_'+key)
       return r
     }
     const test={id,tools:names.filter(n=>n.startsWith('dfir_')).length,other:names.filter(n=>!n.startsWith('dfir_'))}
     result.push(test)
     test.route=(await fire('route',{text:'抓包分析 DNS'})).id
     if(id==='forensics'){
       primary=fire
       const paths=['sample.txt']
       if(extended)paths.push('sample.db','sample.zip','sample.apk','sample.png','sample.pcap','sample.raw','sample.img')
       await fire('open',{caseName:'Host fixture',evidence:paths.map(path=>({path})),questions:[{id:'1',text:'ID?'}]})
       const hit=await fire('search',{evidenceId:'ev-1',query:'id-'})
       const quote='id-DFIR123'
       await fire('answer',{questionId:'1',answer:'DFIR123',basis:'fixture ID',references:[{artifactId:hit.artifactId,quote}]})
       if(extended){
         function expect(o,text){if(!JSON.stringify(o).includes(text))throw Error('missing '+text)}
         await fire('triage')
         await fire('checkpoint',{action:'save',next:'verify'})
         await fire('checkpoint',{action:'resume'})
         await fire('note',{text:'evidence observed',occurredAt:'2025-05-01T02:03:04Z',source:'sample.txt'})
         expect(await fire('timeline'),'evidence observed')
         expect(await fire('source',{evidenceId:'ev-1',action:'read'}),'DFIR123')
         expect(await fire('artifact',{action:'read',artifactId:hit.artifactId}),'DFIR123')
         expect(await fire('job',{action:'status',jobId:hit.jobId}),'completed')
         await fire('skill',{query:'Windows'})
         await fire('kb',{query:'Windows'})
         await fire('wiki',{query:'SQLite'})
         await fire('tools',{action:'list'})
         expect(await fire('sqlite',{action:'query',evidenceId:'ev-2',sql:'select name from fixture'}),'DSH_SQL_OK')
         expect(await fire('archive',{evidenceId:'ev-3'}),'note.txt')
         expect(await fire('app',{evidenceId:'ev-4'}),'AndroidManifest.xml')
         expect(await fire('media',{evidenceId:'ev-5',action:'metadata'}),'PNG')
         expect(await fire('pcap',{evidenceId:'ev-6',action:'frames'}),'192.0.2.3')
         expect(await fire('memory',{evidenceId:'ev-7',plugin:'banners.Banners'}),'5.15.0-dfir-fixture')
         expect(await fire('mount',{evidenceId:'ev-8',action:'inspect'}),'MBR')
         expect(await fire('mcp',{action:'call',backend:'honglian.cli',tool:'sqlite.rows',arguments:{evidenceIndex:1,table:'fixture'}}),'DSH_SQL_OK')
         for(const name of ['vm','emulate'])expect(await fire(name,{action:'preflight',disks:[[7]]}),'vmrun')
       }
       test.shared=(await fire('scope',{action:'share'})).reviewCaseId
     }else{
       await fire('open',{reviewCaseId:result[0].shared})
       await fire('verify',{questionId:'1',method:'compare raw text',quote:'id-DFIR123',verdict:'verified'})
       test.verified=(await fire('check',{})).verified
     }
   }
   if(extended){
      await primary('report')
      await primary('writeup')
      const local=await primary('submission')
      if(local.exported!==1||!local.localOnly)throw Error('submission did not contain the approved answer')
      result[0].completed=[...allCalls].sort()
   }
   delete result[0].shared
   console.log('TEST-RESULT '+JSON.stringify(result))
 }catch(e){console.log('TEST-ERROR '+String(e.stack||e).replace(/\n/g,' ').slice(0,1700))}
}
let proc
try{
 await mkdir(probe,{recursive:true})
 const project=join(temp,'project')
 await mkdir(project)
 await writeFile(join(project,'sample.txt'),'id-DFIR123\n')
 if(extended){
   const {DatabaseSync}=await import('node:sqlite')
   const db=new DatabaseSync(join(project,'sample.db'))
   try{db.exec("CREATE TABLE fixture(name TEXT); INSERT INTO fixture VALUES ('DSH_SQL_OK')")}finally{db.close()}
   const mem=Buffer.alloc(4*1024**2)
   mem.write('Linux version 5.15.0-dfir-fixture (builder@localhost) (gcc version 10.2.1) #1 SMP Thu Aug 31 10:00:00 UTC 2023\n',65536)
   const examples={'sample.zip':zip('note.txt','DSH'),'sample.apk':zip('AndroidManifest.xml','<manifest/>'),'sample.png':png(),'sample.pcap':pcap(),'sample.raw':mem,'sample.img':disk()}
   for(const [n,b] of Object.entries(examples))await writeFile(join(project,n),b)
   await mkdir(join(temp,'.dsh-forensics'))
   await writeFile(join(temp,'.dsh-forensics/settings.json'),JSON.stringify({executables:{vol:paths().vol.path,...programs.executables},disk:diskPaths()}))
 }
 await writeFile(join(probe,'package.json'),JSON.stringify({name:'dfir-test-probe',type:'module',main:'index.js'}))
 await writeFile(join(probe,'index.js'),"export const inject=['agents','agentPresets','tools']; export function apply(ctx){ setTimeout(()=>plugin(ctx),2500) }\n"+plugin.toString())
 await writeFile(join(profile,'package.json'),JSON.stringify({name:'dfir-lab',private:true,dsh:{profile:{bundles:['@deepseek-ai/dsh-base','@deepseek-ai/dsh-web-app']}}}))
 await writeFile(join(profile,'cordis.patch.yml'),JSON.stringify([{insert:[{id:'dfir-test-probe',name:'dfir-test-probe'}]}]))
 await promisify(execFile)(process.execPath,[install,'--profile',profile],{env})
 const output=await new Promise((ok,fail)=>{
   proc=spawn(process.execPath,[bin,'--profile','lab','--host','127.0.0.1','--port','0','--no-open'],{windowsHide:true,env,cwd:project,stdio:['ignore','pipe','pipe']})
   let logs=''
   const timeout=setTimeout(()=>fail(Error('timeout '+logs.slice(-2200))),extended?300000:40000)
   const listen=chunk=>{
     logs+=(chunk.toString().replace(/token=[^\s]+/g,'<hidden>'))
     const match=/TEST-(RESULT|ERROR) (.+)\r?\n/.exec(logs)
     if(match)match[1]==='RESULT'?ok(JSON.parse(match[2])):fail(Error(match[2]))
   }
   proc.stdout.on('data',listen)
   proc.stderr.on('data',listen)
   proc.on('error',fail)
   proc.on('exit',()=>{clearTimeout(timeout);fail(Error('exit '+logs.slice(-2200)))})
 })
 console.log(JSON.stringify(output,null,2))
 assert.deepEqual(output.map(r=>r.tools),[32,29])
 assert.equal(output[1].verified,1)
 if(extended)assert.equal(output[0].completed.length,31)
 assert.ok(output.every(r=>r.route==='pcap'&&r.other.every(n=>['skill','ask_user_question'].includes(n))))
}finally{
 if(proc&&proc.exitCode===null){const ended=new Promise(ok=>proc.once('exit',ok));proc.kill();await ended}
 await rm(temp,{force:true,recursive:true,maxRetries:5})
}
