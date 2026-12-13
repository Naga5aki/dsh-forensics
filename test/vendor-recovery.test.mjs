import test from 'node:test'
import assert from 'node:assert/strict'
import {resolve} from 'node:path'
import {linuxTasks} from '../lib/analysis.js'
import {memoryReceipt} from '../lib/vendors.js'
import {matchingArgs,processQuery,processPage,validReport,matchJobFile,validateSourceMarker,matchLongJson,completeLongSearch} from '../lib/vendors/memory-files.js'
import {reconcilePhone} from '../lib/vendors/myos-phone.js'
import {phoneCounter,componentFact,compareProcesses,sameDex,versionFiles,memoryQuestion,supplement} from '../lib/center-recovery.js'
import {chooseCandidates} from '../lib/center-flow.js'
import {createHash} from 'node:crypto'
const sha=b=>createHash('sha256').update(b).digest('hex')
const digest=sha('fixture')
const file=resolve('lab.raw')
const plugin='linux.ir'
const args=['--module','pslist']

test('v3 JSON continuation finds a literal across UTF-8 pages once and checks the final digest',async()=>{
 const texts=['{"prefix":"中文a.[','b] 中文a.[b]","end":1}']
 const all=texts.join(''),size=Buffer.byteLength(all)
 const page=async start=>{
   const text=texts[start===0?0:1],end=start+Buffer.byteLength(text)
   return {start_byte:start,end_byte_exclusive:end,lines:[{text}],encoding:'UTF-8',
     total_bytes:size,next_start_byte:end===size?null:end,partial_last_line:end!==size}
 }
 const input={page,size,digest:sha(all),query:'文A.[b]'}
 const r=await matchLongJson(input)
 assert.equal(r.pages,2)
 assert.equal(r.match.match_start_byte,Buffer.from(all).indexOf('文a.[b]'))
 assert.equal(r.match.match_end_byte_exclusive,r.match.match_start_byte+Buffer.byteLength(input.query))
 assert.equal((await matchLongJson({...input,caseSensitive:true})).match,null)
 assert.equal((await matchLongJson({...input,query:'missing'})).match,null)
 for(const overrides of [{next_start_byte:0},{total_bytes:size-1},{encoding:'unknown'},
   {end_byte_exclusive:1},{start_byte:4},{lines:[]},{partial_last_line:false}]){
   await assert.rejects(matchLongJson({...input,page:async n=>({...await page(n),...overrides})}))
 }
 await assert.rejects(matchLongJson({...input,digest:sha('changed')}))
})
test('v3 search never treats unrelated errors, unbound paths or regular expressions as recoverable JSON',async()=>{
 const a={path:'starmem',query:'Linux'},id={image:file,generation:3,root:resolve('test-output')}
 const err={start_byte:0,line:1,reason:'line_too_long: test',path:'starmem/output_starmem_linux_info.json'}
 const r={status:'partial',source:'output',image_path:file,case_generation:3,query:'Linux',start_byte:0,
  read_errors:[err],read_error_count:1,read_errors_omitted:0,matches:[],match_count:0,scanned_bytes:100}
 for(const [extra,change] of [[{mode:'regex'},{}],[{path:'other'},{}],[{extensions:['csv']},{}],
   [{},{read_errors_omitted:1}],[{},{case_generation:2}],[{},{context_limited:true}],
   [{},{read_errors:[{...err,reason:'access denied'}]}],[{},{read_errors:[{...err,path:'../other.json'}]}],
   [{},{read_errors:[{...err,start_byte:5}]}],[{},{read_errors:[{...err,line:3}]}]]){
   let called=false
   const reply={...r,...change}
   const result=await completeLongSearch({reply,a:{...a,...extra},identity:id,c:{call(){called=true}}})
   assert.equal(called,false)
   assert.equal(result,reply)
   assert.equal(result.status,'partial')
   assert(!result.supplement)
 }
})
const report='starmem/starmem-runs/linux_ir/'+digest.slice(0,16)+'/linux_ir-'+digest.slice(16,32)+'.json'
const generation=3, subject={image:file,generation}
const receipt={id:'m1',plugin,extra_args:args,image_path:file,generation,json_file:report,
               output_file:report.slice(0,-5)+'.csv',state:'completed'}

test('shared reports are pinned to exactly one process module and receipt',()=>{
 assert.equal(memoryReceipt(receipt,subject,plugin).job_id,'m1')
 for(const extra_args of [undefined,[],['pslist','--module'],args.concat('other'),['--module','other']]){
  assert(!matchingArgs(plugin,extra_args))
  assert.throws(()=>memoryReceipt({...receipt,extra_args},subject,plugin))
 }
 for(const json_file of ['../'+report,report+'x',report.replace('linux_ir','linux_info'),report.slice(0,-5)+'.csv']){
  assert(!validReport(plugin,json_file))
  assert.throws(()=>memoryReceipt({...receipt,json_file},subject,plugin))
 }
 assert.throws(()=>memoryReceipt({...receipt,generation:4},subject,plugin))
 assert.throws(()=>memoryReceipt({...receipt,output_file:'other.csv'},subject,plugin))
 assert(!matchJobFile({plugin,report,sha256:digest},'read_file',{path:report}))
 for(const mutation of [{pointer:'/anything'},{fields:['/pid']},{limit:201},{offset:-1},{offset:1.2},{filter:{}}])
   assert.throws(()=>processQuery({path:report,...mutation}))
 assert.deepEqual(processQuery({path:report}).fields,['/pid','/ppid','/name'])
})
test('process citations require correct JSON, companion, marker and generation',()=>{
 const json=Buffer.from('{}'),csv=Buffer.from('pid'),image={size:4n,mtimeNs:7n}
 const job={plugin,report,sha256:sha(json)}
 const marker={engine:'starmem',plugin,arguments:args,starmem_build_id:digest,image:{path:file,size:4,modified_nanos:7},
  related_json_size:json.length,related_json_sha256:sha(json),artifact_size:csv.length,artifact_sha256:sha(csv)}
 const verify=m=>validateSourceMarker(m,job,subject,image,json,csv,digest)
 verify(marker)
 for(const m of [{arguments:[]},{arguments:args.concat('other')},{related_json_sha256:digest},{artifact_sha256:digest},
   {image:{...marker.image,modified_nanos:8}}])assert.throws(()=>verify({...marker,...m}))
})
test('a short page follows the native cursor, a partial page is never a total',()=>{
 const row={pid:1,ppid:0,name:'init'}
 const doc={complete:true,processes:[row,{pid:2,ppid:1,name:'worker'}]}
 const marker={complete:true,records:2,evidence:{missing_range_count:0,limits_reached:[]}}
 const data={records:2,complete:true,completeness_declared:true,missing_range_count:0,limits_reached:[],
  page:{pointer:'/processes',total:2,matched:2,offset:0,returned:1,query_complete:true,next_offset:1,
    report_metadata:{complete:true},rows:[{pointer:'/processes/0',fields_complete:true,
    data:{'/pid':1,'/ppid':0,'/name':'init','/extra':'ignored'}}]}}
 const read=(d=data,m=marker)=>processPage(d,doc,m,{limit:90})
 assert.deepEqual(read().page.rows[0].data,row)
 assert.equal(read().page.next_offset,1)
 assert(read().processListComplete)
 assert.equal(read({...data,missing_range_count:1}).processListComplete,false)
 assert.equal(read({...data,limits_reached:['entries']}).processListComplete,false)
 for(const mutation of [{total:1},{next_offset:0},{returned:2},{query_complete:false},{offset:1}]){
  assert.throws(()=>read({...data,page:{...data.page,...mutation}}))
 }
 assert.throws(()=>read(data,{...marker,complete:false}))
 const forged=structuredClone(data);forged.page.rows[0].data['/pid']=2
 assert.throws(()=>read(forged))
})
test('a process count match cannot conceal different names or duplicate PIDs',()=>{
 const header='Volatility\nOFFSET (V)\tPID\tTID\tPPID\tCOMM\n'
 const line='0x1\t1\t1\t0\tinit\n'
 const values=linuxTasks(header+line)
 assert.deepEqual(values,[{pid:1,ppid:0,name:'init'}])
 assert(compareProcesses(values,values))
 assert(!compareProcesses(values,[{...values[0],ppid:99}]))
 assert(!compareProcesses(values,[{...values[0],name:'other'}]))
 assert(!linuxTasks(header+line+line))
 assert(!linuxTasks(header+line+'incomplete'))
 assert(!linuxTasks(header+'0x1\t1\t2\t0\tworker\n'))
 assert(!linuxTasks(''))
 assert.deepEqual(memoryQuestion('Linux PID 1的父进程号是多少？'),{kind:'ppid',pid:1})
 assert.deepEqual(memoryQuestion('Linux PID 1对应的进程名叫什么？'),{kind:'name',pid:1})
 for(const text of ['PID 2 的父进程名是什么？','谁是登录用户？','系统进程总数是多少？','有多少个僵尸进程？','PID 2 和 PID 3 对应进程名？'])
   assert(!memoryQuestion(text),text)
})
function inputs(n=15){
 const caseId='example',materialId='one'
 const counts={evidenceFileCount:n,forensicResultCount:2,totalCount:n+2}
 const row={caseId,materialId,name:'mobile.tar',isTerminal:true,isSuccess:true,frscStatusName:'Finished'}
 const summary={caseMaterialId:materialId,...counts}
 const data={...summary,caseId,materialName:row.name,errors:['ResultsStatistics.json 文件不存在'],
  overview:{...counts,appCount:2,totalAppDataCount:8},
  subTaskJsonArray:['filesystem','phoneFiles'].map((taskType,i)=>({taskType,taskState:6,progress:100,taskResultCount:i?2:n,
    caseId,deviceId:materialId,taskId:'job-'+i})),mfsStatsOk:true,
  mfsStats:{appCount:2,totalAppDataCount:8,indexTable:'TBL_APPDATA_MANAGER',apps:[
    {strAppFileName:'a',dwAppDataCount:2},{strAppFileName:'b',dwAppDataCount:6}]}}
 return [data,summary,row,caseId]
}
test('phone counters cross-check closed tasks, summary and individual app index rows',()=>{
 const good=inputs()
 const out=reconcilePhone(...good)
 assert(out.countersComplete)
 assert.equal(out.statisticsFile,'missing')
 assert.deepEqual(out.counts,{evidenceFileCount:15,forensicResultCount:2,totalCount:17,appCount:2,totalAppDataCount:8})
 assert.equal(reconcilePhone(...inputs(0)).counts.evidenceFileCount,0)
 assert(!('appCount' in reconcilePhone(...good,false).counts))
 const [data,,row,id]=good
 assert(!('totalCount' in reconcilePhone(data,null,row,id).counts))
 assert.deepEqual(reconcilePhone(data,good[1],{...row,isSuccess:false},id).counts,{})
 for(const edit of [
  ([a])=>a.caseMaterialId='other',([,s])=>s.caseMaterialId='other',([a])=>a.subTaskJsonArray[0].deviceId='other',
  ([,s])=>s.evidenceFileCount=0,([a])=>a.totalCount=25,([a])=>a.mfsStats.apps[0].strAppFileName='B',
  ([a])=>a.mfsStats.apps[1].dwAppDataCount=0]){
   const args=inputs();edit(args);assert.throws(()=>reconcilePhone(...args))
 }
 const updated=inputs();updated[0].subTaskJsonArray[1].progress=99
 assert(!('forensicResultCount' in reconcilePhone(...updated).counts))
 assert(!('totalCount' in reconcilePhone(...updated).counts))
})
function persistedPhone(){
 const args=inputs(),[d,s,row]=args
 delete d.subTaskJsonArray
 d.inputCaseMaterialId=d.caseMaterialId
 d.primaryTaskId='{'+('a'.repeat(32))+'}'
 d.resultClassSource=d.overview.resultClassSource='unavailable'
 d.errors=['file not exists: /sample/ResultsStatistics.json',
   'taskInfoByTaskId returned empty task info for taskId='+d.primaryTaskId]
 row.firstFrscTime=s.firstForensicTime='2024-01-02 01:01:00'
 row.lastFrscTime=s.lastForensicTime='2024-01-02 01:02:00'
 Object.assign(s,{durationSeconds:59,filesystem:s.evidenceFileCount,phoneFiles:s.forensicResultCount})
 return args
}
test('MYOS after restart: only aggregate counts from the same finished run survive a lost task cache',()=>{
 const a=persistedPhone()
 const r=reconcilePhone(...a)
 assert(r.countersComplete)
 assert.equal(r.countBasis,'finished-summary')
 assert(!r.source.includes('tasks'))
 assert(!('taskCount' in r.checks.evidenceFileCount))
 assert.equal(r.counts.totalCount,17)
 assert.equal(r.statisticsFile,'missing')
 assert.equal(reconcilePhone(...a,false).counts.totalCount,17)
 assert.equal(reconcilePhone(...inputs()).countBasis,'tasks')
 for(const edit of [
   ([d])=>d.errors.push('overlapping results'),([d])=>d.primaryTaskId='{other}',
   ([d])=>delete d.inputCaseMaterialId,([d])=>d.resultClassSource='partial',
   ([d])=>d.subTaskJsonArray=[{taskType:'filesystem',caseId:d.caseId,deviceId:d.caseMaterialId,progress:99}],
   ([d])=>d.subTaskJsonArray={},([,s])=>delete s.phoneFiles,([,s])=>s.durationSeconds=8,
   ([,s])=>s.firstForensicTime='2024-01-02 01:00:59',([,,row])=>row.isSuccess=false,
   ([,,row])=>row.lastFrscTime='',([d])=>delete d.overview.totalCount,
   ([d,s])=>{s.filesystem=s.evidenceFileCount=d.evidenceFileCount=d.overview.evidenceFileCount=0;d.totalCount=d.overview.totalCount=2}]){
   const args=persistedPhone();edit(args)
   const out=reconcilePhone(...args)
   assert(!('totalCount' in out.counts)&&!('evidenceFileCount' in out.counts)&&!('forensicResultCount' in out.counts),String(edit))
 }
 for(const edit of [([d])=>d.overview.totalCount=16,([,s])=>s.filesystem=3,([d])=>d.overview.forensicResultCount=9]){
   const args=persistedPhone();edit(args);assert.throws(()=>reconcilePhone(...args),/mismatch/)
 }
})
test('MFS counts do not claim to count installed apps, selected file types or messages',()=>{
 assert.equal(phoneCounter('MFS 中的应用数据总数是多少？'),'totalAppDataCount')
 assert.equal(phoneCounter('MFS 的应用数量是多少？'),'appCount')
 assert.equal(phoneCounter('手机证据文件和取证结果合计多少条？'),'totalCount')
 for(const q of ['手机安装多少个应用？','多少张照片？','应用中多少条聊天记录？','手机的证据文件中有多少图片？','取证结果中证据文件共有多少？','手机取证结果中最近一周有多少条？','手机证据文件按后缀筛选有多少？'])assert(!phoneCounter(q),q)
})

function apk(){
 const v={path:'META-INF/vendor.lib_material.version',coordinate:'vendor.lib:material',version:'2.4.1',sha256:digest}
 return {apkSha256:digest,versionCount:1,versions:[v],skipped:0,dexFiles:1,dexChecked:true,classCount:3,
  dex:[{path:'classes.dex',classes:3,namesSha256:digest}],namespaces:[{namespace:'okhttp3',library:'OkHttp',classes:2}]}
}
test('package version, library version, class definitions and run-time use are separate',()=>{
 const c=apk()
 assert.equal(componentFact('Material 组件版本是多少？',c).answer,'2.4.1')
 assert.equal(componentFact('vendor.lib:material 版本是什么？',c).answer,'2.4.1')
 assert.equal(componentFact('OkHttp 命名空间有多少个类定义？',c).answer,2)
 assert.equal(componentFact('整个 APK 的 DEX 类定义总数是多少？',c).answer,3)
 for(const t of ['OkHttp 组件版本是多少？','SDK 共有多少个？','实际调用了多少个 SDK？','运行时加载了哪些组件？','META-INF 有多少个 SDK？','DEX 中第三方组件的类定义总数是多少？','Material 和 OkHttp 的组件版本分别是？']){
  assert(!componentFact(t,c),t)
  assert.deepEqual(chooseCandidates([{id:'q',text:t}],{path:'fixture.apk'},[{
   task:{name:'app',args:{metadata:true}},value:{stdout:JSON.stringify({program:'zipfile + aapt',versionName:'1.1'})}}],1),[])
 }
 assert(!componentFact('Material 组件版本是多少？',{...c,versions:[...c.versions,...c.versions]}))
 assert(!componentFact('OkHttp 命名空间有多少个类定义？',{...c,dexChecked:false}))
 assert(!componentFact('META-INF 有多少条 .version 声明？',{...c,skipped:1}))
})
test('compare complete inventories, preserve literal Windows quotes, refuse equal counts with different content',()=>{
 const c=apk()
 const entry=c.versions[0].path
 for(const p of [entry,entry.replace('/','\\')]){
   const input='Path = sample.apk\r\n----------\r\nPath = '+p+'\r\nFolder = -\r\n\r\n'
   assert.equal(versionFiles(c,input),p)
   assert.equal(versionFiles(c,input.replace('material','other')),null)
 }
 assert(!versionFiles(c,'not an archive'))
 assert(sameDex(c,structuredClone(c)))
 for(const change of [{apkSha256:sha('other')},{classCount:4},{dex:[{...c.dex[0],namesSha256:sha('other')}]},
   {dex:[{...c.dex[0],path:'classes2.dex'}]}])assert(!sameDex(c,{...c,...change}))
})
test('offline APK works without a vendor binding and marks disagreeing readers as a conflict',async()=>{
 const ev={id:'sample',path:'sample.apk',sha256:digest}
 const progress={readers:[],caseId:'case'},found=[]
 const c=apk()
 const call=async(tool,a)=>{
   assert.equal(tool,'app')
   const result={source:{evidenceId:ev.id,sha256:digest}}
   if(a.components)return {result:{...result,components:c},artifactId:'s'}
   if(a.verifyDex)return {result:{...result,components:{...c,namespaceCounts:{okhttp3:4}}},artifactId:'t'}
   return {result:{...result,versionEntry:a.versionEntry,version:'1.2',sha256:sha('1.2')},artifactId:'v'}
 }
 const ctx={ev,kind:'app',questions:['Material 的组件版本是多少？','OkHttp 命名空间有多少个类定义？'].map((text,id)=>({id,text})),
   entries:[],found,pin:{},call,progress,emit(){},warn(){},signal:new AbortController().signal}
 await supplement(ctx)
 assert.equal(found.length,2);assert(found.every(f=>f.conflict&&!f.check))
 await assert.rejects(supplement({...ctx,found:[],call:async()=>({result:{source:{sha256:sha('other')}}})}),/SOURCE_CHANGED/)
})
test('the center ignores unrelated questions and never submits parameters from case text',async()=>{
 const ev={id:'sample',path:file,sha256:digest},progress={readers:[],caseId:'case'}
 const questions=[{id:'q',text:'登录用户名是什么？'}],found=[],calls=[]
 const call=async(tool,a)=>{calls.push([tool,a]);throw Error('no source')}
 await supplement({ev,kind:'memory',questions,found,entries:[],pin:{},call,progress,warn(){},emit(){}})
 assert.deepEqual(calls,[]);assert.deepEqual(found,[])
})
