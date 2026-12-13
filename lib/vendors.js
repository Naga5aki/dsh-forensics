import {myosOverview} from './vendors/myos-overview.js'
import {phoneOverview} from './vendors/myos-phone.js'
import { matchJobFile, scopedMemoryFile, starPlugins, processPlugin, validReport, fixedArgs, matchingArgs, processQuery, verifiedProcesses, linuxFields, completeLongSearch } from './vendors/memory-files.js';
import { realpath, copyFile, mkdtemp, lstat } from 'node:fs/promises';
import { resolve,relative,isAbsolute,join,extname } from 'node:path';
import { openMcp } from './vendors/transport.js';
import { cliCatalog, cliCall, pathsFor, releaseCarve } from './vendors/cli.js';
import {thunderHealth} from './vendors/thunder.js';
import { assertSchema, bound, bindings, bindMyos, myosRows, myosDatabase, memorySubject, checkMem, choose, validateArgs, clean, same, checkTree, withDatabase } from './vendors/binding.js';

const backends=[
  {id:'myos.mcp',name:'超级取证大师',transport:'stdio'},
  {id:'honglian.cli',name:'弘连火眼 / 雷电 / 数据库',transport:'cli'},
  {id:'lovelycarve.cli',name:'LovelyCarve',transport:'cli-jsonl'},
  {id:'lovelymem.mcp',name:'LovelyMem v3',transport:'streamable-http'},
  {id:'lovelyspark.mcp',name:'LovelySpark',transport:'streamable-http'}
];
const allowed={
  'myos.mcp':['health_check_dbus','query_case_types','query_materials','query_device_info','query_phone_forensics_results_overview',
    'query_computer_forensics_results_overview','query_current_node_data','quick_search_files'],
  'lovelyspark.mcp':['get_session_overview','pcap_context','module_list','packet_query','stream_query','packet_preview',
    'stream_preview','http_object_list','traffic_catalog','tshark_protocol_hierarchy','tshark_conversations','tshark_packet_detail'],
  'lovelymem.mcp':['get_case_context','get_process_evidence','list_files','read_file','search_files','analyze_csv',
    'list_starmem_artifacts','list_starmem_plugins','query_starmem_report','submit_starmem_job','get_starmem_job']
};
const evidenceTools=new Set([
  'query_computer_forensics_results_overview','query_phone_forensics_results_overview','query_current_node_data','quick_search_files',
  'thunder.detail','thunder.permissions','thunder.third-party',
  'sqlite.rows','ges.read','files read','files text get','files hash','files sqlite rows list','analysis records list',
  'packet_query','stream_query','packet_preview','stream_preview','http_object_list','tshark_protocol_hierarchy',
  'tshark_conversations','tshark_packet_detail','get_process_evidence','read_file','analyze_csv','query_starmem_report'
]);
const needsDevice=new Set(['query_device_info','quick_search_files','query_current_node_data']);
const locks=new Map();
async function serial(id,work) {
  const previous=locks.get(id)??Promise.resolve();
  const current=previous.catch(()=>{}).then(work);
  locks.set(id,current);
  try{return await current}finally{if(locks.get(id)===current)locks.delete(id)}
}
function publicTools(id,c){
  return c.tools.map(tool=>({...tool, native:tool.name, name:id==='myos.mcp'?tool.name.replace(/^myos-forensics\./,''):tool.name}))
    .filter(t=>allowed[id].includes(t.name)&&!t.annotations?.destructiveHint)
    .filter(t=>id!=='lovelyspark.mcp'||Object.hasOwn(t.inputSchema.properties??{},'session_id'))
    .map(t=>{
      const schema=structuredClone(t.inputSchema);
      const hidden=['source','session_id','caseId','caseDir','caseName','devDirName','sanitizePasswords','includeRawJson','dbPath','includeDetail','skipProbeCall'];
      for(const name of hidden)if(schema.properties)delete schema.properties[name];
      if(schema.required)schema.required=schema.required.filter(n=>!hidden.includes(n));
      if(id==='myos.mcp'&&t.name==='query_phone_forensics_results_overview')
        schema.required=(schema.required||[]).filter(k=>k!=='caseMaterialId')
      if(id==='myos.mcp'&&schema.properties?.materialId)
        schema.required=[...new Set([...(schema.required??[]),'materialId'])];
      if(id==='myos.mcp'&&needsDevice.has(t.name)){
        schema.properties.evidenceIndex={type:'integer',minimum:0,description:'Index of the registered MYOS FSData.mfs or the image with an operator-pinned material database'};
        schema.required.push('evidenceIndex');
      }
      if(id==='lovelymem.mcp'&&t.name==='submit_starmem_job'){
        schema.properties={plugin:{type:'string',enum:[...starPlugins],description:'linux.ir 固定只运行 pslist 进程表，不能指定其他模块。'}}
        if(t.inputSchema.properties?.retry_incomplete)schema.properties.retry_incomplete={type:'boolean',description:'仅在旧报告不完整时请求重新分析，默认关闭。'}
        schema.required=['plugin']
      }
      if(id==='lovelyspark.mcp'){
        schema.properties.evidenceIndex={type:'integer',minimum:0,description:'Index of a registered offline PCAP, PCAPNG, CAP or LovelySpark database'};
      }
      const description=id==='lovelymem.mcp'&&t.name==='search_files'
        ?'检索本案已绑定的独立输出目录。文字检索遇单行过长的 StarMem JSON 时检查 supplement。仅 complete=true 的补查可用，按 path 和字节位置核对，勿重复计数。原生 partial 不能证明全目录无命中。'
        :id==='myos.mcp'&&t.name==='query_phone_forensics_results_overview'
        ?'手机统计。仅单检材绑定可省略 caseMaterialId。优先使用 statistics.counts，缺失值不可当作 0。'
        :id==='myos.mcp'&&t.name==='query_computer_forensics_results_overview'
        ?'单检材绑定只查已登记计算机的分区及文件类型统计，返回 partial 和来源摘要。无路径参数。':t.description
      return {name:t.name,description,inputSchema:schema,native:t.native};
    });
}
function page(id,catalog,args) {
  const start=Number.isInteger(args.offset)?Math.max(0,args.offset):0;
  const limit=Number.isInteger(args.limit)?Math.max(1,Math.min(args.limit,100)):20;
  const tools=catalog.tools;
  if(args.tool&&!tools.some(t=>t.name===args.tool))throw new Error('Unsupported tool for this backend');
  const rows=args.tool?tools.filter(t=>t.name===args.tool):tools.slice(start,start+limit);
  return {backend:id,nativeCount:catalog.nativeCount,count:tools.length,tools:rows.map(({name,description,inputSchema})=>args.tool?{name,description,inputSchema}:{name}),
    nextOffset:!args.tool&&start+limit<tools.length?start+limit:null};
}

const memoryJobs=new Map()
function assertMemoryIdentity(out,subject,plugin){
  const image=(out.image_path??out.memory_image)?.replace(/^\\\\\?\\/,'')
  if(!same(image,subject.image)||out.generation!==subject.generation||plugin&&out.plugin!==plugin)
    throw new Error('StarMem job identity changed')
}
export function memoryReceipt(out,subject,plugin,expected){
  assertMemoryIdentity(out,subject,plugin)
  const id=out.job_id??out.id
  if(typeof id!=='string'||!/^[a-z0-9._-]{1,128}$/i.test(id)||expected&&expected!==id||
    out.id!=null&&out.id!==id||!starPlugins.includes(plugin)||!matchingArgs(plugin,out.extra_args??[])||
    out.json_file&&!validReport(plugin,out.json_file)||out.output_file&&out.json_file&&out.output_file!==out.json_file.replace(/\.json$/,'.csv'))throw new Error('Invalid StarMem job receipt')
  const {output_root,image_path,memory_image,...receipt}=out
  return {...receipt,job_id:id}
}
const sessions=new Map();
const sparkScope=ctx=>JSON.stringify([ctx.caseId,ctx.workRoot,ctx.evidencePaths]);
async function useCapture(c,ctx,file,run){
  const source=await lstat(file);
  if(!source.isFile())throw new Error('Select a regular capture file');
  const scope=sparkScope(ctx);
  const identity=JSON.stringify([file,source.dev,source.ino,source.size,source.mtimeMs]);
  let session=sessions.get(scope);
  if(session?.identity!==identity){
    let attached;
    if(/\.(pcapng|pcap|cap)$/i.test(file)){
      // LovelySpark persists its analysis alongside the input and can keep WAL
      // files locked after disconnect. Give it a dedicated case-owned copy.
      const dir=await mkdtemp(join(await realpath(ctx.workRoot),'spark-'));
      const path=join(dir,'capture'+extname(file));
      await copyFile(file,path);
      ctx.signal?.throwIfAborted();
      attached=await c.call('analyze_pcap',{path,show_in_gui:false});
      // In 0.5.0 file_name is an opaque ID. The reopen descriptor binds
      // the session to a generation of the analysis database beside our copy.
      const db=attached?.reopen?.arguments?.db_path?.replace(/^\\\\\?\\/,'');
      if(!attached?.db_ready||attached.reopen?.tool!=='attach_capture'||typeof db!=='string'||!isAbsolute(db))
        throw new Error('LovelySpark capture identity or readiness mismatch');
      const rel=relative(dir,await realpath(db));
      if(isAbsolute(rel)||rel.startsWith('..')||!same(db,await realpath(db)))throw new Error('Unexpected LovelySpark database location');
    }else{
      attached=await withDatabase(ctx,file,db_path=>c.call('attach_capture',{db_path}),{retain:true});
    }
    if(attached?.ok!==true||!/^s-[a-f0-9]{16,64}$/i.test(attached.session_id))throw new Error('Failed to bind LovelySpark capture');
    session={identity,id:attached.session_id};
    sessions.set(scope,session);
  }
  try{
    const result=await run(session.id);
    if(result?.ok!==true)throw new Error('LovelySpark reported a query error');
    return result;
  }catch(e){sessions.delete(scope);throw e}
}

async function invokeMcp(id,c,tool,args,ctx) {
  const entry=publicTools(id,c).find(t=>t.name===tool);
  if(!entry)throw new Error('MCP tool not available to this case');
  const {inputSchema:raw}=c.tools.find(t=>t.name===entry.native);
  const props=raw.properties??{};
  const a={...args};
  assertSchema(entry.inputSchema.properties??{},a,entry.inputSchema.required);
  const run=async payload=>{
    assertSchema(props,payload,raw.required);
    return c.call(entry.native,payload);
  };
  if(id==='myos.mcp'){
    validateArgs(a);
    if(tool==='health_check_dbus')return run({...a,skipProbeCall:true});
    if(tool==='query_case_types'){
      const data=await run(a);
      return {count:data.count,types:data.types?.slice(0,100),truncated:data.count>100};
    }
    const {myosCaseId:caseId,myosMaterialId,myosPhone}=bindings(ctx);
    if(myosPhone&&tool==='query_computer_forensics_results_overview')throw Error('Select a registered computer material');
    if(!caseId||typeof caseId!=='string')throw new Error('Bind myosCaseId to the DSH case in settings.vendors.bindings');
    if(tool==='query_materials')return myosRows(ctx,await run({...a,caseId,statusOnly:true}));
    if(myosMaterialId&&tool==='query_computer_forensics_results_overview'){
      const lookup=c.tools.find(t=>['myos-forensics.query_materials','query_materials'].includes(t.name))
      if(!lookup||Object.keys(a).length)throw Error('Use the registered MYOS computer with no path arguments')
      myosRows(ctx,await c.call(lookup.name,{caseId,statusOnly:true}))
      return myosOverview(ctx,c,lookup.name,run)
    }
    const phone=tool==='query_phone_forensics_results_overview'
    if(phone&&myosMaterialId)a.caseMaterialId??=myosMaterialId
    if(myosMaterialId&&(phone?a.caseMaterialId!==myosMaterialId:(!needsDevice.has(tool)||a.materialId!==myosMaterialId)))
      throw new Error('Select the registered MYOS material and a device-specific operation');
    const m=c.tools.find(t=>t.name==='myos-forensics.query_materials'||t.name==='query_materials');
    if(!m)throw new Error('MYOS material lookup unavailable');
    const rows=myosRows(ctx,await c.call(m.name,{caseId,statusOnly:true}));
    if(needsDevice.has(tool)){
      const dbPath=await myosDatabase(ctx,a.evidenceIndex);
      if(!/[\\/]FSData\.mfs$/i.test(dbPath))throw new Error('Register the corresponding FSData.mfs as evidence');
      delete a.evidenceIndex;
      const device=c.tools.find(t=>t.name==='myos-forensics.query_device_info'||t.name==='query_device_info');
      if(!device)throw new Error('MYOS device lookup unavailable');
      const payload=bindMyos(ctx,{dbPath,materialId:a.materialId},rows,device.inputSchema.properties);
      assertSchema(device.inputSchema.properties,payload,device.inputSchema.required);
      const info=await c.call(device.name,payload);
      if(tool==='query_device_info')return info;
      const devices=info.devices??info.data?.devices;
      if(!Array.isArray(devices)||!devices.some(d=>[d.device_guid,d.deviceGuid].includes(a.deviceGuid)))throw new Error('MYOS device mismatch');
    }
    if(tool==='quick_search_files')a.limit??=50;
    if(tool==='query_computer_forensics_results_overview')a.sanitizePasswords=true;
    if(phone)return phoneOverview(ctx,c,rows,m.name,run,bindMyos(ctx,a,rows,props))
    return run(bindMyos(ctx,a,rows,props));
  }
  if(id==='lovelymem.mcp'){
    if(tool==='list_starmem_plugins'){
      validateArgs(a);
      const d=await run({os:'all',...a});
      return {engine:d.engine,enabled:d.enabled,total:d.total,offset:d.offset,returned:d.returned,
        truncated:d.truncated,next_offset:d.next_offset,plugins:d.plugins};
    }
    const before=await c.call('get_case_context',{});
    const subject=await memorySubject(before,ctx)
    const unchanged=async()=>{
      const after=await memorySubject(await c.call('get_case_context',{}),ctx)
      if(after.generation!==subject.generation||!same(subject.image,after.image))throw new Error('LovelyMem subject changed')
    }
    if(tool==='get_case_context')return {evidenceIndex:subject.index,generation:subject.generation,os:before.current_image_os,
      outputAvailable:before.output?.available===true,analysis:before.permissions?.analysis===true}
    const key=JSON.stringify([ctx.caseId,ctx.workRoot,subject.image,subject.generation,ctx.evidenceHashes?.[subject.index]])
    if(['submit_starmem_job','get_starmem_job'].includes(tool)){
      validateArgs(a)
      let out
      if(tool==='submit_starmem_job'){
        if(!starPlugins.includes(a.plugin)||before.permissions?.analysis!==true)throw new Error('Only approved memory information queries are supported')
        const os=a.plugin.split('.')[0]
        const list=await c.call('list_starmem_plugins',{os,plugin:a.plugin})
        if(!list.enabled||!list.plugins?.some(p=>p.name===a.plugin&&p.requires_args===false))throw new Error('StarMem plugin unavailable')
        if(before.current_image_os&&before.current_image_os!=='unknown'&&String(before.current_image_os).toLowerCase()!==os)
          throw new Error('StarMem operating system mismatch')
        await unchanged()
        out=await run({...a,extra_args:fixedArgs(a.plugin)})
        await unchanged()
        out=memoryReceipt(out,subject,a.plugin)
        memoryJobs.set(out.job_id,{key,plugin:a.plugin})
        while(memoryJobs.size>128)memoryJobs.delete(memoryJobs.keys().next().value)
      }else{
        const job=memoryJobs.get(a.job_id)
        if(job?.key!==key)throw new Error('Use the StarMem job ID returned for this subject in this session')
        out=await run(a)
        await unchanged()
        out=memoryReceipt(out,subject,job.plugin,a.job_id)
      }
      if(out.state==='completed'&&out.json_file)memoryJobs.get(out.job_id).report=out.json_file
      return out
    }
    // LovelyMem's default output tree is global. Permit exactly the verified
    // report returned by this case's finished information or process job. Never
    // treat its parent folder as case evidence or list unrelated sessions.
    const fileJob=[...memoryJobs.values()].reverse().find(j=>j.key===key&&matchJobFile(j,tool,a))
    if(fileJob)return scopedMemoryFile({job:fileJob,subject,before,c,tool,a,run,unchanged,signal:ctx.signal})
    const report=tool==='query_starmem_report'&&a.path
    const job=[...memoryJobs.values()].reverse().find(j=>j.key===key&&j.report&&
      (report===j.report||tool==='list_starmem_artifacts'&&a.plugin===j.plugin))
    if(job){
      const {path,pointer,...params}=a
      validateArgs(params)
      if(pointer!==undefined&&(typeof pointer!=='string'||!/^([/][\w.-]+){0,12}$/.test(pointer)||pointer.length>256))throw new Error('Invalid report pointer')
      if(tool==='list_starmem_artifacts'&&Object.keys(a).some(k=>!['plugin','limit','offset','expected_snapshot'].includes(k)))
        throw new Error('Only the selected system-information report is available')
      const processes=job.plugin===processPlugin
      const criteria=tool==='list_starmem_artifacts'?a:{plugin:job.plugin,limit:1}
      const listing=await c.call('list_starmem_artifacts',processes?{...criteria,arguments:fixedArgs(job.plugin)}:criteria)
      assertMemoryIdentity(listing,subject)
      if(listing.total!==1||listing.truncated||listing.artifacts?.length!==1||
         listing.artifacts[0].plugin!==job.plugin||listing.artifacts[0].json_file!==job.report||
         !matchingArgs(job.plugin,listing.artifacts[0].arguments??[])||listing.scan?.content_validations!==1||listing.scan?.unverified_files!==0)
        throw new Error('StarMem report unavailable or ambiguous')
      await unchanged()
      const {memory_image,output_root,...page}=listing
      if(tool==='list_starmem_artifacts')return page
      if(job.sha256&&a.expected_sha256&&job.sha256!==a.expected_sha256)throw new Error('StarMem report digest changed')
      const query=processes?processQuery(a):a
      const data=await run(job.sha256?{...query,expected_sha256:job.sha256}:query)
      await unchanged()
      assertMemoryIdentity(data,subject,job.plugin)
      if(data.path!==job.report||!matchingArgs(job.plugin,data.arguments??[])||data.arguments_truncated===true||!/^[a-f0-9]{64}$/.test(data.sha256)||
        (job.sha256??a.expected_sha256??data.sha256)!==data.sha256)throw new Error('StarMem report mismatch')
      job.sha256=data.sha256
      job.build=listing.build_id
      if(processes)return verifiedProcesses({job,subject,before,data,query,unchanged,signal:ctx.signal})
      const {image_path,output_root:dir,...result}=data
      if(job.plugin==='linux.info'&&data.complete!==true){
        Object.assign(result,await linuxFields({job,subject,before,data,unchanged,signal:ctx.signal}))
      }
      return result
    }
    const identity=await checkMem(before,ctx);
    const {path,...safe}=a;
    validateArgs(safe);
    await checkTree(identity.root,ctx.signal);
    if(path!=null) {
      if(typeof path!=='string'||path.includes(':')||path.includes('\\')||isAbsolute(path)||path.split('/').includes('..'))throw new Error('Use a relative output path');
      const target=await realpath(resolve(identity.root,path));
      const rel=relative(identity.root,target);
      if(rel.startsWith('..')||isAbsolute(rel))throw new Error('Output path escapes this case');
    }
    if('source' in props)a.source='output';
    const native=await run(a);
    const reply=tool==='search_files'?await completeLongSearch({reply:native,a,identity,c,signal:ctx.signal}):native;
    const after=await checkMem(await c.call('get_case_context',{}),ctx);
    if(identity.generation!==after.generation||!same(identity.root,after.root)||!same(identity.image,after.image))throw new Error('LovelyMem case changed during request');
    return reply;
  }
  validateArgs(a);
  const file=await choose(ctx,a.evidenceIndex);
  delete a.evidenceIndex;
  return useCapture(c,ctx,file,session_id=>run({...a,session_id}));
}
function diagnostic(e){
  if(e.code==='lovelymem_mismatch'||e.code==='service_offline')return e.code;
  if(e.message==='license_required')return 'license_required';
  if(e.code==='ENOENT')return 'missing_file';
  if(e.cause?.code==='ECONNREFUSED')return 'service_offline';
  if(e.cause?.code==='ETIMEDOUT'||e.name==='TimeoutError')return 'connection_timeout';
  if(e.message?.startsWith('MCP HTTP '))return e.message;
  if(e.name==='SyntaxError')return 'invalid_vendor_response';
  return 'probe_failed';
}
async function operation(backend,action,args,ctx){
  const {id}=backend,paths=pathsFor(ctx);
  if(action==='close'){
    if(id==='lovelycarve.cli') {bound(ctx);await releaseCarve(ctx)}
    if(id==='lovelyspark.mcp') {bound(ctx);sessions.delete(sparkScope(ctx))}
    if(id==='lovelymem.mcp'){
      bound(ctx)
      for(const [k,v] of memoryJobs)if(JSON.parse(v.key)[0]===ctx.caseId)memoryJobs.delete(k)
    }
    return {backend:id,closed:true};
  }
  if(action==='call')bound(ctx);
  ctx.signal?.throwIfAborted();
  let c;
  try{
    if(allowed[id])c=await openMcp(id,paths,ctx.signal);
    if(action==='call'){
      const params=args.arguments??{};
      if(!args.tool||typeof params!=='object'||Array.isArray(params)||JSON.stringify(params).length>65536)throw new Error('Invalid tool or arguments');
      const data=c?await invokeMcp(id,c,args.tool,params,ctx):await cliCall(id,paths,args.tool,params,ctx);
      let evidenceEligible=evidenceTools.has(args.tool)
      if(args.tool==='thunder.third-party'&&!data.complete)
        evidenceEligible=!!(data.components?.versionCount||data.components?.namespaces?.length)
      if(args.tool==='query_phone_forensics_results_overview'&&data.statistics?.statisticsFile==='missing')
        evidenceEligible=Object.keys(data.statistics.counts).length>0
      if(args.tool==='query_starmem_report'&&data.reportedFields)evidenceEligible=Object.keys(data.reportedFields).length>0
      return {backend:id,tool:args.tool,caseId:ctx.caseId,evidenceEligible,result:clean(data)};
    }
    const catalog=c?{tools:publicTools(id,c),nativeCount:c.tools.length}:await cliCatalog(id,paths,ctx.signal,args.tool);
    if(action==='schema')return page(id,catalog,args);
    const status={...backend,state:catalog.tools.length?(c?'schema_verified':'located'):'unavailable',
      serviceVersion:c?.info?.version,components:catalog.components,nativeCount:catalog.nativeCount,
      callableCount:catalog.tools.length,sampleVerified:false};
    if(id==='honglian.cli'&&catalog.components.includes('thunder')){
      try{await thunderHealth(ctx,paths);status.thunderState='ready'}
      catch{ctx.signal?.throwIfAborted();status.thunderState='service_offline'}
    }
    if(id==='myos.mcp') {
      try {
        const health=catalog.tools.find(t=>t.name==='health_check_dbus');
        if(!health)throw new Error();
        const ping=await c.call(health.native,{skipProbeCall:true});
        status.dbus=ping?.ok===false||ping?.success===false?'unavailable':'responded';
      }catch{ctx.signal?.throwIfAborted();status.dbus='unavailable'}
      try{
        const q=catalog.tools.find(t=>t.name==='query_case_types');
        if(q)status.caseTypes=(await c.call(q.native,{})).count;
      }catch{ctx.signal?.throwIfAborted()}
    }
    if(id==='lovelymem.mcp'){
      try{
        const d=await c.call('list_starmem_plugins',{os:'all',limit:1});
        status.starmemPlugins=d.total;
        status.starmemEnabled=d.enabled===true;
        status.memoryAttached=!!(await c.call('get_case_context',{}))?.memory_image;
      }catch{ctx.signal?.throwIfAborted()}
    }
    if(id==='lovelycarve.cli' && catalog.tools.length)status.state='catalog_verified';
    return status;
  }catch(e){
    ctx.signal?.throwIfAborted();
    if(action==='status')return {...backend,state:'unavailable',reason:diagnostic(e),sampleVerified:false};
    if(e instanceof SyntaxError || e instanceof TypeError || e.code==='ENOENT')throw new Error(id+': '+diagnostic(e));
    throw e;
  }finally{await c?.close()}
}

export async function vendor(action,args={},context={}) {
  if(action==='list')return {backends:structuredClone(backends)};
  if(!['status','schema','call','close'].includes(action))throw new Error('Unknown backend action');
  if(!args.backend&&action==='status'){
    const rows=await Promise.allSettled(backends.map(b=>serial(b.id,()=>operation(b,action,args,context))));
    context.signal?.throwIfAborted();
    return {backends:rows.map((r,i)=>r.status==='fulfilled'?r.value:{...backends[i],state:'unavailable',reason:'probe_failed'})};
  }
  const name=String(args.backend).toLowerCase();
  const b=backends.find(x=>x.id===name||x.id.split('.')[0]===name);
  if(!b)throw new Error('Unknown backend');
  return serial(b.id,()=>operation(b,action,args,context));
}
export async function closeVendors(){
  await Promise.allSettled([...locks.values()]);
  sessions.clear();memoryJobs.clear();
  await releaseCarve();
}
