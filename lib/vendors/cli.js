import {thunderHealth,readThunder} from './thunder.js';
import { gesBinding, readGesMaterial, resolveGesUrl } from './ges-path.js';
import { fileIdentity, withReadGuard } from '../vm/guard.js';
import { join, relative } from 'node:path';
import { mkdtemp, realpath, lstat, open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { assertSchema, choose, same, validateArgs, checkTree, withDatabase } from './binding.js';
import { lines, requestId, runCli } from './transport.js';

const sessions=new Map();
const ewfAnalyzer='org.ljnljn.ewf-header/ewf_header'
const lcRead=[
  'images list','images get','images os detect','tasks wait','tasks get','tasks list','indexes list',
  'files list','files get','files text get','files read','files hash','files search','files sqlite get',
  'files sqlite rows list','analysis records list','analysis runs get','analysis tree get',
  'plugins functions list','plugins systems list','files export'
];
const object=(properties={},required=[])=>({type:'object',additionalProperties:false,properties,required});
const integer={type:'integer',minimum:0}, str={type:'string'};
const index={...integer,description:'Registered evidence number (0-based)'};
const page={type:'integer',minimum:1,maximum:200};
const gesTools={
  'thunder.health':object(),
  'thunder.detail':object({evidenceIndex:index}),
  'thunder.permissions':object({evidenceIndex:index}),
  'thunder.third-party':object({evidenceIndex:index}),
  'sqlite.inspect':object({evidenceIndex:index}),
  'sqlite.tables':object({evidenceIndex:index}),
  'sqlite.rows':object({evidenceIndex:index,table:str,page:{type:'integer',minimum:1},pageSize:page},['table']),
  'ges.evidences':object(),
  'ges.partitions':object({eid:integer},['eid']),
  'ges.tasks':object({eid:integer,offset:integer,limit:page},['eid']),
  'ges.list':object({path:str,offset:integer,limit:page},['path']),
  'ges.read':object({path:str,offset:integer,limit:page},['path'])
};
export function pathsFor(ctx) {
  const p=ctx?.settings?.vendors?.paths??{};
  const programs=process.env.ProgramFiles||'C:/Program Files';
  const root=p.honglianRoot || join(programs,'Honglian');
  return {
    myos:p.myos||join(programs,'MYOS/Client/tools/mcp/myos_mcp_server.exe'),
    lovelymem:p.lovelymem,
    lovelycarve:p.lovelycarve||join(programs,'LovelyCarve/lovelycarve-cli.exe'),
    ges:join(root,'GoldenEyesV4/Python311/python.exe'),
    pyplugin:join(root,'GoldenEyesV4/pyplugin'),
    thunder:join(root,'APPAnalysis/skills/bin/hlapp.exe'),
    sqlite:join(root,'DatabaseRecovery/skills/sqlite-view-data/sqlite-view-data-cli.exe')
  };
}
function gesPrefix(p) {
  return ['-I','-B','-X','utf8','-W','ignore::Warning:requests','-c',
    'import sys; sys.path.insert(0,sys.argv.pop(1)); from pygesclient.ges_cli.main import main; sys.exit(main())',
    p.pyplugin,'--app','goldeneyes','--connection-mode','standalone','--no-daemon'];
}
export async function cliCatalog(id,p,signal,tool) {
  if(id==='honglian.cli') {
    const checks=[];
    if(!tool||tool.startsWith('ges.'))try {
      const text=await runCli(p.ges,[...gesPrefix(p),'--help'],signal);
      if(['case','evidence','task','read'].every(k=>text.includes(k)))checks.push('ges');
    }catch{signal?.throwIfAborted()}
    for(const key of ['sqlite','thunder']){
      if(tool&&!tool.startsWith(key+'.'))continue;
      try {if((await lstat(p[key])).isFile())checks.push(key)}catch{}
    }
    return {nativeCount:null,components:checks,tools:Object.entries(gesTools).filter(([n])=>checks.includes(n.split('.')[0])).map(([name,inputSchema])=>({name,inputSchema}))};
  }
  const names=JSON.parse(await runCli(p.lovelycarve,['-q','schema','--list'],signal)).map(r=>r.command.replace(/^lovelycarve-cli /,''));
  const tools=names.filter(n=>lcRead.includes(n)||n==='images open'||n==='plugins tasks create').map(name=>({name}));
  const match=tools.find(row=>row.name===tool);
  if(match) {
    if(tool==='images open')match.inputSchema=object({evidenceIndex:index});
    else if(tool==='plugins tasks create'){
      match.inputSchema=object({function:{type:'string',enum:[ewfAnalyzer]},path:str},['function','path'])
      match.description='Parse a virtual E01 file header in the current image. Use tasks wait, then analysis tree get.'
    }
    else {
      const detail=JSON.parse(await runCli(p.lovelycarve,['-q','schema',...tool.split(' ')],signal));
      const fields=(detail.requestBodyFields??[]).filter(f=>!f.sensitive&&!['imageId','key','destination','searchId','query','regex','orderBy','nodeId','parentId'].includes(f.name));
      match.inputSchema=object(Object.fromEntries(fields.map(f=>[f.name,{description:f.description,...(f.enum?{enum:f.enum}:{}),...(f.schema||{})}])),fields.filter(f=>f.required).map(f=>f.name));
      if(tool==='files hash'&&match.inputSchema.properties.algos){
        match.inputSchema.properties.algos={type:'array',items:{type:'string',enum:hashAlgorithms},minItems:1,maxItems:4,uniqueItems:true}
      }
      if(tool==='files read'){
        const p=match.inputSchema.properties
        p.offset={type:'integer',minimum:0}
        p.length={type:'integer',minimum:1,maximum:65536,default:4096}
        match.inputSchema.required=['path']
      }
      match.description=detail.summary;
    }
  }
  return {nativeCount:names.length,tools};
}
const sessionKey=ctx=>JSON.stringify([ctx.caseId,ctx.workRoot,ctx.evidencePaths]);
const hashAlgorithms=['md5','sha1','sha256','sm3']
export function carveAlgos(value){
  const v=typeof value==='string'?[value]:value
  if(!Array.isArray(v)||!v.length||v.length>4||v.some(x=>!hashAlgorithms.includes(x))||new Set(v).size!==v.length)
    throw new Error('Select one or more distinct supported algorithms')
  return v
}
async function send(s,command,args,signal) {
  const r=await s.proc.exchange({id:requestId(),command,args,withSource:command!=='files read'},signal);
  if(r.error)throw new Error('LovelyCarve '+command+' failed: '+String(r.error.code).slice(0,60));
  if(!Object.hasOwn(r,'result'))throw new Error('LovelyCarve incomplete response');
  return r.result;
}
export async function releaseCarve(ctx) {
  const list=ctx?[sessionKey(ctx)]:[...sessions.keys()];
  for(const key of list){
    const s=sessions.get(key);
    if(!s)continue;
    sessions.delete(key);
    try{ if(!s.proc.closed)await send(s,'cases close',{},AbortSignal.timeout(2000)) }
    finally{await s.proc.close()}
  }
}
async function carve(ctx,p,tool,params) {
  const key=sessionKey(ctx);
  const {signal}=ctx;
  let s=sessions.get(key);
  if(s?.proc.closed){sessions.delete(key);s=null}
  if(tool==='images open'){
    if(Object.hasOwn(params,'path'))throw new Error('Select an evidence index instead of a host path');
    const file=await choose(ctx,params.evidenceIndex);
    const tree=(await lstat(file)).isDirectory();
    if(tree)await checkTree(file,signal);
    if(s?.file===file)return {reused:true,image:s.info};
    if(s)await releaseCarve(ctx);
    const dir=await mkdtemp(join(await realpath(ctx.workRoot),'lovelycarve-'));
    const proc=lines(p.lovelycarve,['-q','session','--jobs','1'],dir);
    s={proc,file,dir,tree};
    try {
      const opened=await send(s,'cases create',{dir:join(dir,'case'),name:'DSH-'+requestId().slice(0,8)},signal);
      s.nativeId=opened.result?.id;
      s.info=await send(s,'images open',{path:file},signal);
      if(!s.nativeId||s.info.source?.caseId!==s.nativeId||!same(s.info.result?.path,file))
        throw new Error('LovelyCarve case or evidence mismatch');
      sessions.set(key,s);
      return s.info;
    } catch(e){await proc.close();throw e}
  }
  if(!s)throw new Error('No active image in this case. Use images open first.');
  if(s.tree&&(tool.startsWith('files ')||tool==='plugins tasks create'))await checkTree(s.file,signal);
  const {path,...args}=params;
  validateArgs(args);
  if(path!=null) {
    if(typeof path!=='string'||path.length>1000|| !/^\/(?!\/)/.test(path)||/[\\\0\r\n]/.test(path)||/(^|\/)\.\.(\/|$)/.test(path)||path.includes('://'))throw new Error('Expected a virtual image path');
    args.path=path;
  }
  for(const k of ['length','maxBytes'])if(k in args && (!Number.isSafeInteger(args[k])||args[k]<1||args[k]>65536))throw new Error('Read at most 65536 bytes per call');
  // The engine can resolve some node IDs as paths or as references into
  // container backing stores. Traverse via virtual paths from the opened image.
  if(args.nodeId!=null || args.parentId!=null)throw new Error('Use a virtual image path, not an unverified node id');
  if(tool==='plugins tasks create'){
    if(!path||!/[/][^/]+\.(e01|ewf)$/i.test(path)||args.function!==ewfAnalyzer)throw new Error('Only an E01 virtual file header is supported')
    const entry=await send(s,'files get',{path},signal)
    const node=entry.result
    if(entry.source?.caseId!==s.nativeId||!same(entry.source?.evidencePath,s.file)||entry.source?.imageId!==s.info.result.id||
       node?.kind!=='file'||!node.id||node.path!==path||node.linkTarget||node.indexOnly||node.deleted||
       node.name!==path.split('/').at(-1))throw new Error('Unverified E01 node')
    const plugins=await send(s,'plugins functions list',{},signal)
    const fn=plugins.result?.find(f=>f.function===ewfAnalyzer)
    if(fn?.scope!=='files'||fn.pluginId!=='org.ljnljn.ewf-header'||!fn.extensions?.includes('e01')||
       fn.analyzer!=='ewf_header'||fn.options?.length)throw new Error('Compatible EWF metadata parser unavailable')
    s.headerJobs??=new Map()
    if(s.headerJobs.has(node.id))return {...s.headerJobs.get(node.id),reused:true}
    const created=await send(s,tool,{function:ewfAnalyzer,nodeId:node.id,fileName:node.name},signal)
    const task=created?.result?.task
    if(created.source?.caseId!==s.nativeId||task?.info?.imageId!==s.info.result.id||task.name!==ewfAnalyzer||
        !Number.isSafeInteger(task.id))throw new Error('EWF task identity not confirmed. Check tasks list before retrying')
    const out={source:created.source,result:{created:created.result.created,taskId:'plugin:'+task.id,function:task.name,path}}
    s.headerJobs.set(node.id,out)
    return out
  }
  if(['analysis records list','analysis runs get'].includes(tool)){
    const tree=await send(s,'analysis tree get',{},signal)
    const match=nodes=>Array.isArray(nodes)&&nodes.some(x=>x.imageId===s.info.result.id&&x.runId===args.runId&&
      (tool==='analysis runs get'||x.artifactType===args.recordType)||match(x.children))
    if(tree.source?.caseId!==s.nativeId||!match(tree.result))throw new Error('Use a run and record type from this image analysis tree')
  }
  if(tool==='files read'){
    // This CLI emits raw bytes only without --with-source. Bracket the read by
    // native metadata calls on the very same session and verify file identity.
    const offset=args.offset??0,length=args.length??4096
    if(!path||!Number.isSafeInteger(offset)||offset<0)throw new Error('Invalid file read')
    const metadata=async()=>{
      const x=await send(s,'files get',{path},signal)
      if(x.source?.caseId!==s.nativeId||!same(x.source?.evidencePath,s.file)||x.source?.imageId!==s.info.result.id||
         x.result?.kind!=='file'||!x.result.id||x.result.path!==path||!Number.isSafeInteger(x.result.size)||
         x.result.size<offset||x.result.indexOnly||x.result.linkTarget)throw new Error('LovelyCarve byte source not verified')
      return x
    }
    const before=await metadata()
    const amount=Math.min(length,before.result.size-offset)
    const bytes=amount?await send(s,tool,{path,offset,length:amount},signal):{data:'',encoding:'hex'}
    const after=await metadata()
    if(before.result.id!==after.result.id||before.result.size!==after.result.size||before.source.nodeId!==after.source.nodeId||
       bytes.encoding!=='hex'||typeof bytes.data!=='string'||bytes.data.length!==amount*2||!/^[0-9a-f]*$/i.test(bytes.data))
      throw new Error('LovelyCarve file changed or truncated')
    const sha256=createHash('sha256').update(Buffer.from(bytes.data,'hex')).digest('hex')
    return {source:{...before.source,operationId:'files.read',metadataChecked:true},result:{offset,length:amount,encoding:'hex',data:bytes.data,sha256}}
  }
  if(tool==='files export'){
    if(!path||path==='/')throw new Error('Select one virtual file to export');
    const entry=await send(s,'files get',{path},signal);
    if(entry?.result?.kind!=='file')throw new Error('Only individual regular image files can be exported');
    args.destination=join(await mkdtemp(join(await realpath(ctx.workRoot),'lc-export-')),'file.bin');
  }
  const result=await send(s,tool,args,signal);
  if(result?.source?.caseId && result.source.caseId!==s.nativeId)throw new Error('LovelyCarve case changed');
  if(result?.source?.evidencePath&&!same(result.source.evidencePath,s.file))throw new Error('LovelyCarve evidence changed');
  if(args.destination) {
    const stat=await lstat(args.destination);
    if(!stat.isFile()||!same(await realpath(args.destination),args.destination))throw new Error('Exported file invalid');
    const h=createHash('sha256'), fd=await open(args.destination,'r');
    try{for await(const chunk of fd.createReadStream())h.update(chunk)}finally{await fd.close()}
    return {source:result.source,path:relative(ctx.workRoot,args.destination),sha256:h.digest('hex'),bytes:stat.size};
  }
  return result;
}

async function honglian(ctx,p,tool,params){
  if(tool==='thunder.health')return thunderHealth(ctx,p);
  if(tool.startsWith('thunder.'))return readThunder(ctx,p,tool,params.evidenceIndex);
  if(tool.startsWith('sqlite.')){
    const file=await choose(ctx,params.evidenceIndex);
    const fd=await open(file,'r');
    const header=Buffer.alloc(16);
    try{await fd.read(header,0,16,0)}finally{await fd.close()}
    if(header.toString('ascii')!=='SQLite format 3\0')throw new Error('Expected an unencrypted SQLite database');
    return withDatabase(ctx,file,async copy=>{
    const argv=[tool.slice(7),'--path',copy];
    if(tool==='sqlite.rows'){
      if(!/^[\p{L}_][\p{L}\p{N}_ -]{0,199}$/u.test(params.table) || (params.page??1)<1)throw new Error('Invalid table or page');
      argv.push('--table',params.table,'--page',String(params.page??1),'--page-size',String(params.pageSize??20));
    }
    const messages=(await runCli(p.sqlite,argv,ctx.signal,ctx.workRoot)).split(/\r?\n/).map(line=>JSON.parse(line));
    if(messages.at(-1)?.type!=='result')throw new Error('No successful SQLite result');
    return messages.at(-1);
    });
  }
  const subject=gesBinding(ctx);
  const key=ctx.evidenceIdentities?.[0];
  if(!key)return queryGes(ctx,p,tool,params,subject);
  if(ctx.evidencePaths.length!==1||ctx.evidenceHashes?.[0]!==null)throw new Error('Invalid GoldenEyes source');
  const file=await choose(ctx);
  return withReadGuard([file],async (guard,loss)=>{
    const signal=ctx.signal?AbortSignal.any([ctx.signal,loss]):loss;
    if(await fileIdentity(file)!==key)throw new Error('GoldenEyes source changed');
    const result=await queryGes({...ctx,signal},p,tool,params,subject);
    await guard.assertHeld();
    if(await fileIdentity(file)!==key)throw new Error('GoldenEyes source changed');
    return result;
  });
}
async function queryGes(ctx,p,tool,params,subject){
  const {gesCid:cid,gesEid:pin}=subject;
  if(!/^[0-9a-z_-]{1,64}$/i.test(String(cid??'')))throw new Error('Bind the case to an open local GoldenEyes case ID first');
  const run=(...args)=>runCli(p.ges,[...gesPrefix(p),...args],ctx.signal,ctx.workRoot);
  const url=await resolveGesUrl(subject,ctx.evidencePaths,run);
  const execute=(...args)=>run('--cid',String(cid),'--ges-url',url,...args);
  async function inspect(){
    const data=JSON.parse(await execute('evidence','ls','--json'));
    const all=[data,data?.evidences,data?.data,data?.items,data?.data?.evidences].find(Array.isArray);
    const rows=pin==null?all:all?.filter(r=>String(r.eid)===String(pin));
    if(pin!=null&&rows?.length!==1)throw new Error('GoldenEyes evidence ID not unique or missing');
    if(subject.gesCaseNumber&&!same(rows?.[0]?.path,subject.file))throw new Error('GoldenEyes evidence ID does not match this image');
    if(pin==null&&(data.source_complete===false||data.next_offset!=null||data.total>rows?.length))throw new Error('GoldenEyes evidence list incomplete');
    if(!rows?.length || rows.some(r=>!ctx.evidencePaths.some(p=>same(p,r?.path))))throw new Error('GoldenEyes evidence list differs from this case');
    for(const r of rows){
      const path=await choose(ctx,ctx.evidencePaths.findIndex(p=>same(p,r.path)));
      if((await lstat(path)).isDirectory())await checkTree(path,ctx.signal);
    }
    return rows;
  }
  const evidence=await inspect();
  if(tool==='ges.evidences')return evidence;
  let output;
  if(tool==='ges.list'||tool==='ges.read'){
    if(pin!=null){
      output=await readGesMaterial(execute,{cid,eid:pin,file:evidence[0].path},tool,params)
    }else{
      if(!/^\/(case|evidence_mounts)\//.test(params.path)||/[\x00-\x1f\\%]|\.\./.test(params.path))throw new Error('Expected a read-only GES virtual path');
      output=tool==='ges.list'?await execute('ls',params.path,'--offset',String(params.offset??0),'--limit',String(params.limit??50)):
        await execute('read',params.path,'--offset',String(params.offset??0),'--limit',String(params.limit??20));
    }
  } else {
    if(!evidence.some(row=>String(row.eid)===String(params.eid)))throw new Error('Select an evidence ID from ges.evidences');
    const cmd=tool==='ges.tasks'?['task','ls','--offset',String(params.offset??0),'--limit',String(params.limit??50)]:['evidence','partitions'];
    output=JSON.parse(await execute(...cmd,'--eid',String(params.eid),'--json'));
    if(String(output.eid)!==String(params.eid)||String(output.cid)!==String(cid))throw new Error('GoldenEyes result scope changed');
  }
  await inspect();
  return output;
}
export async function cliCall(id,p,tool,params,ctx) {
  if(id==='lovelycarve.cli'&&tool==='files hash'&&params.algos!==undefined)params={...params,algos:carveAlgos(params.algos)}
  const {path,...nonPath}=params;
  validateArgs(nonPath);
  if(tool==='images open'&&path!=null)throw new Error('Select an evidence index instead of a host path');
  if(tool==='images open'||tool.startsWith('sqlite.'))await choose(ctx,params.evidenceIndex);
  const schemas=await cliCatalog(id,p,ctx.signal,tool);
  const found=schemas.tools.find(r=>r.name===tool);
  if(!found?.inputSchema)throw new Error('Unsupported CLI operation or missing vendor');
  assertSchema(found.inputSchema.properties,params,found.inputSchema.required);
  return id==='lovelycarve.cli'?carve(ctx,p,tool,params):honglian(ctx,p,tool,params);
}
