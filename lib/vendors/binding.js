import { isAbsolute, relative, resolve, join, basename, dirname } from 'node:path';
import { realpath, lstat, opendir, mkdtemp, copyFile, rm } from 'node:fs/promises';

export async function withDatabase(ctx,file,callback,{retain=false}={}) {
  if(!/\.(sqlite3?|db|db3)$/i.test(file))throw new Error('Register a SQLite database first');
  const dir=await mkdtemp(join(await realpath(ctx.workRoot),'vendor-db-'));
  const dest=join(dir,'snapshot.db');
  try{
    await copyFile(file,dest);
    for(const suffix of ['-wal','-shm','-journal']){
      let st;
      try{st=await lstat(file+suffix)}catch(e){if(e.code==='ENOENT')continue;throw e}
      if(!st.isFile()||st.nlink!==1||!same(await realpath(file+suffix),file+suffix))throw new Error('Untrusted database companion');
      await copyFile(file+suffix,dest+suffix);
    }
    return await callback(dest);
  }finally{if(!retain)await rm(dir,{recursive:true,force:true,maxRetries:3})}
}

const protectedPath=/(?:^|[\\/])(?:\.git|\.dsh(?:-forensics)?|\.codex|\.ssh|\.aws|\.env(?:\.[^\\/]*)?)(?:[\\/]|$)/i;
export async function checkTree(root,signal) {
  const queue=[root];
  while(queue.length) {
    signal?.throwIfAborted();
    const dir=queue.pop();
    for await(const entry of await opendir(dir)) {
      const path=join(dir,entry.name);
      if(protectedPath.test(entry.name)||entry.isSymbolicLink())throw new Error('Evidence directory contains a link or protected entry');
      if(entry.isDirectory())queue.push(path);
      else if(!entry.isFile()||(await lstat(path)).nlink!==1)throw new Error('Expected single-link regular input files');
    }
  }
}

export function bindings(ctx){
  const vendors=ctx.settings?.vendors
  const pin=vendors?.bindings?.[ctx.caseId]
  if(pin)return pin
  if(ctx.evidencePaths?.length!==1||!Array.isArray(vendors?.subjects))return {}
  const match=vendors.subjects.filter(s=>same(s.file,ctx.evidencePaths[0])&&
    /^[a-f0-9]{64}$/.test(s.sha256)&&s.sha256===ctx.evidenceHashes?.[0])
  if(match.length>1)throw new Error('Ambiguous vendor subject')
  return match[0]??{}
}
export function myosRows(ctx,data){
  const pin=bindings(ctx)
  if(!pin.myosMaterialId)return data
  const rows=data?.materials?.filter(r=>r.materialId===pin.myosMaterialId &&
    typeof r.name==='string'&&ctx.evidencePaths.some(f=>basename(f).toLowerCase()===r.name.toLowerCase()))
  if(rows?.length!==1||data.caseId!==pin.myosCaseId)throw new Error('MYOS material or case changed')
  return {caseId:data.caseId,count:1,materials:rows}
}
export async function myosDatabase(ctx,index){
  const pin=bindings(ctx)
  const source=await choose(ctx,index)
  if(!pin.myosDbFile)return source
  const db=pin.myosDbFile
  if(!pin.myosMaterialId||!same(pin.file,source)||!same(await realpath(db),db)||
     basename(dirname(dirname(db))).toLowerCase()!==basename(source).toLowerCase()||
     protectedPath.test(db)||/^(\\\\|\/\/)/.test(db)||db.slice(2).includes(':')||
     !/[\\/]data[\\/]FSData\.mfs$/i.test(db))throw new Error('MYOS database changed or not scoped to this image')
  const st=await lstat(db)
  if(!st.isFile()||st.nlink!==1)throw new Error('Invalid MYOS database')
  return db
}
export function same(a,b){
  return typeof a==='string' && typeof b==='string' && isAbsolute(a) && isAbsolute(b) && relative(resolve(a),resolve(b))==='';
}
export function bound(ctx){
  if(!ctx?.caseId||!isAbsolute(ctx.workRoot??'')||!Array.isArray(ctx.evidencePaths)||!ctx.evidencePaths.length)
    throw new Error('Bind a case, workRoot and evidence before using a vendor tool');
}
export async function choose(ctx,index=0) {
  if(!Number.isSafeInteger(index)||index<0||index>=ctx.evidencePaths.length)throw new Error('Invalid evidence index');
  const source=ctx.evidencePaths[index];
  if(!isAbsolute(source)||/^(\\\\|\/\/)/.test(source)||source.slice(2).includes(':'))throw new Error('Only registered local file paths are allowed');
  const canonical=await realpath(source);
  if(!same(canonical,source)||protectedPath.test(canonical))throw new Error('Evidence path changed or protected');
  const st=await lstat(canonical);
  if(!st.isDirectory()&&(!st.isFile()||st.nlink!==1))throw new Error('Expected a single-link regular input file');
  return canonical;
}
const sensitive=/^(pass(word|wd)?s?|token|accessToken|secret|credentials?|passwordHash|nthash|authorization|cookies?|api[_-]?key|private[_-]?key|keyHex|密码|口令)$/i;
export function clean(value,depth=0) {
  if(depth>25)return '[depth limit]';
  if(typeof value==='string')return value.replace(/\b(Bearer)\s+\S+/gi,'$1 [hidden]');
  if(Array.isArray(value))return value.map(x=>clean(x,depth+1));
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).filter(([k])=>!sensitive.test(k)).map(([k,v])=>[k,clean(v,depth+1)]));
  return value;
}
export function validateArgs(obj,depth=0){
  if(depth>8||!obj||typeof obj!=='object'||(!depth&&Array.isArray(obj)))throw new Error('Expected a bounded argument object');
  for(const [key,value] of Object.entries(obj)){
    if(sensitive.test(key)||/^(?:constructor|__proto__|prototype|source|session_id|session|imageId|db|dest|target|command|argv|cmd|query_sql|sql|shell|program|token|url|uri|allow_network|filename|workspace|allow_write|output|materials)$|(?:path|paths|folder|directory|dir|root)$/i.test(key))
      throw new Error('Unexpected path or protected argument: '+key);
    if(value!==null&&typeof value==='object'){validateArgs(value,depth+1);continue}
    if(typeof value==='string'&&(value.length>4096||/(?:[a-z]+:\/|\\|^\/|(?:^|\/)\.\.(?:\/|$)|[\0\r\n])/i.test(value)))
      throw new Error('Host path or invalid argument');
    if(/^(?:limit|pageSize|page_size|count|rows)$/i.test(key)&&(!Number.isSafeInteger(value)||value<1||value>200))throw new Error('Page size must be 1..200');
  }
}
export function assertSchema(props,args,required=[]){
  for(const k of Object.keys(args)){
    if(!Object.hasOwn(props,k))throw new Error('Unknown argument: '+k);
    const s=props[k],v=args[k];
    const t=Array.isArray(v)?'array':v===null?'null':typeof v;
    if(s?.type && ![s.type].flat().some(a=>a===t||(a==='integer'&&Number.isSafeInteger(v))))throw new Error('Wrong type for '+k);
    if(s?.enum&&!s.enum.includes(v))throw new Error('Invalid value for '+k);
    if(typeof v==='number'&&(v<s?.minimum||v>s?.maximum))throw new Error('Value outside allowed range for '+k);
  }
  for(const k of required)if(args[k]==null)throw new Error('Missing argument: '+k);
}
export async function memorySubject(data,ctx) {
  const image=data?.memory_image?.replace(/^\\\\\?\\/,'');
  const i=ctx.evidencePaths.findIndex(path=>same(path,image));
  if(i<0 || !same(await choose(ctx,i),image))throw new Error('LovelyMem image does not match this case');
  if(!Number.isSafeInteger(data.generation)||data.generation<0)throw new Error('LovelyMem generation unavailable')
  return {image,generation:data.generation,index:i}
}
export async function checkMem(data,ctx) {
  const {image,generation}=await memorySubject(data,ctx)
  const dir=data.output?.root?.replace(/^\\\\\?\\/,'');
  if(!dir||!data.output?.available)throw new Error('LovelyMem output unavailable');
  const root=await realpath(dir);
  const rel=relative(await realpath(ctx.workRoot),root);
  if((rel.startsWith('..')||isAbsolute(rel))&&!ctx.evidencePaths.some(p=>same(p,root)))
    throw new Error('Bind the matching LovelyMem output directory as case evidence');
  return {image,root,generation};
}
export function bindMyos(ctx,args,materials,props) {
  const id=bindings(ctx).myosCaseId;
  if(typeof id!=='string'||!id||args.caseId!=null&&args.caseId!==id)throw new Error('Missing or mismatched MYOS case binding');
  const ids=new Set();
  function collect(v,depth=0){
    if(!v||typeof v!=='object'||depth>10)return;
    for(const [k,m] of Object.entries(v)){
      if(['materialId','matiralId','caseMaterialId'].includes(k)&&typeof m==='string')ids.add(m);
      else collect(m,depth+1);
    }
  }
  collect(materials);
  const a={...args};
  if(Object.hasOwn(props,'caseId'))a.caseId=id;
  for(const k of ['materialId','caseMaterialId','phoneMaterialId']){
    if((Object.hasOwn(props,k)||Object.hasOwn(a,k))&&!ids.has(a[k]))throw new Error('MYOS material is missing or does not belong to case');
  }
  return a;
}
