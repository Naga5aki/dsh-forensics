import {createHash} from 'node:crypto'
import {readFile,lstat,realpath} from 'node:fs/promises'
import {isAbsolute,join} from 'node:path'
import {same,validateArgs} from './binding.js'
import {withReadGuard} from '../vm/guard.js'

const canon=x=>typeof x==='string'?x.replace(/^\\\\\?\\/,''):''
const check=(ok,why='StarMem file identity mismatch')=>{if(!ok)throw Error(why)}
const sha=data=>createHash('sha256').update(data).digest('hex')
const extensions=['json','csv']

// v3 skips an entire JSON report if its first line exceeds 1 MiB. Continue
// through the same server's read_file cursor. Retain only one hit per line.
export async function matchLongJson({page,size,digest,query,caseSensitive,signal}){
 const hash=createHash('sha256')
 const pattern=new RegExp(RegExp.escape(query),caseSensitive?'u':'iu')
 let at=0,pages=0,tail='',match=null
 while(at<size){
   signal?.throwIfAborted()
   check(++pages<=1024)
   const p=await page(at),end=p.end_byte_exclusive
   check(p.encoding==='UTF-8'&&p.start_byte===at&&p.total_bytes===size&&
     Number.isSafeInteger(end)&&end>at&&end-at<=65536&&end<=size&&p.lines?.length===1&&
     (end===size?p.next_start_byte==null:p.next_start_byte===end&&p.partial_last_line===true))
   let text=p.lines[0]?.text
   check(typeof text==='string'&&!/[\r\n]/.test(text))
   if(end===size&&Buffer.byteLength(text)===end-at-1)text+='\n'
   check(Buffer.byteLength(text)===end-at)
   hash.update(text)
   if(!match){
     const window=tail+text,hit=pattern.exec(window)
     if(hit){
       const start=at-Buffer.byteLength(tail)+Buffer.byteLength(window.slice(0,hit.index))
       match={line:1,match_start_byte:start,match_end_byte_exclusive:start+Buffer.byteLength(hit[0])}
     }
     tail=window.slice(-2*query.length-2).replace(/^[\uDC00-\uDFFF]/,'')
   }
   at=end
 }
 check(hash.digest('hex')===digest,'StarMem continuation digest mismatch')
 return {match,pages}
}

export async function completeLongSearch({reply:r,a,identity,c,signal}){
 const errors=r.read_errors,ext=a.extensions,base=a.path?a.path.replace(/\/+$/,'')+'/':''
 if(r.status!=='partial'||r.source!=='output'||r.context_limited||r.start_byte!==0||
    r.case_generation!==identity.generation||!same(canon(r.image_path),identity.image)||
    !['literal','text'].includes(a.mode??'text')||!a.query||r.query!==a.query||
    ext?.length&&!ext.includes('json')||!Number.isSafeInteger(r.scanned_bytes)||r.scanned_bytes<0||
    !Array.isArray(errors)||!errors.length||errors.length>16||errors.length!==r.read_error_count||
    r.read_errors_omitted!==0||!Array.isArray(r.matches)||r.matches.length!==r.match_count||
    r.match_count>=(a.limit??100)||new Set(errors.map(e=>e?.path)).size!==errors.length)return r
 for(const e of errors){
   if(e?.start_byte!==0||e.line!==1||!/^line_too_long:/.test(e.reason)||typeof e.path!=='string'||
      !e.path.startsWith(base)||r.matches.some(m=>m.path===e.path)||
      !/^starmem\/(?:output_starmem_[a-z0-9_]+|starmem-runs\/[a-z0-9_]+\/[a-f0-9]{16}\/[a-z0-9_]+-[a-f0-9]{16})\.json$/.test(e.path))return r
 }
 try{
   const files=[],details=[]
   let budget=64*1024**2-r.scanned_bytes
   for(const {path} of errors){
     const json=join(identity.root,path),marker=json.replace(/\.json$/,'.csv.starmemsource')
     for(const file of [json,marker]){
       const st=await lstat(file)
       check(st.isFile()&&st.nlink===1&&same(file,await realpath(file)))
       if(file===json){check(st.size>1024**2&&(budget-=st.size)>=0);details.push({path,marker,size:st.size})}
       else check(st.size>0&&st.size<=131072)
       files.push(file)
     }
   }
   return await withReadGuard([identity.image,...files],async guard=>{
     const image=await lstat(identity.image,{bigint:true}),reports=[],matches=[]
     for(const {path,marker,size} of details){
       const m=JSON.parse(await readFile(marker,'utf8')),digest=m.related_json_sha256
       check(m.engine==='starmem'&&same(canon(m.image?.path),identity.image)&&
         m.image.size===Number(image.size)&&m.image.modified_nanos===Number(image.mtimeNs)&&
         m.related_json_size===size&&/^[a-f0-9]{64}$/.test(digest))
       const page=async start_byte=>{
         const p=await c.call('read_file',{source:'output',path,format:'text',start_byte,max_bytes:65536,limit:200})
         check(p.source==='output'&&p.path===path&&p.case_generation===identity.generation&&same(canon(p.image_path),identity.image))
         return p
       }
       const {match,pages}=await matchLongJson({page,size,digest,query:a.query,caseSensitive:a.case_sensitive,signal})
       reports.push({path,sha256:digest,size,pages})
       if(match)matches.push({path,...match})
     }
     await guard.assertHeld()
     const room=(a.limit??100)-r.match_count
     return {...r,supplement:{scope:'reported-long-json',complete:true,reports,matchCount:matches.length,
       matches:matches.slice(0,room),truncated:matches.length>room}}
   })
 }catch{
   signal?.throwIfAborted()
   return {...r,supplement:{scope:'reported-long-json',complete:false}}
 }
}

export const processPlugin='linux.ir'
export const starPlugins=['linux.info','windows.info',processPlugin]
export const fixedArgs=plugin=>plugin===processPlugin?['--module','pslist']:[]
export function matchingArgs(plugin,values){
 const expected=fixedArgs(plugin)
 return Array.isArray(values)&&values.length===expected.length&&values.every((x,i)=>x===expected[i])
}
export function validReport(plugin,path){
 return starPlugins.includes(plugin)&&typeof path==='string'&&(plugin===processPlugin?
   /^starmem\/starmem-runs\/linux_ir\/[0-9a-f]{16}\/linux_ir-[0-9a-f]{16}\.json$/.test(path):
   path==='starmem/output_starmem_'+plugin.replace('.','_')+'.json')
}

export function processQuery(args){
 check(Object.keys(args).every(k=>['path','offset','limit','expected_sha256','pointer'].includes(k))&&
   (args.pointer===undefined||args.pointer==='/processes')&&
   (args.offset===undefined||Number.isSafeInteger(args.offset)&&args.offset>=0)&&
   (args.limit===undefined||Number.isSafeInteger(args.limit)&&args.limit>=1&&args.limit<=200),
   'Select /processes with offset and limit only')
 return {...args,pointer:'/processes',limit:args.limit??100,fields:['/pid','/ppid','/name'],max_bytes:32768}
}

export function processPage(data,doc,marker,args){
 const p=data.page, rows=doc.processes
 check(Array.isArray(rows)&&rows.length===data.records&&marker.records===data.records&&
   p?.pointer==='/processes'&&p.total===rows.length&&p.matched===p.total&&p.query_complete===true&&
   p.offset===(args.offset??0)&&Array.isArray(p.rows)&&p.returned===p.rows.length&&p.returned<=args.limit&&
   (p.returned>0||p.offset>=p.total)&&marker.complete===data.complete&&doc.complete===data.complete&&
   data.complete===p.report_metadata?.complete,'Inconsistent StarMem process report')
 const next=p.offset+p.rows.length
 check((next>=p.total&&p.next_offset==null)||(next<p.total&&p.next_offset===next))
 const items=p.rows.map((item,i)=>{
   const index=p.offset+i, raw=rows[index], fields=item?.data
   const r={pid:fields?.['/pid'],ppid:fields?.['/ppid'],name:fields?.['/name']}
   check(item?.pointer==='/processes/'+index&&item.fields_complete===true&&raw&&r&&
     ['pid','ppid','name'].every(k=>Object.hasOwn(raw,k)&&r[k]===raw[k])&&
     Number.isSafeInteger(r.pid)&&r.pid>=0&&(r.ppid===null||Number.isSafeInteger(r.ppid)&&r.ppid>=0)&&
     typeof r.name==='string'&&r.name.length>0&&r.name.length<=256,'StarMem process row mismatch')
   return {pointer:item.pointer,data:{pid:r.pid,ppid:r.ppid,name:r.name}}
 })
 const complete=data.complete===true&&data.completeness_declared===true&&data.missing_range_count===0&&
   data.limits_reached?.length===0&&marker.evidence?.missing_range_count===0&&marker.evidence?.limits_reached?.length===0
 return {processListComplete:complete,page:{pointer:p.pointer,total:p.total,offset:p.offset,returned:p.returned,
   next_offset:p.next_offset??null,rows:items}}
}
// Only allow rows that agree with the immutable local JSON, its companion CSV,
// the engine's source marker and the current MCP generation.
export async function verifiedProcesses({job,subject,before,data,query,unchanged,signal}){
 check(job.plugin===processPlugin&&validReport(job.plugin,job.report)&&data.arguments_truncated!==true)
 return withReportFiles({job,subject,before,signal},async({json,csv,marker,dir,files,guard})=>{
  check(same(canon(data.output_root),dir)&&data.output_file===files[1]&&data.bytes===json.length)
  const parsed=processPage(data,JSON.parse(json),JSON.parse(marker),query)
  await unchanged()
  await guard.assertHeld()
  return {plugin:data.plugin,path:data.path,arguments:data.arguments,generation:data.generation,
    sha256:data.sha256,complete:data.complete,warnings_count:data.warnings_count,missing_range_count:data.missing_range_count,
    limits_reached:data.limits_reached,warningKinds:[...new Set((data.page.report_metadata?.warnings??[]).map(w=>w?.kind).filter(Boolean))],
    ...parsed,provenance:{guardVerified:true,csvSha256:sha(csv),sidecarSha256:sha(marker)}}
 })
}


export function matchJobFile(job,tool,a){
 if(!job.report||!job.sha256||job.plugin===processPlugin)return false
 const csv=job.report.replace(/\.json$/,'.csv')
 if(tool==='list_files')return a.path==='starmem'&&a.name_contains===job.report.slice(8,-5)
 if(tool==='analyze_csv')return a.path===csv
 if(tool==='read_file')return a.path===job.report||a.path===csv
 return false
}
export function validateSourceMarker(m,job,subject,image,json,csv,build){
 check(m.engine==='starmem'&&m.plugin===job.plugin&&matchingArgs(job.plugin,m.arguments))
 check(m.starmem_build_id===build&&typeof build==='string'&&/^[0-9a-f]{64}$/.test(build))
 check(same(canon(m.image?.path),subject.image)&&m.image.size===Number(image.size)&&m.image.modified_nanos===Number(image.mtimeNs))
 check(m.related_json_size===json.length&&m.artifact_size===csv.length&&m.related_json_sha256===job.sha256&&
       sha(json)===job.sha256&&sha(csv)===m.artifact_sha256,'StarMem file checksum mismatch')
}
export async function linuxFields({job,subject,before,data,unchanged,signal}){
 check(job.plugin==='linux.info')
 return withReportFiles({job,subject,before,signal},async({json,csv,marker,dir,files,guard})=>{
   check(same(canon(data.output_root),dir)&&data.output_file===files[1]&&data.bytes===json.length)
   const doc=JSON.parse(json),values=data.page?.record?.data,reportedFields={}
   check(doc.complete===data.complete)
   for(const k of ['linux_version','kernel_banner','hostname','logged_in_username']){
     if(typeof values?.[k]!=='string'||!values[k].trim())continue
     check(doc[k]===values[k])
     reportedFields[k]=values[k]
   }
   await unchanged()
   await guard.assertHeld()
   return {reportedFields,provenance:{guardVerified:true,csvSha256:sha(csv),sidecarSha256:sha(marker)}}
 })
}

async function withReportFiles({job,subject,before,signal},run){
 const dir=canon(before.output?.root)
 check(before.output?.available&&isAbsolute(dir)&&!/^[/\\]{2}/.test(dir)&&same(dir,await realpath(dir)))
 check(validReport(job.plugin,job.report))
 const files=[job.report,job.report.replace(/\.json$/,'.csv')]
 const paths=[...files,files[1]+'.starmemsource'].map(p=>join(dir,p))
 for(const p of paths){
   const st=await lstat(p)
   check(st.size>0&&st.size<=(job.plugin===processPlugin?32:4)*1024**2&&st.isFile()&&st.nlink===1&&same(p,await realpath(p)))
 }
 return withReadGuard([subject.image,...paths],async guard=>{
   signal?.throwIfAborted()
   const [json,csv,marker]=await Promise.all(paths.map(p=>readFile(p)))
   const image=await lstat(subject.image,{bigint:true})
   validateSourceMarker(JSON.parse(marker.toString('utf8')),job,subject,image,json,csv,job.build)
   return run({guard,dir,files,json,csv,marker})
 })
}
// Restrict ancillary JSON/CSV access to the finished, already verified information
// report. Other file queries still require a separate case-bound output root.
export async function scopedMemoryFile({job,subject,before,c,tool,a,run,unchanged,signal}){
 const {path,...params}=a
 validateArgs(params)
 check(matchJobFile(job,tool,a))
 const name='output_starmem_'+job.plugin.replace('.','_')
 return withReportFiles({job,subject,before,signal},async({guard,dir,files,json,csv,marker})=>{
   const verified=await c.call('query_starmem_report',{path:job.report,limit:1,expected_sha256:job.sha256})
   check(verified.sha256===job.sha256&&verified.plugin===job.plugin&&verified.generation===subject.generation&&
     same(canon(verified.image_path),subject.image)&&same(canon(verified.output_root),dir)&&verified.path===job.report&&
     verified.output_file===files[1]&&verified.bytes===json.length)
   if(tool==='list_files'){
     check(!a.recursive&&!a.offset&&(a.limit===undefined||a.limit>=2),'Use a single page for the two associated report files')
   }
   await unchanged()
   const resp=await run(tool==='list_files'?{source:'output',path:'starmem',recursive:false,name_contains:name,extensions,limit:2}:{...a,source:'output'})
   await guard.assertHeld()
   await unchanged()
   check(resp.source==='output'&&resp.case_generation===subject.generation&&same(canon(resp.image_path),subject.image)&&resp.path===path)
   if(tool==='list_files'){
      check(resp.total===2&&resp.items?.length===2&&files.every((p,i)=>resp.items.some(x=>x.path===p&&!x.is_dir&&!x.is_symlink&&x.size===[json,csv][i].length)))
   }
   const {image_path,...rows}=resp
   return {...rows,provenance:{generation:subject.generation,jobPlugin:job.plugin,reportSha256:job.sha256,csvSha256:sha(csv),sidecarSha256:sha(marker),guardVerified:true}}
 })
}
