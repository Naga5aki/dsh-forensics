import {createHash} from 'node:crypto'
import {readFile,lstat,realpath} from 'node:fs/promises'
import {isAbsolute,join} from 'node:path'
import {same,validateArgs} from './binding.js'
import {withReadGuard} from '../vm/guard.js'

const canon=x=>typeof x==='string'?x.replace(/^\\\\\?\\/,''):''
const check=(ok,why='StarMem file identity mismatch')=>{if(!ok)throw Error(why)}
const sha=data=>createHash('sha256').update(data).digest('hex')
const extensions=['json','csv']

export function matchJobFile(job,tool,a){
 if(!job.report||!job.sha256)return false
 const csv=job.report.replace(/\.json$/,'.csv')
 if(tool==='list_files')return a.path==='starmem'&&a.name_contains===job.report.slice(8,-5)
 if(tool==='analyze_csv')return a.path===csv
 if(tool==='read_file')return a.path===job.report||a.path===csv
 return false
}
export function validateSourceMarker(m,job,subject,image,json,csv,build){
 check(m.engine==='starmem'&&m.plugin===job.plugin&&Array.isArray(m.arguments)&&!m.arguments.length)
 check(m.starmem_build_id===build&&typeof build==='string'&&/^[0-9a-f]{64}$/.test(build))
 check(same(canon(m.image?.path),subject.image)&&m.image.size===Number(image.size)&&m.image.modified_nanos===Number(image.mtimeNs))
 check(m.related_json_size===json.length&&m.artifact_size===csv.length&&m.related_json_sha256===job.sha256&&
       sha(json)===job.sha256&&sha(csv)===m.artifact_sha256,'StarMem file checksum mismatch')
}
// Restrict ancillary JSON/CSV access to the finished, already verified information
// report. Other file queries still require a separate case-bound output root.
export async function scopedMemoryFile({job,subject,before,c,tool,a,run,unchanged,signal}){
 const {path,...params}=a
 validateArgs(params)
 const dir=canon(before.output?.root)
 check(before.output?.available&&isAbsolute(dir)&&!/^[/\\]{2}/.test(dir)&&same(dir,await realpath(dir)))
 check(matchJobFile(job,tool,a)&&['linux.info','windows.info'].includes(job.plugin))
 const name='output_starmem_'+job.plugin.replace('.','_')
 check(job.report==='starmem/'+name+'.json')
 const files=[job.report,'starmem/'+name+'.csv']
 const paths=[...files,files[1]+'.starmemsource'].map(p=>join(dir,p))
 for(const p of paths){
   const st=await lstat(p)
   check(st.size>0&&st.size<=4*1024**2&&st.isFile()&&st.nlink===1&&same(p,await realpath(p)))
 }
 return withReadGuard([subject.image,...paths],async guard=>{
   signal?.throwIfAborted()
   const [json,csv,marker]=await Promise.all(paths.map(p=>readFile(p)))
   const image=await lstat(subject.image,{bigint:true})
   const verified=await c.call('query_starmem_report',{path:job.report,limit:1,expected_sha256:job.sha256})
   check(verified.sha256===job.sha256&&verified.plugin===job.plugin&&verified.generation===subject.generation&&
     same(canon(verified.image_path),subject.image)&&same(canon(verified.output_root),dir)&&verified.path===job.report&&
     verified.output_file===files[1]&&verified.bytes===json.length)
   validateSourceMarker(JSON.parse(marker.toString('utf8')),job,subject,image,json,csv,job.build)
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