// Keep native warnings. A missing ResultsStatistics.json can be covered for
// particular counters, never by synthesizing a vendor file or a zero.
import {basename,dirname,join} from 'node:path'
import {lstat} from 'node:fs/promises'
import {same,bindings,choose,myosRows,myosDatabase} from './binding.js'

const requireMatch=ok=>{if(!ok)throw Error('MYOS phone material or count mismatch')}
const count=n=>Number.isSafeInteger(n)&&n>=0
const taskFields={filesystem:'evidenceFileCount',phoneFiles:'forensicResultCount'}
const sum=values=>values.reduce((n,v)=>n+v,0)

// A restart may evict task details while the product retains its final totals.
// Never use this route for partial tasks, class counts, or an unknown failure.
function finishedSummary(d,s,row,warnings){
 const task=d.primaryTaskId,view=d.overview
 if(!s||d.inputCaseMaterialId!==row.materialId||!row.materialId||
    d.subTaskJsonArray!=null&&(!Array.isArray(d.subTaskJsonArray)||d.subTaskJsonArray.length)||
    d.resultClassSource!=='unavailable'||view?.resultClassSource!=='unavailable'||
    typeof task!=='string'||!/^\{[\da-f]{32}\}$/i.test(task)||
    !warnings.includes('taskInfoByTaskId returned empty task info for taskId='+task)||
    warnings.some(w=>w!=='taskInfoByTaskId returned empty task info for taskId='+task&&
      !/^file not exists: [^\r\n]+[\\/]ResultsStatistics\.json$/i.test(w)))return false
 const first=row.firstFrscTime,last=row.lastFrscTime
 if(first!==s.firstForensicTime||last!==s.lastForensicTime||!count(s.durationSeconds)||
    ![first,last].every(v=>typeof v==='string'&&/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(v)))return false
 const stamp=v=>Date.parse(v.replace(' ','T')+'Z')
 const elapsed=(stamp(last)-stamp(first))/1000
 if(!(elapsed>0&&Math.abs(elapsed-s.durationSeconds)<=1))return false
 if(!count(d.totalCount)||!count(view.totalCount))return false
 for(const [alias,key] of Object.entries(taskFields)){
   const values=[s[alias],s[key],d[key],view[key]]
   if(!values.every(count))return false
   requireMatch(new Set(values).size===1)
   if(!s[key])return false
 }
 requireMatch(count(s.filesystem+s.phoneFiles)&&s.filesystem+s.phoneFiles===d.totalCount&&view.totalCount===d.totalCount)
 return true
}

export function reconcilePhone(data,summary,row,caseId,withMfs=true){
 const id=row.materialId
 requireMatch(row.caseId===caseId&&data.caseId===caseId&&data.caseMaterialId===id&&
   (!data.inputCaseMaterialId||data.inputCaseMaterialId===id)&&data.materialName===row.name)
 if(summary)requireMatch(summary.caseMaterialId===id)
 const fields={},checks={},unavailable=[]
 const tasks=Array.isArray(data.subTaskJsonArray)?data.subTaskJsonArray:[]
 const warnings=Array.isArray(data.errors)?data.errors:[]
 const missing=warnings.some(w=>/ResultsStatistics[.]json/i.test(w)&&/not exist|not found|不存在|找不到/i.test(w))
 const finished=row.isSuccess===true&&row.isTerminal===true&&row.frscStatusName==='Finished'
 const persisted=finished&&finishedSummary(data,summary,row,warnings)
 for(const [kind,key] of Object.entries(taskFields)){
   if(persisted){
     fields[key]=data[key]
     checks[key]={alias:kind,summaryCount:summary[kind],overviewCount:data.overview[key],
       start:row.firstFrscTime,end:row.lastFrscTime,durationSeconds:summary.durationSeconds}
     continue
   }
   const hits=tasks.filter(t=>t?.taskType===kind)
   for(const t of hits)requireMatch(t.caseId===caseId&&t.deviceId===id)
   const t=hits[0],value=data[key]
   if(!finished||hits.length!==1||t.taskState!==6||t.progress!==100||t.errorMsg||
      !count(t.taskResultCount)||!count(value)||!count(summary?.[key])||!count(data.overview?.[key])){
     unavailable.push(key)
     continue
   }
   requireMatch(t.taskResultCount===value&&data.overview[key]===value&&summary[key]===value&&
     (summary[kind]==null||summary[kind]===value))
   fields[key]=value
   checks[key]={task:kind,taskId:t.taskId,taskCount:t.taskResultCount,summaryCount:summary[key]}
 }
 if(Object.keys(fields).length===2){
   const total=fields.evidenceFileCount+fields.forensicResultCount
   if(count(total)&&count(data.totalCount)&&count(data.overview?.totalCount)){
     requireMatch(total===data.totalCount&&total===data.overview.totalCount)
     fields.totalCount=total
   }else unavailable.push('totalCount')
 }else unavailable.push('totalCount')
 if(withMfs){
   const m=data.mfsStats,apps=m?.apps
   if(finished&&data.mfsStatsOk===true&&Array.isArray(apps)&&apps.length<=20000&&
      m.indexTable==='TBL_APPDATA_MANAGER'&&count(m.appCount)&&count(m.totalAppDataCount)&&
      count(data.overview?.appCount)&&count(data.overview?.totalAppDataCount)&&
      apps.every(a=>count(a?.dwAppDataCount)&&typeof a.strAppFileName==='string'&&a.strAppFileName.length)){
     const distinct=new Set(apps.map(a=>a.strAppFileName.toLowerCase()))
     const n=sum(apps.map(a=>a.dwAppDataCount))
     requireMatch(count(n)&&apps.length===distinct.size&&apps.length===m.appCount&&
       m.appCount===data.overview.appCount&&n===m.totalAppDataCount&&n===data.overview.totalAppDataCount)
     fields.appCount=apps.length
     fields.totalAppDataCount=n
     checks.apps={table:m.indexTable,uniqueRows:apps.length,appDataSum:n}
   }else unavailable.push('appCount','totalAppDataCount')
 }
 return {scope:'single-phone-counters',materialId:id,statisticsFile:missing?'missing':'not-verified',
   countBasis:persisted?'finished-summary':tasks.length?'tasks':'unavailable',
   source:(persisted?'MYOS finished material + overview + phone summary':tasks.length?'MYOS tasks + phone summary':'MYOS overview')+
     (checks.apps?' + MFS index':''),counts:fields,checks,unavailable,
   countersComplete:unavailable.length===0,notice:'仅核对列出的计数。应用数据是单独口径，不计入两类任务的合计。'}
}

export async function phoneOverview(ctx,c,rows,lookup,run,args){
 const pin=bindings(ctx),caseId=pin.myosCaseId,id=args.caseMaterialId
 const matches=rows.materials?.filter(x=>x.materialId===id)
 requireMatch(matches?.length===1&&rows.caseId===caseId)
 const row=matches[0]
 if(pin.myosMaterialId){
   const file=await choose(ctx,0)
   requireMatch(ctx.evidencePaths.length===1&&id===pin.myosMaterialId&&same(pin.file,file)&&
      basename(file)===row.name&&(await lstat(file)).size===Number(row.fileSize)&&
      (!pin.sha256||pin.sha256===ctx.evidenceHashes?.[0]))
   if(pin.myosDbFile)await myosDatabase(ctx,0)
 }
 const withMfs=args.includeMfsStats!==false
 const data=await run({...args,includeRawJson:false,includeMfsStats:withMfs})
 if(pin.myosDbFile){
   const material=dirname(dirname(pin.myosDbFile))
   requireMatch(same(material,data.materialDir)&&(!data.mfsStats?.mappsDbPath||
      same(join(material,'data','MApps.mfs'),data.mfsStats.mappsDbPath)))
 }
 const summaryTool=c.tools.find(t=>t.name.replace(/^myos-forensics\./,'')==='query_phone_file_forensics_result_summary'&&
    t.annotations?.destructiveHint!==true)
 let summary
 if(summaryTool){
   try{summary=await c.call(summaryTool.name,{caseMaterialId:id})}
   catch{ctx.signal?.throwIfAborted()}
 }
 const after=myosRows(ctx,await c.call(lookup,{caseId,statusOnly:true}))
 const final=after.materials?.filter(x=>x.materialId===id)
 requireMatch(after.caseId===caseId&&final?.length===1&&['name','caseId','fileSize','isSuccess','isTerminal','frscStatusName','firstFrscTime','lastFrscTime'].every(k=>row[k]===final[0][k]))
 const statistics=reconcilePhone(data,summary,row,caseId,withMfs)
 return {...data,statistics}
}
