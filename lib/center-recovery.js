// Narrow factual questions only. A null vendor list is never a negative result.
import {setTimeout as delay} from 'node:timers/promises'
import {linuxTasks} from './analysis.js'

const assertSource=ok=>{if(!ok)throw Error('SOURCE_CHANGED')}
const count=/多少|几个|几条|几项|总数|数量|条数|几种|数目/
const mixed=/各自|分别|以及|不含|不计|排除|其中|不包括|特定|单个|[，,；;].*(?:多少|几个|几条|什么)/
export function phoneCounter(q){
 if(!count.test(q)||mixed.test(q)||/\b(?:[kmgt]?i?b|csv|zip|excel|pdf|jpe?g|png|docx?|mp[34])\b|\d{2,}/i.test(q)||/安装|卸载|已删除|恢复|某个|微信|短信|联系人|照片|用户|聊天|文件夹|目录|图片|文档|缓存|筛选|重复|去重|扩展名|后缀|前缀|压缩|大小|字节|格式|限定|关键字|筛查|指定|第三方|特定|包含|名称|最近|视频|数据库|大于|小于|时间|之前|之后|类型|权限|指定|分区|包含.*文件名/.test(q))return
 const files=/证据文件|文件系统(?:内|中|的)?文件/.test(q),results=/取证结果/.test(q)
 if(files&&results&&/合计|相加|之和|两类.*总数/.test(q))return 'totalCount'
 if(/合计|之和|相加|[和与及]|两类/.test(q)&&!/(?:应用数据|APP数据).*合计/i.test(q))return
 if(/应用数据|APP\s*数据/i.test(q)&&/MFS|索引|应用数据总|各应用数据|全部应用数据/i.test(q)&&!files&&!results)return 'totalAppDataCount'
 if(/应用数据|APP\s*数据/i.test(q))return
 if(/MFS|应用索引|MApps|TBL_APPDATA_MANAGER/i.test(q)&&/应用|APP/i.test(q)&&!files&&!results)return 'appCount'
 if(files&&!results)return 'evidenceFileCount'
 if(results&&!files&&/手机|文件|检材|MYOS/i.test(q))return 'forensicResultCount'
}
const labels={evidenceFileCount:'证据文件数',forensicResultCount:'文件取证结果数',totalCount:'证据文件与文件取证结果之和',
  appCount:'MFS 应用索引的条目数',totalAppDataCount:'MFS 应用数据条数'}
export const libraryQuestion=q=>/SDK|依赖|组件|第三方库|命名空间|类定义|\.version|class_defs|META-INF|(?:[a-z0-9_-]+\.)+[a-z_-]+:[a-z0-9_-]+|AndroidX|Material|OkHttp|Glide|Retrofit|Okio|Gson|Firebase|kotlinx|appcompat|core-ktx/i.test(q)
const token=(q,s)=>!!s&&q.split(/[^a-zA-Z0-9.:_-]+/).includes(s.toLowerCase())
export function componentFact(q,c){
 if(!libraryQuestion(q)||mixed.test(q)||/动态|实际运行|网络|调用|使用率|活跃|最[大高低新]|签名|第\d|混淆|安装版本|最低|适配|包名|编译|[和与及]|同时|除外|排除|只算|仅含|不含|不包括|运行时|父类|接口|方法|字符串/.test(q))return
 const text=q.toLowerCase()
 if(count.test(q)&&(!/版本|version/i.test(q)||/多少(?:个|条|项|种)|数量|总数/.test(q))){
  if(/\.version/i.test(q)&&/META-INF/i.test(q)&&!/SDK|命名空间|DEX|类定义|指定|开头|结尾|前缀|库名|androidx|material|okhttp/i.test(q)&&
    c.skipped===0&&c.versionCount>0)return {kind:'versionCount',answer:c.versionCount,basis:'APK 的 META-INF 中符合格式的版本声明数，不能换算成 SDK 数量。'}
  if(!/类定义|class_defs|定义了多少个类/i.test(q)||!c.dexChecked)return
  const groups=c.namespaces.filter(r=>token(text,r.namespace)||token(text,r.library)||
    r.namespace==='com.google.android.material'&&token(text,'material'))
  if(groups.length===1)return {kind:'dex',namespace:groups[0].namespace,answer:groups[0].classes,basis:'已检查所有常规 DEX 的类定义表，统计命名空间 '+groups[0].namespace+' 及其子包。'}
  if(!groups.length&&/(全部|所有|整个|一共|总共)/.test(q)&&/DEX/i.test(q)&&
     !/命名空间|第三方|组件|依赖|SDK|包下|开头|classes\d+|[a-z]+\./i.test(q)&&
     !text.replace(/(?:class_defs|apk|dex)/g,'').match(/[a-z0-9]/))return {kind:'dex',answer:c.classCount,basis:'APK 根目录所有常规 DEX 的类定义记录合计。'}
  return
 }
 if(!/版本|version/i.test(q)||/多少个|有几|列出|所有|共包含/.test(q))return
 const matches=c.versions.filter(x=>token(text,x.coordinate)||token(text,x.coordinate.split(':')[1])||
   token(text,x.coordinate.split(':')[0])||text.includes(x.path.toLowerCase()))
 if(matches.length!==1)return
 const v=matches[0]
 return {answer:v.version,basis:'APK 内 '+v.path+' 的版本声明。',version:v}
}
const reference=(artifactId,answer)=>({artifactId,quote:String(answer)})
function add(found,row,answer,basis,id,check='',extra){
 const value=String(answer)
 if(answer==null||!value||value.length>250||!id)return
 const prior=found.find(f=>f.questionId===row.id)
 if(prior){
   if(prior.answer!==value)prior.conflict=true
   else if(check&&!prior.conflict)Object.assign(prior,{check,basis,references:[reference(id,value),...extra?[reference(extra,value)]:[]]})
   return
 }
 found.push({questionId:row.id,answer:value,basis,check,references:[reference(id,value),...extra?[reference(extra,value)]:[]]})
}


export function sameDex(c,v){
 if(!c?.dexChecked||c.apkSha256!==v?.apkSha256||!c.dex?.length||c.dex.length!==v?.dex?.length||
   c.classCount!==v.classCount||!Number.isSafeInteger(v.classCount)||v.classCount<0)return false
 const byPath=new Map(v.dex.map(r=>[r.path,r]))
 return byPath.size===c.dex.length&&c.dex.every(d=>{
   const other=byPath.get(d.path)
   return other&&d.classes===other.classes&&/^[a-f0-9]{64}$/.test(d.namesSha256)&&
     d.namesSha256===other.namesSha256&&byPath.delete(d.path)
 })
}
export function versionFiles(c,stdout){
 const groups=String(stdout).split(/^----------\s*$/m)
 if(groups.length!==2)return
 const names=groups[1].split(/\r?\n\r?\n/).flatMap(block=>{
   const name=block.match(/^Path = (META-INF[\\/][^/\\\r\n]+\.version)\r?$/mi)?.[1]
   return name&&/^Folder = -\r?$/m.test(block)?[name]:[]
 })
 if(!names.length||!c.versions?.length||c.skipped||c.versions.length!==c.versionCount)return
 const expected=c.versions.map(r=>r.path).sort()
 // Compare portable paths but quote verbatim from the Windows 7-Zip artifact.
 const portable=names.map(name=>name.replace('\\','/')).sort()
 return names.length===expected.length&&portable.every((name,i)=>name===expected[i])?names[0]:null
}

export function memoryQuestion(q){
 if(mixed.test(q)||/开机时间|启动时间|哪一天|服务端口|用户名|登录|线程|命令行|已退出|隐藏|模块|连接|地址|会话|用户态|内核态|子进程|僵尸|文件路径|镜像文件名|进程路径|攻击|可疑|异常|父进程名|当前用户|筛选|第\d|分别|[和与及]/.test(q))return
 if(/(?:Linux\s*)?内核(?:的)?版本(?:号)?|kernel version/i.test(q)&&!/发行版|应用|进程|其他|最早|编译|补丁|时间/.test(q))return {kind:'kernel'}
 const hits=[...q.matchAll(/(?:\bPID|进程号|进程\s*ID)\s*(?:为|是|[:=：])?\s*(\d{1,8})(?![\w.])/gi)]
 if(hits.length===1){
   const pid=Number(hits[0][1])
   if(/PPID|父进程(?:号|ID|的进程号)/i.test(q)&&!/进程名/.test(q))return {kind:'ppid',pid}
   if(/进程名|哪个进程|进程叫|进程的名称/.test(q)&&!/父进程|PPID/i.test(q))return {kind:'name',pid}
 }else if(!hits.length&&count.test(q)&&/进程/.test(q)&&!/PID|进程名|运行中|系统进程|用户进程|父进程|不同|重复|含有|包含.*的进程|名为|内核进程|Task|Windows|macOS|网络|指定|以.*开头|匹配|[0-9]/i.test(q)&&
     /进程总数|共有多少(?:个)?进程|(?:总共|一共).*进程|进程表.*(?:条数|多少条|多少个进程)|pslist.*进程(?:数量|数目)/i.test(q))
   return {kind:'processCount'}
}
export function compareProcesses(items,vol){
 if(!vol||!vol.length||vol.length!==items.length)return false
 const byPid=new Map(vol.map(r=>[r.pid,r]))
 return byPid.size===vol.length&&items.every(r=>{
   const other=byPid.get(r.pid)
   return other&&other.ppid===r.ppid&&other.name===r.name&&byPid.delete(r.pid)
 })
}
async function memoryAnswers({questions,entries,found,query,emit,warn,signal,memState}){
 const requested=questions.map(q=>[q,memoryQuestion(q.text)]).filter(([,k])=>k)
 if(!requested.length)return
 const state=memState??(await query('get_case_context')).data
 if(state.os!=='linux'||!state.analysis||state.evidenceIndex!==0)return
 const job=async plugin=>{
   let {data:r}=await query('submit_starmem_job',{plugin})
   const job_id=r.job_id
   for(let i=0;i<60&&['queued','running','pending','started'].includes(r.state);i++){
     await delay(400,undefined,{signal})
     r=(await query('get_starmem_job',{job_id})).data
   }
   if(r.state!=='completed'||r.generation!==state.generation||r.plugin!==plugin||!r.json_file)throw Error('No finished report')
   return r.json_file
 }
 const read=(path,more={})=>query('query_starmem_report',{path,...more})
 if(requested.some(([,s])=>s.kind!=='kernel')){
   const path=await job('linux.ir')
   const items=[],byId=new Map()
   let offset=0,total,first,hash
   for(let j=0;j<64;j++){
     const {data,id}=await read(path,{offset,limit:200,...hash?{expected_sha256:hash}:{}})
     const p=data.page
     total??=p.total;first??=id;hash??=data.sha256
     assertSource(data.generation===state.generation&&data.sha256===hash&&p.total===total&&p.offset===items.length)
     if(!data.processListComplete){warn('StarMem 进程清单不完整，未用于核实数量。');break}
     for(const {data:r} of p.rows){items.push(r);byId.set(r.pid,id)}
     offset=p.next_offset
     if(offset==null)break
   }
   if(total>0&&items.length===total&&byId.size===total){
     const source=entries.find(x=>x.task.args.plugin==='linux.pslist'&&!x.value.truncated)
     const vol=source&&linuxTasks(source.value.stdout)
     const equal=compareProcesses(items,vol)
     emit('StarMem 已核对 '+total+' 条进程记录。'+(equal?'Volatility 的 PID、父进程号和名称逐项一致。':''))
     for(const [q,s] of requested){
       if(s.kind==='processCount'){
         add(found,q,total,'StarMem 完整进程表条数。',first,equal?'processes':'',equal?source.artifactId:undefined)
         if(vol&&vol.length!==total)found.find(x=>x.questionId===q.id).conflict=true
       }else if(s.kind==='ppid'||s.kind==='name'){
         const item=items.find(r=>r.pid===s.pid), v=vol?.find(r=>r.pid===s.pid)
         if(item?.[s.kind]==null)continue
         const same=v?.[s.kind]===item[s.kind]
         add(found,q,item[s.kind],'StarMem 进程表中 PID '+s.pid+' 的'+(s.kind==='name'?'进程名。':'父进程号。'),
           byId.get(s.pid),same?'process':'',same?source.artifactId:undefined)
         if(v&&!same)found.find(x=>x.questionId===q.id).conflict=true
       }
     }
   }else warn('进程表未完整遍历或有重复 PID，保留待复核状态。')
 }
 if(requested.some(([,s])=>s.kind==='kernel')){
   const {data,id}=await read(await job('linux.info'),{limit:1})
   const version=(data.reportedFields??data.page?.record?.data)?.linux_version
   const banners=entries.find(x=>x.task.args.plugin==='banners.Banners'&&!x.value.truncated)
   const values=new Set([...(banners?.value.stdout||'').matchAll(/Linux version ([0-9A-Za-z._+-]+)/g)].map(m=>m[1]))
   if(!data.complete)warn('StarMem 系统信息不完整，仅使用有原文的内核版本。')
   if(!/^\d+\.\d+[\w.+-]{1,96}$/.test(version))return
   const same=values.size===1&&values.has(version)
   for(const [q,s] of requested)if(s.kind==='kernel'){
     add(found,q,version,'StarMem 的 linux_version 字段。',id,same?'kernel':'',same?banners.artifactId:undefined)
     if(values.size&&!same)found.find(x=>x.questionId===q.id).conflict=true
   }
 }
}

export async function supplement({ev,kind,platform,memState,questions,entries,found,pin,call,progress,emit,warn,signal}){
 const track=(tool,id)=>progress.readers.push({tool,artifactId:id,evidenceId:ev.id})
 const query=backend=>async(tool,args={})=>{
   const {result,artifactId:id}=await call('mcp',{backend,action:'call',tool,arguments:args})
   assertSource(id&&result?.caseId===progress.caseId&&result.backend===backend&&result.tool===tool)
   if(result.evidenceEligible)track(tool,id)
   return {data:result.result,id,usable:result.evidenceEligible}
 }
 const optional=async(fn,msg)=>{
   try{return await fn()}catch(e){
     signal?.throwIfAborted()
     if(['SESSION_CHANGED','CASE_CHANGED','SOURCE_CHANGED'].includes(e.message))throw e
     warn(e.code==='lovelymem_mismatch'?'未连接到指定的 LovelyMem v3，请核对 17621 端口对应的程序和版本。':msg)
   }
 }
 if(kind==='memory'){
   if(['windows','mac'].includes(platform))return
   await optional(()=>memoryAnswers({questions,entries,found,memState,query:query('lovelymem.mcp'),emit,warn,signal}),
     'LovelyMem v3 暂无可核对的 Linux 报告，请确认已开启本机 MCP、加载同一镜像并允许分析。')
   return
 }
 if(pin.myosPhone===true&&pin.myosMaterialId&&questions.some(q=>phoneCounter(q.text))){
   await optional(async()=>{
     const {data,id,usable}=await query('myos.mcp')('query_phone_forensics_results_overview')
     const s=data.statistics
     assertSource(s?.materialId===pin.myosMaterialId&&data.caseId===pin.myosCaseId)
     if(!usable||!Object.keys(s.counts).length)throw Error('No confirmed counters')
     const summary=s.countBasis==='finished-summary'
     if(summary)warn('MYOS 子任务明细不可用。文件与结果总数取自同一已完成检材的概览和简报，未核实子任务明细。')
     emit('MYOS 已核对 '+Object.keys(s.counts).length+' 项手机统计。'+(s.statisticsFile==='missing'?'原统计文件缺失，已保留产品警告。':''))
     for(const q of questions){
       const key=phoneCounter(q.text)
       if(!Object.hasOwn(s.counts,key))continue
       const group=key==='totalAppDataCount'||key==='appCount'
       const basis=group?'按应用索引逐条计数，未计入文件和结果总数。':summary?'已核对同次取证的完成时间、概览和简报。子任务明细不可用。':'已对照完成的子任务和简要统计。'
       add(found,q,s.counts[key],'MYOS '+labels[key]+'。'+basis,id,group?'appIndex':summary?'phoneSummary':'phoneCounts')
     }
   },'MYOS 手机统计未通过检查，请核对检材、已完成任务与索引。')
 }
 if(!/\.apk$/i.test(ev.path)||!questions.some(q=>libraryQuestion(q.text)))return
 let components,id
 if(pin.thunderCid&&pin.thunderAid)await optional(async()=>{
   const r=await query('honglian.cli')('thunder.third-party',{evidenceIndex:0})
   const s=r.data.source
   assertSource(s?.sha256===ev.sha256&&s.index===0&&s.cid===pin.thunderCid&&s.aid===pin.thunderAid&&s.size===ev.size)
   if(r.usable){components=r.data.components;id=r.id}
   if(!r.data.complete)emit('雷电未返回完整组件清单，另查 APK 内的静态声明和类定义。')
 },'雷电暂时不可用，仍将读取同一 APK 的静态内容。')
 if(!components){
   const a=await optional(()=>call('app',{evidenceId:ev.id,components:true}),'无法核对 APK 组件，请检查压缩结构和 WSL 环境。')
   if(!a)return
   assertSource(a.result?.source?.evidenceId===ev.id&&a.result.source.sha256===ev.sha256)
   components=a.result.components;id=a.artifactId
   track('dfir_app · components',id)
 }
 assertSource(components?.apkSha256===ev.sha256&&!!ev.sha256)
 emit('已读取 '+components.versionCount+' 条版本声明和 '+components.dex.length+' 个 DEX 文件。')
 if(!components.dexChecked||components.skipped)warn('有未解析的 APK 条目，不能据此判断组件缺失。')
 const request=questions.map(q=>[q,componentFact(q.text,components)]).filter(([,f])=>f)
 let dex
 if(request.some(([,f])=>f.kind==='dex')){
   dex=await optional(()=>call('app',{evidenceId:ev.id,verifyDex:true}),'baksmali 未能复核类清单，类数量仅保留候选。')
   if(dex){
     assertSource(dex.result.source?.sha256===ev.sha256&&dex.result.source.evidenceId===ev.id&&dex.result.components?.apkSha256===ev.sha256)
     track('baksmali · DEX 类清单',dex.artifactId)
   }
 }
 const verifications=new Map()
 for(const [q,hit] of request){
   add(found,q,hit.answer,hit.basis,id)
   const fact=found.find(x=>x.questionId===q.id)
   if(!fact||fact.conflict)continue
   if(hit.kind==='dex'&&dex){
     const v=dex.result.components
     if(sameDex(components,v)&&(!hit.namespace||v.namespaceCounts?.[hit.namespace]===hit.answer)){
       add(found,q,hit.answer,hit.basis,id,'dex',dex.artifactId)
     }else fact.conflict=true
   }
   if(hit.kind==='versionCount'){
     const seven=entries.find(e=>e.task.name==='app'&&!e.task.args.metadata&&!e.value.truncated&&e.value.tool==='archive')
     const sample=seven&&versionFiles(components,seven.value.stdout)
     if(sample){
       fact.check='versionCount'
       fact.references.push(reference(seven.artifactId,sample))
     }else if(sample===null)fact.conflict=true
   }
   if(!hit.version)continue
   const entry=hit.version.path
   if(!verifications.has(entry)&&verifications.size<32)
     verifications.set(entry,await optional(()=>call('app',{evidenceId:ev.id,versionEntry:entry}),'7-Zip 未能独立复读版本声明。'))
   const v=verifications.get(entry)
   if(!v)continue
   const r=v.result
   assertSource(r?.source?.evidenceId===ev.id&&r.source.sha256===ev.sha256&&r.versionEntry===entry)
   if(!progress.readers.some(x=>x.artifactId===v.artifactId))track('7-Zip · APK 版本声明',v.artifactId)
   if(r.sha256!==hit.version.sha256||r.version!==hit.answer)found.find(x=>x.questionId===q.id).conflict=true
   else add(found,q,hit.answer,hit.basis,id,'apkVersion',v.artifactId)
 }
}
