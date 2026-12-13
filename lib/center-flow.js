// A deterministic local pass. No shell strings, model calls, or untrusted tool names.
import {basename,extname,relative} from 'node:path'
import {definitions,validate} from './definitions.js'
import {boundCase,stamp,json,allowSingles,pickedFiles,noWholeHash} from './boundary.js'
import {hashFile,inferKind} from './case-store.js'
import {withReadGuard,fileIdentity} from './vm/guard.js'
import {categoryOf,categories} from './route.js'
import {matchSource,matchSolve,readyToBoot,preflightReasons} from './vm/flow.js'
import {bindings} from './vendors/binding.js'
import {supplement,libraryQuestion,memoryQuestion} from './center-recovery.js'
import {countPcap} from './center-pcap.js'


const schemas=new Map(definitions.map(d=>[d.name,d.parameters]))
const ok=(value,code)=>{if(!value)throw Error(code)}
const standard=(type,file)=>{
 if(type&&type!=='auto'&&type!=='mixed')return type
 const ext=extname(file).toLowerCase()
 if(['.apk','.ipa'].includes(ext))return 'mobile'
 if(['.eml','.msg','.pst','.ost'].includes(ext))return 'mail'
 if(['.mp4','.mov','.avi','.mkv','.wav','.mp3','.m4a','.flac'].includes(ext))return 'media'
 if(ext==='.pdf')return 'document'
 return inferKind(file)
}
export const modes=['auto','mixed','computer','disk','windows','win-host','linux-server','linux','server','emulation','vm','phone','mobile','mobile-app','memory','pcap','network','database','database-app','sqlite','media','image','stego-encoding','audio','video','archive','mail','evtx','registry','timeline','logs','app','document','misc','file','reverse','cloud','drone','iot','other']
const binaryKinds=new Set(['windows','win-host','linux-server','server','linux','computer','disk'])
export function initialActions(type,ev,questionText,option={}) {
 const ext=extname(ev.path).toLowerCase()
 const kind=standard(type,ev.path), tasks=[]
 const add=(name,action,args={})=>tasks.push({name,args:{evidenceId:ev.id,...action?{action}:{},...args}})
 const wants=re=>re.test(questionText)
 if(['pcap','network'].includes(kind)){
  add('pcap','summary')
  if(wants(/DNS|域名|解析/i))add('pcap','dns',{limit:500})
  if(wants(/HTTP|请求|网址|URL/i))add('pcap','http',{limit:500})
  if(wants(/TLS|SNI|客户端问候/i))add('pcap','tls',{limit:500})
 }else if(kind==='memory'){
  const platform=option.platform||'auto'
  const plugin=platform==='linux'||platform==='auto'&&wants(/Linux|systemd|Ubuntu/i)?'linux':platform==='mac'||platform==='auto'&&wants(/macOS|Darwin/i)?'mac':'windows'
  if(plugin==='windows')add('memory',null,{plugin:'windows.info'})
  if(plugin==='linux'||platform==='auto'&&!wants(/windows|win\d+|macOS/i))add('memory',null,{plugin:'banners.Banners'})
  add('memory',null,{plugin:plugin+'.pslist'})
  if(plugin!=='mac'&&wants(/进程树|父进程|pstree/i))add('memory',null,{plugin:plugin+'.pstree'})
  if(plugin==='windows'&&wants(/连接|网络|netscan/i))add('memory',null,{plugin:'windows.netscan'})
 }else if(['database','database-app','sqlite'].includes(kind)||['.db','.db3','.sqlite','.sqlite3'].includes(ext)){
  add('sqlite','tables')
 }else if(['.evtx','.lnk','.pf'].includes(ext)){
  add('tools',ext==='.evtx'?'evtx':ext==='.lnk'?'lnk':'prefetch')
 }else if(kind==='registry')add('tools','registry')
 else if(['mobile','phone','mobile-app','app'].includes(kind)||kind==='reverse'&&['.apk','.ipa'].includes(ext))add(['.apk','.ipa'].includes(ext)?'app':'archive')
 else if(['archive'].includes(kind)||/^\.(zip|tar|7z|rar|tgz|gz)$/.test(ext))add('archive')
 else if(['media','image','audio','video','stego-encoding','drone'].includes(kind)){
  if(/\.(mp4|mov|avi|mkv|webm|wav|mp3|flac|m4a)$/i.test(ext)){
   add('media','probe')
   if(wants(/首帧|第一帧/))add('media','frame_hash')
  }else{
   add('media','metadata')
   if(wants(/二维码|条形码|QR/i))add('media','qr')
   if(wants(/识别|文字|OCR/i))add('media','ocr')
  }
 }else if(ext==='.eml')add('tools','eml')
 else if(ext==='.pdf')add('tools','pdfinfo')
 else if(binaryKinds.has(kind)){
  add('mount','inspect')
  if(wants(/计算机名|设备名|主机名|系统名|系统分区|远程|RDP/i))
    add('mount',wants(/RDP|远程/i)?'remote_sessions':'systems')
 }else if(kind==='reverse'){
  add('tools','file')
  if(wants(/格式|文件类型/))add('source','read',{encoding:'hex'})
 }
 else if(['.txt','.log','.md','.csv','.json'].includes(ext))add('source','read',{encoding:'utf-8'})
 else add('source','hash')
 if(tasks[0]?.name==='app'&&wants(/标识|包名|版本|权限|bundle|package|version|应用ID|构建号/i))
   add('app',null,{metadata:true})
 if(tasks[0]?.name==='archive'&&ext==='.zip'&&wants(/多少|几个|总数|数量/))add('archive',null,{metadata:true})
 if(wants(/\bsha[ \-_]?256\b/i)&&!tasks.some(t=>t.args.action==='hash'))add('source','hash')
 return tasks
}
// A question can select a fixed reader, never a path, command, SQL string, or executable.
function possible(row,ev,task,value){
 const q=row.text,a=task.args.action,name=task.name
 const stdout=String(value.stdout||'')
 const hit=(answer,basis,check='')=>answer&&String(answer).length<=400
   ?{answer:String(answer),basis,check}:null
 if(name==='source'&&a==='hash'&&/\bsha[ \-_]?256\b/i.test(q)&&
   !/分区|压缩包内|目录内|其中|提取|附件内|某个文件|首帧|文件夹|系统卷|卷内|内容中|镜像内/.test(q)&&
   /(?:整个|整份|原始|原件|检材本身|输入文件|当前文件|所给文件|本文件|本检材|文件整体)/.test(q)&&
   value.sha256===ev.sha256)return hit(value.sha256,'已登记的整个输入文件 SHA-256。','whole')
 if(name==='pcap'&&a==='summary'&&/(?:全部|总|共|一共|多少|数量)/.test(q)&&/数据包|报文|帧数|多少帧/.test(q)&&
   !/DNS|HTTP|TLS|目标|来自|过滤|会话|请求|响应|某|地址|端口|协议|TCP|UDP|ICMP/i.test(q)){
   const n=stdout.match(/(?:Number of packets|数据包数)\s*[:：]\s*([0-9]+)\s*(?:\r?\n|$)/i)
   return hit(n?.[1],'capinfos 返回的全文件数据包数。','pcap')
 }
 if(name==='tools'&&a==='file'&&/(?:程序|文件|二进制|可执行|样本)/.test(q)&&!/(?:压缩|打包|壳|加密|节区|依赖库|资源|图像|内部|嵌入|哪个文件|脚本)/.test(q)){
  const kind=stdout.match(/^[^\r\n:]+:\s+(ELF|PE32\+?|Mach-O)(?=\s|,|$)/m)?.[1]
  if(kind&&/(?:格式|文件类型)/.test(q)&&!/位数|平台|架构|大小端|及|同时/.test(q))return hit(kind,'file 识别的程序格式。未加载或执行文件。','format')
  if(kind&&/多少位|几位|位数/.test(q)&&!/公钥|地址|长度|哈希|及|同时/.test(q)){
   const bits=stdout.match(/\b(32|64)-bit\b/)?.[1]
   if(bits)return hit(bits,'file 对二进制位数的识别结果。')
  }
 }
 if(name==='mount'&&a==='inspect'&&value.tool==='disk_probe'){
  const d=value.data
  if(!d)return null
  if(/镜像|介质|逻辑盘/.test(q)&&/字节|bytes/i.test(q)&&!/分区|偏移|扇区|压缩|物理文件|簇|剩余|可用|未分配|每|单个/.test(q)&&
   /多少|大小|容量|总共/.test(q)&&Number.isSafeInteger(d.mediaBytes)&&d.mediaBytes>0)
   return hit(String(d.mediaBytes),'只读解析得到逻辑介质字节数。',d.reader==='Raw'&&d.mediaBytes===ev.size?'raw':'')
  if(/分区表(?:的)?(?:类型|格式)|分区(?:方案|样式)/.test(q)&&/^(GPT|MBR)$/.test(d.scheme))return hit(d.scheme,'根据磁盘分区表结构判断。')
  if(/扇区/.test(q)&&/字节|bytes/i.test(q)&&/每个|大小|扇区长度/.test(q)&&!/(?:物理|分区|起始|偏移)/.test(q)&&d.reader!=='Raw'&&Number.isSafeInteger(d.sectorBytes))
    return hit(String(d.sectorBytes),'镜像容器记录的逻辑扇区大小。')
 }
 if((name==='app'||name==='archive')&&task.args.metadata&&!value.truncated){
  let meta
  try{meta=JSON.parse(stdout)}catch{return null}
  const ipa=/\.ipa$/i.test(ev.path)
  const android=meta.program==='zipfile + aapt'&&/\.apk$/i.test(ev.path)
  const claim=(field,answer,basis)=>{
   const result=hit(answer,basis)
   if(android&&result&&field!=='versionCode')result.appField=field
   return result
  }
  if(name==='app'&&android&&/权限/.test(q)&&/多少|几项|几个|总数|数量/.test(q)&&
    !/组件|插件|危险|系统|签名|自定义|普通|敏感|哪个|不含|授予|运行时|实际|包名|版本|分别|列出|哪些|第三方|SDK|其中|除了|不包括|包含.*权限.*权限|仅|特殊/.test(q)&&
    Array.isArray(meta.permissionNames)&&meta.permissionCount===meta.permissionNames.length&&meta.permissionCount>0){
    return {...claim('permissionCount',meta.permissionCount,'AAPT 解析的显式权限声明数量。'),names:meta.permissionNames}
  }
  if(name==='app'&&!libraryQuestion(q)&&!/组件|插件|依赖|扩展|内嵌|签名|第三方|文件名|共有|数量|权限/.test(q)){
    const identity=/包名|应用(?:程序)?(?:的)?(?:标识符|ID)|bundle[ _-]?(?:id|identifier)|package[ _-]?name/i.test(q)
    const version=/版本|version/i.test(q)
    if(identity&&!version)return claim('packageName',ipa?meta.CFBundleIdentifier:meta.packageName,ipa?'主应用 Info.plist 的 CFBundleIdentifier。':'AndroidManifest 中的应用包名。')
    if(version&&!identity&&!/系统|Android 版本|iOS 版本|最低|SDK/i.test(q)){
      const code=/版本号内部|内部版本|构建号|versionCode|CFBundleVersion/i.test(q)
      const field=ipa?(code?'CFBundleVersion':'CFBundleShortVersionString'):(code?'versionCode':'versionName')
      if(typeof meta[field]==='string'&&/^[A-Za-z0-9][\w.-]{0,179}$/.test(meta[field]))return claim(field,meta[field],'应用版本字段 '+field+'。')
    }
  }
  if(/(?:压缩包|归档|ZIP)/i.test(q)&&/文件/.test(q)&&/多少|数量|几个|总数/.test(q)&&
   !/图片|文本|目录数|文件夹|隐藏|嵌套|后缀|大小|字节|包含目录|\.[a-z0-9]{1,5}\b|已删除|加密/i.test(q)&&
   /普通文件|文件总数|共有多少个文件|一共有几个文件/.test(q)&&Number.isSafeInteger(meta.files)&&meta.files>=0)
    return hit(String(meta.files),'按 ZIP 中央目录统计普通文件，排除目录和链接。','zip')
 }
 if(name==='sqlite'&&a==='tables'&&!value.hasMore&&Array.isArray(value.rows)&&
   /(?:唯一|只有一|第一个).*(?:表名|表的名称)|唯一.*表.*叫什么/.test(q)&&!/字段|视图|记录|自增|系统表/.test(q)){
  const rows=value.rows.filter(r=>r.type==='table'&&!/^sqlite_/i.test(r.name))
  if(rows.length===1)return hit(rows[0].name,'SQLite 结构中唯一的用户表。')
 }
 if(name==='media'&&a==='qr'&&/(?:二维码|条形码|QR)/i.test(q)&&/(?:内容|结果|文本|数据)/.test(q)){
  const rows=stdout.trim().split(/\r?\n/).filter(Boolean)
  if(rows.length===1&&rows[0].length<=240&&!/(?:password|token|secret|口令|密码|私钥)/i.test(rows[0]))
   return hit(rows[0],'本机二维码工具仅识别出一行文本。未打开其中的链接。')
 }
 if(name==='media'&&a==='frame_hash'&&/首帧|第一帧/.test(q)&&/MD5/i.test(q)){
  return hit(stdout.match(/\b[0-9a-f]{32}\b/i)?.[0],'首帧解码后由 FFmpeg 返回的 MD5。')
 }
 if(name==='tools'&&a==='pdfinfo'&&/页数|多少页/.test(q)&&!/第.*页/.test(q))
  return hit(stdout.match(/^Pages:\s*(\d+)\s*$/mi)?.[1],'PDF 文档的 Pages 字段。')
 if(name==='tools'&&a==='eml'&&/主题|subject/i.test(q)){
  if(/发件人|收件人|回复次数|时间|附件|最早|最后/.test(q))return null
  let subject
  try{subject=JSON.parse(stdout)?.headers?.Subject}catch{return null}
  if(typeof subject==='string'&&!/[\x00-\x1f]/.test(subject)&&stdout.includes(subject))
    return hit(subject.trim(),'邮件的 Subject 字段。未渲染 HTML 或打开附件。')
 }
 if(name==='memory'&&task.args.plugin?.endsWith('.pslist')&&/进程名|进程名称|哪个进程/.test(q)){
  const request=memoryQuestion(q)
  if(request?.kind==='name'&&!value.truncated){
   const pid=String(request.pid)
   const data=stdout.split(/\r?\n/).map(r=>r.split('\t').map(s=>s.trim()))
   const header=data.find(r=>r.includes('PID')&&r.some(x=>/^(ImageFileName|COMM|NAME)$/i.test(x)))
   if(header){
    const names=[...new Set(data.filter(r=>r[header.indexOf('PID')]===pid).map(r=>r[header.findIndex(x=>/^(ImageFileName|COMM|NAME)$/i.test(x))]).filter(Boolean))]
    if(names.length===1)return hit(names[0],'内存进程清单中 PID '+pid+' 对应的唯一进程名。')
   }
  }
 }
 return null
}
export function chooseCandidates(qs,ev,entries,count){
 const results=[]
 for(const row of qs){
  if(count>1&&!row.text.toLowerCase().includes(basename(ev.path).toLowerCase()))continue
  for(const {task,artifactId,value} of entries){
   const hit=possible(row,ev,task,value)
   if(!hit)continue
   results.push({...hit,questionId:row.id,references:[{artifactId,quote:hit.answer}]})
   break
  }
 }
 return results
}

// AAPT and APPAnalysis must agree on the actual field, not just a text fragment.
// Only a local, pinned subject can opt this APK into a read-only vendor query.
export function compareApp(f,reply,artifactId){
 const field=f.appField
 if(!field||!reply||!artifactId)return
 if(field==='permissionCount'){
  if(!Array.isArray(reply.permissions)||!Array.isArray(f.names))return
  const other=reply.permissions.map(x=>x.name).sort()
  if(String(reply.count)!==f.answer||JSON.stringify(other)!==JSON.stringify(f.names)){
   f.conflict=true
   return
  }
 }else{
  if(!['packageName','versionName'].includes(field)||!reply[field])return
  if(reply[field]!==f.answer){f.conflict=true;return}
 }
 f.check=field==='permissionCount'?'permissions':'app'
 f.references.push({artifactId,quote:f.answer})
}

const method={
 phoneCounts:'核对同一手机检材的编号、大小、任务状态和结果数，与 MYOS 简要统计及概览逐项比对。',
 phoneSummary:'核对同一手机检材的编号、大小、完成状态、起止时间和耗时，逐项比对 MYOS 概览和简报中的文件数、结果数及合计。仅限产品汇总，子任务明细不可用。',
 appIndex:'核对同一手机的 MFS 应用索引，排除重复行并逐项计数，与概览交叉比对。',
 dex:'分别通过 DEX 类定义表和 baksmali 枚举类，逐个文件核对排序后的类名摘要和记录数，指定命名空间另比对计数。',
 versionCount:'逐项核对解析成功的版本声明与 7-Zip 文件列表中的所有 META-INF/*.version 条目。',
 apkVersion:'用 7-Zip 独立读回 APK 中同一条版本声明，与隔离解析结果逐字节核对 SHA-256 和版本。',
 processes:'检查 StarMem 报告来源和完整性，逐条比对 Volatility 的 PID、父进程号和进程名。',
 process:'在同一镜像的完整 StarMem 进程表与 Volatility 进程表中按 PID 唯一定位，核对相应字段。',
 kernel:'逐项核对 Volatility 提取的内核版本与 StarMem 系统报告的 linux_version 字段。一致性仅适用于此字段。',
 app:'在同一 APK 上用独立 AAPT 与绑定的雷电应用详情核对相应字段，文件摘要、大小和应用编号均已匹配。',
 permissions:'对同一 APK 的权限声明按名称排序，与雷电清单逐项比较名称及总数，并核对文件摘要。',
 raw:'核对原始裸盘的逻辑容量与登记时的文件字节数，并完成全文件复算。',
 format:'独立读取文件头签名和格式字段，与 file 工具识别结果核对一致。',
 zip:'分别用 ZIP 中央目录和 7-Zip 条目清单计数，普通文件总数一致。',
 pcap:'独立读取经典 PCAP 文件头，按记录的捕获长度逐条检查至文件末尾，记录数与 capinfos 输出一致。',
 suspend:'交换区休眠标记、交换页摘要与只读取证系统的 blkid 类型一致。',
 raid:'核对阵列的 UUID、成员 UUID、条带大小、成员完整性及来宾只读探测。',
 partition_sha256:'在宿主上直接解析原始镜像，独立复算同一分区的偏移、长度和 SHA-256。来宾结果与独立读取一致。',
 whole:'对选中的完整文件重新读取并计算 SHA-256，核对初次登记的摘要。'
}
export function matchesPartition(guest,host,source,ev){
 const d=host?.data?.partitionDigest
 return !!guest&&!!d&&host.tool==='disk_probe'&&host.readOnly==='windows_share_read'&&
  matchSource(source,ev)&&matchSource(host.source,ev)&&
  Number.isSafeInteger(guest.index)&&guest.index>0&&Number.isSafeInteger(guest.offsetBytes)&&guest.offsetBytes>=0&&
  Number.isSafeInteger(guest.lengthBytes)&&guest.lengthBytes>0&&/^[a-f0-9]{64}$/.test(guest.sha256)&&
  ['index','offsetBytes','lengthBytes','sha256'].every(k=>guest[k]===d[k])
}
const startTime=()=>new Date().toISOString()
const allowedToVerify=new Set(['suspend','raid','partition_sha256'])
const handleGuard=(paths,handler)=>process.platform==='win32'?withReadGuard(paths,handler):
 handler({assertHeld:async()=>{}},new AbortController().signal)
export function makeFlow({runtime,root,config,scope,input,state,assertCurrent,signal,selection,guardFiles=handleGuard}){
 const progress=state.public
 const emit=(text)=>{
  progress.events.push({at:startTime(),text})
  if(progress.events.length>60)progress.events.shift()
 }
 const warn=text=>{if(progress.warnings.length<30)progress.warnings.push(text)}
 const stage=(phase,message,n,total=0)=>{
  Object.assign(progress,{phase,message,processedBytes:0,totalBytes:total,completedSteps:n})
  emit(message)
 }
 const count=amount=>{progress.processedBytes=Math.min(progress.totalBytes,progress.processedBytes+amount)}
 const skip=input.skipWholeHash===true
 const runningScope={...scope,signal,onBytes:count,[noWholeHash]:skip,[pickedFiles]:selection,onJob:({tool,jobId,action})=>{
  if(tool==='dfir_vm'&&action==='solve'){
   progress.jobId=jobId
   state.vmJob=jobId
  }
  state.lastTask={tool,jobId,action}
 }}
 const call=async(key,args={})=>{
  assertCurrent()
  runningScope.signal.throwIfAborted()
  const name='dfir_'+key
  validate(schemas.get(name),args)
  if(progress.caseId&&key!=='open')ok((await boundCase(root,scope)).caseId===progress.caseId,'CASE_CHANGED')
  const res=await runtime.call(name,args,runningScope)
  runningScope.signal.throwIfAborted()
  assertCurrent()
  return res
 }
 const list=async()=>{
  const panel=await runtime.panel(scope)
  ok(panel.caseId===progress.caseId,'CASE_CHANGED')
  return panel.rows
 }
 async function start(){
  const cfg=allowSingles(config,[...selection.keys()])
  const items=[]
  for(const f of input.evidence){
   const {main}=await stamp(f.path,scope,cfg,root)
   ok(!main.dir,'FILES_ONLY')
   if(selection.has(main.path))ok(json(selection.get(main.path))===json(main),'SELECTION_CHANGED')
   ok(!items.some(x=>relative(x.path,main.path)===''),'DUPLICATE_INPUT')
   items.push(main)
  }
  ok(items.length>0,'NO_INPUT')
  const total=items.reduce((n,x)=>n+x.size,0)
  const pinned=items.some(item=>config?.vm?.protectedSources?.some(x=>typeof x.file==='string'&&relative(x.file,item.path)===''))
  const category=categoryOf(input)
  ok(!pinned||category==='computer','VM_REQUIRED')
  const isVm=category==='computer'
  ok(!skip||isVm,'VM_REQUIRED')
  if(isVm){progress.mode='vm';progress.type='computer'}
  progress.category=category
  progress.skills=categories[category].skills
  if(isVm){
    ok(items.length===1,'VM_ONE_SOURCE')
    const pin=config?.vm?.protectedSources?.find(x=>typeof x.file==='string'&&relative(x.file,items[0].path)==='')
    ok(pin,'VM_SOURCE_NOT_REGISTERED')
  }
  const files=items.map(x=>x.path)
  const active=await boundCase(root,scope).catch(e=>{if(e.code!=='NO_CASE')throw e;return null})
  if(active){
   ok(active.evidence.every(e=>(e.hashMode==='identity')===skip),'CASE_ALREADY_BOUND')
   ok(active.evidence.length===files.length&&active.evidence.every((e,i)=>relative(e.path,files[i])==='')&&
      json(active.questions.map(({id,text})=>({id,text})))===json(input.questions),'CASE_ALREADY_BOUND')
   progress.caseId=active.caseId
  }
  const verifyLater=[]
  const choices=[]
  const flag=async (evList)=>{
   const routes=(await call('triage',{limit:100})).routes||[]
   progress.readerGroups=[...new Set(routes.map(r=>r.label))].slice(0,16)
   for(let i=0;i<evList.length;i++){
    const ev=evList[i]
    stage('inspect','读取检材 '+(i+1)+' / '+evList.length,i+1)
    const entries=[]
    const text=input.questions.map(r=>r.text).join('\n')
    let platform=input.platform,memState
    const kind=standard(input.type,ev.path)
    if(kind==='memory'&&evList.length===1&&(!platform||platform==='auto')&&input.questions.some(q=>memoryQuestion(q.text))){
     try{
       const {result}=await call('mcp',{action:'call',backend:'lovelymem.mcp',tool:'get_case_context',arguments:{}})
       ok(result?.caseId===progress.caseId&&result.tool==='get_case_context'&&result.result?.evidenceIndex===0,'SOURCE_CHANGED')
       memState=result.result
       if(['windows','linux','mac'].includes(memState.os))platform=memState.os
     }catch(e){
       runningScope.signal.throwIfAborted()
       if(['SESSION_CHANGED','CASE_CHANGED','SOURCE_CHANGED'].includes(e.message))throw e
     }
    }
    for(const task of initialActions(input.type,ev,text,{...input,platform})){
     const label='dfir_'+task.name+(task.args.metadata?' · metadata':task.args.action||task.args.plugin?' · '+(task.args.action||task.args.plugin):'')
     try{
      const {result,artifactId}=await call(task.name,task.args)
      ok(result?.source?.evidenceId===ev.id&&result?.source?.sha256===ev.sha256,'SOURCE_CHANGED')
      entries.push({task,artifactId,value:result})
      emit('已读取 '+label)
      progress.readers.push({tool:label,artifactId,evidenceId:ev.id})
     }catch(e){
      runningScope.signal.throwIfAborted()
      if(['SESSION_CHANGED','CASE_CHANGED','SOURCE_CHANGED'].includes(e.message))throw e
      warn(label+' 未返回可用结果，请检查文件格式、离线依赖或符号文件。')
     }
    }
    const found=chooseCandidates(input.questions,ev,entries,evList.length)
    const pin=evList.length===1?bindings({settings:config,caseId:progress.caseId,evidencePaths:[ev.path],evidenceHashes:[ev.sha256]}):{}
    if(evList.length===1)await supplement({ev,kind,platform,memState,questions:input.questions,
      entries,found,pin,call,progress,emit,warn,signal:runningScope.signal})
    if(evList.length===1&&found.some(f=>f.appField)){
     if(pin.thunderCid&&pin.thunderAid){
      for(const type of ['detail','permissions']){
       const group=found.filter(f=>f.appField&&(f.appField==='permissionCount')===(type==='permissions'))
       if(!group.length)continue
       const tool='thunder.'+type
       try{
        const {result,artifactId}=await call('mcp',{backend:'honglian.cli',action:'call',tool,arguments:{evidenceIndex:0}})
        const data=result?.result
        ok(result?.caseId===progress.caseId&&result.tool===tool&&result.evidenceEligible&&
          data?.source?.index===0&&data.source.sha256===ev.sha256&&data.source.size===ev.size&&
          data.source.cid===pin.thunderCid&&data.source.aid===pin.thunderAid,'SOURCE_CHANGED')
        progress.readers.push({tool:'雷电手机分析 · '+tool,artifactId,evidenceId:ev.id})
        for(const f of group)compareApp(f,data,artifactId)
        if(group.some(f=>f.conflict))warn('清单与雷电静态结果不同，需复核。')
        else if(group.every(f=>f.check))emit('雷电与 Android 清单已独立核对'+(type==='detail'?'应用信息。':'权限名称及数量。'))
       }catch(e){
        runningScope.signal.throwIfAborted()
        if(['SESSION_CHANGED','CASE_CHANGED','SOURCE_CHANGED'].includes(e.message))throw e
        warn('雷电未能核对已绑定的 APK，请检查当前打开的案件和解析状态。')
       }
      }
     }
    }
    if(found.some(r=>r.check==='pcap')){
     const total=await countPcap(ev.path,ev.size,runningScope.signal)
     for(const f of found.filter(r=>r.check==='pcap')){
      if(total===null)f.check=''
      else if(String(total)!==f.answer){f.conflict=true;warn('两个数据包计数不一致，需核对封装格式。')}
      else emit('PCAP 文件结构与数据包计数独立核对一致。')
     }
    }
    for(const f of found){
     if(f.check==='format'){
      const raw=entries.find(e=>e.task.name==='source'&&e.task.args.encoding==='hex')
      const hex=raw?.value.text||''
      const elf=/^7f454c460[12]0[12]01/.test(hex)
      const mach=/^(feedfa[cf][ef]|cefaedfe|cffaedfe)/.test(hex)
      const pe=/^4d5a/.test(hex)&&hex.length>=128?Buffer.from(hex.slice(120,128),'hex').readUInt32LE()*2:-1
      const matched=f.answer==='ELF'?elf:f.answer==='Mach-O'?mach:
        pe>=128&&hex.slice(pe,pe+8)==='50450000'&&hex.slice(pe+48,pe+52)===(f.answer==='PE32+'?'0b02':'0b01')
      if(!matched)f.check=''
      else f.references.push({artifactId:raw.artifactId,quote:hex.slice(0,32)})
     }else if(f.check==='zip'){
      const seven=entries.find(e=>['app','archive'].includes(e.task.name)&&!e.task.args.metadata)
      const detail=seven?.value.stdout?.split(/^----------\s*$/m)?.[1]
      const marks=detail?.match(/^Folder = -\r?$/gm)
      if(!marks)f.check=''
      else if(marks.length!==Number(f.answer)){f.conflict=true;warn('压缩包的两次计数有差异，需核对链接和目录。')}
      else f.references.push({artifactId:seven.artifactId,quote:'Folder = -'})
     }
    }
    choices.push(...found)
   }
   ok(progress.readers.length>0,'NO_READER_RESULT')
  }
  const vmPass=async ev=>{
   stage('preflight','核对火眼、VMware、只读保护和网络隔离',1)
   const pre=(await call('vm',{action:'preflight',disks:[[0]]})).result
   const reason=pre.blockers?.[0]
   ok(readyToBoot(pre),(Object.hasOwn(preflightReasons,reason)||['READ_GUARD','VM_IDENTITY_NOT_REGISTERED'].includes(reason))?reason:'VM_NOT_READY')
   if(pre.vmId)progress.vmId=pre.vmId
   state.preflight=pre
   if(pre.vmId){
    const probe=(await call('guest',{action:'probe',vmId:pre.vmId})).result
    ok(probe?.running===false,'VM_ALREADY_ACTIVE')
   }
   stage('vm','火眼仿真与 VMware 只读取证',2)
   const out=await call('vm',{action:'solve',disks:[[0]],...(pre.vmId?{vmId:pre.vmId}:{})})
   const v=out.result,r=v?.receipt
   ok(matchSolve(v,ev,pre.vmId)&&out.jobId===state.vmJob,'VM_UNCONFIRMED')
   progress.vmId=v.vmId
   progress.vmComplete=true
   progress.readers.push({tool:'dfir_vm · solve',artifactId:out.artifactId,evidenceId:ev.id})
   stage('screen','核对本次虚拟机截图、串口结果和关机状态',3)
   const screen=await call('guest',{action:'read_screen',vmId:v.vmId,jobId:state.vmJob})
   const ocr=screen.result?.analysis
   const post=(await call('guest',{action:'probe',vmId:v.vmId})).result
   ok(post.running===false&&screen.jobId===out.jobId&&screen.result?.recorded===true&&
    v.artifact?.source==='workstation-checkpoint-display'&&v.artifact.sha256===ocr?.frameSha256&&
    ocr.type==='offline_verifier'&&ocr.independentEvidence===false,'VM_SCREEN_UNCONFIRMED')
   progress.screenAvailable=true
   progress.screenSha256=ocr.frameSha256
   progress.screenChecks={matched:ocr.checks.filter(x=>x.state==='match').length,total:ocr.checks.length}
   if(progress.screenChecks.matched<progress.screenChecks.total)warn('有画面字段未识别或不一致。复核依赖原始证据。')
   progress.restored=r.restored
   progress.stopped=true
   progress.nonce=v.nonce
   stage('compare','独立核对来宾与宿主结果',4)
   let part
   if(v.findings.some(f=>f.kind==='partition_sha256')){
    const g=v.output?.digest
    ok(g?.index&&g.index===r.hashPartition,'VM_PARTITION_MISMATCH')
    ok(Number.isSafeInteger(g.lengthBytes)&&g.lengthBytes>0,'VM_PARTITION_MISMATCH')
    progress.totalBytes=g.lengthBytes
    runningScope.onPartitionProgress=(done,total)=>{
      ok(total===g.lengthBytes&&done<=total,'VM_PARTITION_MISMATCH')
      progress.processedBytes=done
    }
    progress.message='宿主独立计算第 '+g.index+' 分区完整 SHA-256'
    emit(progress.message)
    const redo=await call('mount',{action:'partition_sha256',partition:g.index,evidenceId:ev.id,requestId:'center-'+progress.runId})
    ok(matchesPartition(g,redo.result,v.source,ev),'VM_PARTITION_MISMATCH')
    progress.processedBytes=g.lengthBytes
    progress.partition=redo.result.data.partitionDigest
    progress.readers.push({tool:'dfir_mount · partition_sha256',artifactId:redo.artifactId,evidenceId:ev.id})
    part=redo
   }
   for(const f of v.findings){
    const extra=f.kind==='partition_sha256'&&part
    if(extra)ok(f.answer===progress.partition.sha256,'VM_PARTITION_MISMATCH')
    const references=[{artifactId:out.artifactId,quote:f.guestQuote},{artifactId:v.staticArtifactId,quote:f.hostQuote}]
    if(extra)references.push({artifactId:extra.artifactId,quote:f.answer})
    choices.push({questionId:f.questionId,basis:extra?f.basis.replace('需与独立分区摘要复核。','独立分区复算已匹配。'):f.basis,
     answer:f.answer,references,check:allowedToVerify.has(f.kind)?f.kind:''})
   }
   state.vmArtifact=out.artifactId
  }

  const publish=async (bound,priorRows)=>{
   const facts=new Map()
   for(const hit of choices){
    const same=facts.get(hit.questionId)
    if(!same)facts.set(hit.questionId,hit)
    else if(same.answer!==hit.answer)facts.set(hit.questionId,{conflict:true})
   }
   const current=await list()
   for(const q of current){
    const prior=priorRows.find(r=>r.id===q.id)
    // Never replace a human decision or an answer originating in another job.
    if(prior&&prior.status!=='pending')continue
    const hit=facts.get(q.id)
    if(!hit||hit.conflict){
     if(q.status!=='pending')continue
     const basis=hit?'不同来源的结果冲突，请分别核对检材和工具产物。':
       /光盘|ISO\s*(?:镜像|内核)|casper\/vmlinuz/i.test(q.text)?'未获得与题目指定光盘对应的内核原文，不使用取证盘或已安装系统的内核代答。':
       '当前本机读取结果不足以确定该题。可结合本案产物交由dsh-forensics 主助手进一步研判。'
     await call('answer',{questionId:q.id,status:hit?'conflict':'blocked',basis})
     continue
    }
    if(q.status!=='pending'&&!(isVm&&q.status==='candidate'&&q.answer===hit.answer&&
       q.references?.some(r=>r.artifactId===state.vmArtifact)))continue
    const {questionId,answer,basis,references,check}=hit
    await call('answer',{questionId,status:'candidate',answer,basis,references})
    if(check&&Object.hasOwn(method,check))verifyLater.push(hit)
   }
   if(skip)stage('identity','核对只读句柄、文件标识、大小与时间。未计算整盘哈希。',progress.totalSteps-2)
   else stage('rehash','复算原件完整 SHA-256，检验前后是否一致',progress.totalSteps-2,total)
   // A new guard scope forces a new full read. Later checks reuse it only while the handle remains held.
   await guardFiles(files,async(fresh,loss)=>{
    const earlier=runningScope.signal
    runningScope.signal=AbortSignal.any([earlier,loss])
    try{
     for(const e of bound.evidence){
      if(skip)ok(e.hashMode==='identity'&&e.sha256===null&&e.fileIdentity===await fileIdentity(e.path),'SOURCE_CHANGED')
      else ok(!!e.sha256&&await hashFile(e.path,runningScope.signal,count)===e.sha256,'SOURCE_CHANGED')
      await fresh.assertHeld()
     }
     if(skip)progress.identityMatched=true
     else progress.sourceMatched=true
     stage('verify','回查原文和引用，仅导出复核通过的答案',progress.totalSteps-1)
     for(const f of verifyLater){
      const row=(await list()).find(r=>r.id===f.questionId)
      ok(row?.status==='candidate'&&row.answer===f.answer&&row.references.length===f.references.length&&
        row.references.every((r,i)=>r.artifactId===f.references[i].artifactId&&r.quote===f.references[i].quote),'CASE_CHANGED')
      await call('verify',{questionId:f.questionId,verdict:'verified',method:method[f.check],quote:f.answer})
     }
     if(isVm)await call('note',{text:'dsh-forensics已核对本次虚拟机采集、截图及关机恢复记录。未登录原系统。任务 '+state.vmJob+'。',evidenceRef:state.vmArtifact})
     const rows=await list()
     progress.verified=rows.filter(q=>q.status==='verified').length
     progress.answered=rows.filter(q=>q.answer).length
     progress.total=rows.length
     const exports=[]
     for(const kind of ['report','writeup','submission']){
      const a=await call(kind)
      exports.push({kind,artifactId:a.artifactId})
     }
     await fresh.assertHeld()
     progress.exports=exports
     progress.message='已处理 '+rows.length+' 题，已核实 '+progress.verified+' 题。'
    }finally{runningScope.signal=earlier}
   })
  }
  progress.totalSteps=isVm?7:input.mode==='prepare'?1:files.length+3
  await guardFiles(files,async(guard,loss)=>{
   runningScope.signal=AbortSignal.any([signal,loss])
   stage('register',skip?'只读登记并核对镜像身份。未计算整盘哈希。':active?'核对当前案件与检材':'只读登记检材并计算 SHA-256',0,active||skip?0:total)
   const bound=active?await call('scope',{action:'show',limit:100}):await call('open',{
     caseName:input.caseName,type:category,evidence:files.map(path=>({path})),questions:input.questions,timezone:'Asia/Shanghai'})
   progress.caseId=bound.caseId
   ok(bound.evidence.length===items.length&&bound.evidence.every((e,i)=>relative(e.path,items[i].path)===''&&e.size===items[i].size),'SOURCE_CHANGED')
   const before=await list()
   await guard.assertHeld()
   if(!isVm&&input.mode==='prepare'){
    progress.message='题单已就绪，可在dsh-forensics 主助手中继续。'
    return
   }
   if(isVm)await vmPass(bound.evidence[0])
   else await flag(bound.evidence)
   await guard.assertHeld()
   await publish(bound,before)
   await guard.assertHeld()
  })
  progress.completedSteps=progress.totalSteps
  progress.phase='complete'
  emit(progress.message)
 }
 return start
}
