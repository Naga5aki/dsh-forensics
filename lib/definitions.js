const s={type:'string'},i={type:'integer'},b={type:'boolean'}
const obj=(properties,required=[])=>({type:'object',properties,required,additionalProperties:false})
const list=items=>({type:'array',items})
const pick=(...values)=>({type:'string',enum:values})
const page={offset:i,limit:i}
const bg={background:b,requestId:s}
const input={evidenceId:s,relativePath:s,...bg}
const questionList=list(obj({id:s,text:s},['id','text']))
const vmFields={action:pick('preflight','create','list','status','start','stop','checkpoint','resume','solve','capture','review_run'),vmId:s,disks:list(list(i)),partition:i,nonce:s,delaySeconds:i,...bg}
export const definitions=[
 ['open','按会话开案，按七类填写 type。计算机题必经火眼和断网 VMware 仿真。复核会话只传 reviewCaseId。',{caseName:s,type:pick('computer','mobile','linux-server','memory','pcap','reverse','auto'),evidence:list(obj({path:s,kind:s},['path'])),questions:questionList,timezone:s,newCase:b,reviewCaseId:s}],
 ['scope','查看本案或追加题单；用户要求复核时 share 产生复核 ID。',{action:pick('show','share'),questions:questionList,...page}],
 ['route','给一题推荐方法和工具。',{text:s},['text']],
 ['triage','识别已登记题目的检材、方向和推荐工具。',page],
 ['check','列出题单、候选答案、复核进度与无效引用。',page],
 ['checkpoint','保存下一步或检查原件摘要并恢复本案。',{action:pick('save','resume'),next:s,...page},['action']],
 ['note','记录发现或阻塞。带 occurredAt 则记入时间线；不传文本时列出。',{text:s,occurredAt:s,source:s,evidenceRef:s,...page}],
 ['timeline','按时间合并去重带时间的笔记，保留原始时间。',page],
 ['answer','记录候选答案并绑定本案工具产物和逐字引文。缺证可标 blocked 或 conflict。',{questionId:s,answer:s,basis:s,status:pick('candidate','blocked','conflict'),references:list(obj({artifactId:s,quote:s},['artifactId','quote']))},['questionId','basis']],
 ['verify','独立回查来源、时区及字段后复核，verified 要求提供已登记且包含答案的原文。',{questionId:s,verdict:pick('verified','insufficient','conflict'),method:s,quote:s},['questionId','verdict','method']],
 ['report','保存本案所有题目的 Markdown 报告。',{}],
 ['writeup','保存含时间线、分析过程和证据索引的 Markdown 报告。',{}],
 ['submission','只导出当前复核通过项到本地 JSON，无网络提交。',{}],
 ['artifact','按 ID 分页读取本案产物，或另存文本笔记。offset 按字符。',{action:pick('read','write'),artifactId:s,offset:i,name:s,text:s},['action']],
 ['job','查看当前案任务与异常中断，读结果或请求取消。',{action:pick('status','output','cancel'),jobId:s}],
 ['skill','用 query 查内置和已启用的个人技能，传 id 读取 Markdown。个人技能仅作方法参考，不扩展授权。',{query:s,id:s,limit:i}],
 ...['kb','wiki'].map(id=>[id,'检索离线取证方法索引，不能作为案件证据。',{query:s,limit:i},['query']]),
 ['tools','列出依赖与状态。带 evidenceId 可运行文件、文档、日志工具；python 使用 script 或本案 .py 的 scriptArtifactId，在断网 WSL 内只读 sys.argv[1]。',{...input,action:pick('list','find','probe','file','pdfinfo','pdftotext','evtx','python','hash','read','mmls','fsstat','fls','ewfinfo','lnk','mft','prefetch','registry','plist','eml','yara','sqlite_cli','binwalk','rabin2','readelf','strings','rg','istat','apk_list'),inode:i,query:s,script:s,scriptArtifactId:s,sector:i,...page}],
 ['source','读本案文件或列目录。offset 按字节，每页最多 64 KiB。',{...input,action:pick('hash','read','list'),encoding:pick('hex','utf-8','utf-16le','gb18030'),...page},['evidenceId']],
 ['search','精确检索文件，返回字节偏移及原文。',{...input,query:s,encoding:pick('utf-8','utf-16le'),...page},['evidenceId','query']],
 ['mount','只读磁盘取证。inspect 检查 GPT、休眠和 RAID，systems 定位主机名，remote_sessions 核对 RDP 事件，iso_kernel 检索连续存放的 Ubuntu 光盘内核，可传镜像绝对字节偏移 isoOffset，partition_sha256 用 partition 指定分区号。segments 为从零起的分段检材索引，长任务用 background。',{...input,action:pick('mmls','fls','fsstat','ewfinfo','list','inspect','systems','remote_sessions','iso_kernel','partition_sha256'),partition:i,isoOffset:i,segments:list(i),sectorBytes:i,sector:i,...page},['evidenceId','action']],
 ['sqlite','复制 SQLite 与 WAL 并核验哈希，在只读副本上分页查询。',{...input,action:pick('tables','schema','query'),sql:s,...page},['evidenceId','action']],
 ['pcap','capinfos/tshark 离线分析，offset 为已读帧数，limit 为每批帧数。',{...input,action:pick('summary','dns','http','tls','flows','frames'),...page},['evidenceId']],
 ['memory','Volatility 离线查看进程、系统信息或网络记录。',{...input,plugin:pick('banners.Banners','windows.info','windows.pslist','windows.pstree','windows.netscan','linux.pslist','linux.pstree','mac.pslist')},['evidenceId']],
 ['media','读取图像元数据、OCR、二维码、首帧 MD5 或音视频流信息。',{...input,action:pick('metadata','probe','ocr','qr','frame_hash'),language:pick('eng','chi_sim+eng')},['evidenceId']],
 ['archive','只读查看压缩包条目。ZIP 可指定 metadata 统计普通文件和目录，不解压到磁盘。',{...input,metadata:b},['evidenceId']],
 ['app','离线查看 APK、IPA。metadata 读取应用详情，components 单独核对 APK 的组件版本和 DEX 类定义，仅说明包内静态内容。verifyDex 单独用 baksmali 对照类清单。versionEntry 可用 7-Zip 复查单条 META-INF/*.version。',{...input,metadata:b,components:b,verifyDex:b,versionEntry:s},['evidenceId']],
 ['mcp','厂商适配器。list/status 后用 schema 和 backend 查工具列表，再带 tool 查参数。call 使用 arguments。',{action:pick('list','status','schema','call','close'),backend:pick('myos.mcp','honglian.cli','lovelycarve.cli','lovelyspark.mcp','lovelymem.mcp'),tool:s,arguments:{type:'object',additionalProperties:true},...page,...bg},['action']],
 ['vm','火眼与 VMware。先 preflight。已登记只读原件用 solve 自动取证并登记候选，partition=0 仅查元数据，省略则按题单匹配分区摘要。capture 对受控 VM 临时开机并从主机截图，review_run 复核已登记的串口回执。长任务用 background。disks 从零计数。',vmFields,['action']],
 ['emulate','兼容仿真入口，与 dfir_vm 同一实现。',vmFields,['action']],
 ['guest','用 probe 查本案 VM。read_screen 用离线 OCR 核对已完成的截图，可传本案对应的 jobId。受保护镜像使用 last_screen 取最近画面，采集期间 screenshot 返回当前采集帧。仅已授权普通副本可以固定查询、取回白名单文件或按 frameId 导航。',{action:pick('probe','exec','pull','screenshot','ui_action','last_screen','read_screen'),vmId:s,jobId:s,query:pick('hostname','processes','time','os'),fileId:s,frameId:s,input:pick('click','up','down','left','right','tab','pageup','pagedown'),x:i,y:i,...bg},['action','vmId']]
].map(([id,description,properties,required])=>({name:'dfir_'+id,description,parameters:obj(properties,required)}))
export function validate(schema,value,path='args'){
 const type=schema.type
 if(type==='array'&&Array.isArray(value)){
   for(const v of value)validate(schema.items,v,path+'[]')
 }else if(type==='object'&&value&&typeof value==='object'&&!Array.isArray(value)){
   for(const key of schema.required||[])if(!Object.hasOwn(value,key))throw Error(path+' 缺少 '+key)
   for(const [k,v] of Object.entries(value)){
     if(Object.hasOwn(schema.properties||{},k))validate(schema.properties[k],v,path+'.'+k)
     else if(!schema.additionalProperties||['__proto__','prototype','constructor'].includes(k))throw Error(path+' 未声明的参数 '+k)
   }
 }else if(type==='integer'? !Number.isSafeInteger(value) : ['array','object'].includes(type)||typeof value!==type||schema.enum&&!schema.enum.includes(value))throw Error(path+' 类型或取值不符')
}
