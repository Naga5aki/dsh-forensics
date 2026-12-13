import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {Worker} from 'node:worker_threads'
import {join,basename,dirname,resolve,isAbsolute} from 'node:path'
import {existsSync,readFileSync} from 'node:fs'
import * as fs from 'node:fs/promises'
import {homedir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {diskActions,diskOperation} from './disk.js'
import {inspectWindows} from './windows-artifacts.js'
import {inputFile,requireText,getArtifact,digest} from './boundary.js'
import {hashFile} from './case-store.js'
const run=promisify(execFile)
const program=process.env.ProgramFiles||'C:/Program Files'
const python=join(homedir(),'AppData/Local/Programs/Python/Python312')
const bins={
  tshark:join(program,'Wireshark/tshark.exe'),capinfos:join(program,'Wireshark/capinfos.exe'),
  archive:join(program,'7-Zip/7z.exe'),ocr:join(program,'Tesseract-OCR/tesseract.exe'),
  ffmpeg:join(program,'ffmpeg/bin/ffmpeg.exe'),zbar:join(program,'ZBar/bin/zbarimg.exe'),
  ffprobe:join(program,'ffmpeg/bin/ffprobe.exe'),exiftool:join(program,'ExifTool/exiftool.exe'),
  vol:join(python,'Scripts/vol.exe'),
  thunder:join(program,'Honglian/APPAnalysis/skills/bin/hlapp.exe'),
  wsl:join(process.env.SystemRoot||'C:/Windows','System32/wsl.exe'),
  evtx:join(python,'python.exe')
}
export function paths(settings={}) {
 return Object.fromEntries(Object.entries(bins).map(([id,defaultPath])=>{
  const path=settings.executables?.[id]||defaultPath
  return [id,{path,state:isAbsolute(path)&&existsSync(path)?'located':'missing'}]
 }))
}
// vol.exe writes to a pipe. On Chinese Windows the inherited code page can
// fail on a single Unicode process name, even when the memory parser succeeds.
export function volatilityEnvironment(parent=process.env) {
 const env=Object.fromEntries(Object.entries(parent).filter(([k])=>k.toUpperCase()!=='PYTHONIOENCODING'))
 env.PYTHONIOENCODING='utf-8:backslashreplace'
 return env
}
async function cli(id,argv,ctx,input) {
 const bin=paths(ctx.settings)[id]
 if(!bin||bin.state!=='located')throw Error('未定位工具 '+id)
 const options={cwd:dirname(bin.path),windowsHide:true,timeout:120000,signal:ctx.signal,maxBuffer:id==='archive'&&argv[0]==='x'?1024:8*1024*1024}
 if(id==='vol')options.env=volatilityEnvironment()
 const child=run(bin.path,argv,options)
 if(input){
  child.child.stdin.on('error',()=>{}) // The receiver also verifies the full digest.
  child.child.stdin.end(input)
 }
 const {stdout,stderr}=await child
 return {tool:id,stdout,stderr:stderr.slice(0,1024)}
}
// Reject partial rows and duplicate process IDs before comparing two process lists.
export function linuxTasks(stdout){
 const rows=String(stdout).split(/\r?\n/).filter(s=>s.trim()).map(l=>l.split('\t').map(x=>x.trim()))
 const i=rows.findIndex(r=>r.includes('PID')&&r.includes('PPID')&&r.includes('COMM'))
 if(i<0||i+1===rows.length)return
 const header=rows[i],list=[],seen=new Set()
 for(const r of rows.slice(i+1)){
   const pid=r[header.indexOf('PID')],ppid=r[header.indexOf('PPID')],name=r[header.indexOf('COMM')]
   if(!/^\d{1,8}$/.test(pid)||!/^\d{1,8}$/.test(ppid)||!name||seen.has(+pid))return
   if(header.includes('TID')&&pid!==r[header.indexOf('TID')])return
   seen.add(+pid)
   list.push({pid:+pid,ppid:+ppid,name})
 }
 return list
}
const offlineReader=readFileSync(new URL('./offline_read.py',import.meta.url),'utf8')
const apkReader=readFileSync(new URL('./apk_components.py',import.meta.url),'utf8')
export async function apkComponents(ev,ctx,review=false) {
 if(!/\.apk$/i.test(ev.path)||!ev.sha256)throw Error('仅支持已登记的 APK')
 const info=await isolate(ev,{action:review?'apk_dex_list':'apk_components'},ctx)
 const result=JSON.parse(info.stdout)
 if(result.apkSha256!==ev.sha256)throw Error('SOURCE_CHANGED')
 return result
}
const fixedReads=['eml','yara','sqlite_cli','binwalk','rabin2','readelf','strings','rg','istat','apk_list']
export const operations=[...fixedReads,...diskActions,'hash','read','list','mmls','fls','fsstat','ewfinfo','file','pdfinfo','pdftotext','evtx','python','lnk','mft','prefetch','registry','plist']
export async function isolate(ev,a,ctx) {
 const path=ev.path.replaceAll('\\','/'),name=basename(path)
 if(!/^[A-Za-z]:\//.test(path))throw Error('WSL 仅支持本地盘')
 const file='/evidence/'+name, source='/mnt/'+path[0].toLowerCase()+path.slice(2)
 const opt=['-d',ctx.settings?.wslDistro||'kali-linux','--exec','/usr/bin/timeout','-k','3','90','/usr/bin/bwrap',
 '--unshare-all','--unshare-user','--disable-userns','--die-with-parent','--new-session','--cap-drop','ALL','--clearenv',
 '--ro-bind','/usr','/usr','--symlink','usr/bin','/bin','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64',
 '--dev','/dev','--proc','/proc','--tmpfs','/tmp','--dir','/evidence','--ro-bind',source,file,'--chdir','/tmp',
 '--setenv','PATH','/usr/bin','--setenv','LANG','C.UTF-8','--setenv','HOME','/tmp','--','/usr/bin/prlimit','--cpu=80','--as=2147483648','--nproc=48','--fsize=67108864','--']
 const mountOffset=Number.isSafeInteger(a.sector)&&a.sector>=0?['-o',String(a.sector)]:[]
 const commands={mmls:['mmls',file],fls:['fls','-p',...mountOffset,file],fsstat:['fsstat',...mountOffset,file],file:['file',file],pdfinfo:['pdfinfo',file],pdftotext:['pdftotext','-layout',file,'-'],ewfinfo:['ewfinfo',file]}
 commands.plist=['python3','-I','-B','-c','import plistlib,json,sys; print(json.dumps(plistlib.load(open(sys.argv[1],"rb")), ensure_ascii=False, default=str))',file]
 if(a.action==='python')commands.python=['python3','-I','-B','-c',requireText(a.script,'隔离 Python 代码',16000),file]
 const apk=['apk_components','apk_dex_list'].includes(a.action)
 if(fixedReads.includes(a.action)||a.action==='package_metadata'||apk){
   const query=a.action==='rg'?requireText(a.query,'literal match',1024):''
   if(/[\0\r\n]/.test(query))throw Error('单行匹配')
   if(a.action==='istat'&&(!Number.isSafeInteger(a.inode)||a.inode<0||a.sector!==undefined&&(!Number.isSafeInteger(a.sector)||a.sector<0)))throw Error('inode 和 sector 必须是非负整数')
   if(a.action==='istat'&&/\.ex?\d\d$/i.test(path))throw Error('本机 istat 只用于裸盘，EWF 元数据请用 dfir_mount fsstat')
   if(a.action==='apk_dex_list'){
     const conf=['17','21','25'].map(v=>'/etc/java-'+v+'-openjdk')
     opt.splice(opt.indexOf('--dev'),0,...conf.flatMap(p=>['--ro-bind-try',p,p]))
   }
   const args=[...opt,'python3','-I','-B','-c',apk?apkReader:offlineReader,a.action,file,a.action==='istat'?String(a.inode):query,String(a.sector??0)]
   let result
   try{result=await cli('wsl',args,ctx)}
   catch(e){
     // WSL need not mount removable media. Only retry an absent read-only input,
     // before the reader has started. This path is unavailable for VM images.
     if(!String(e.stderr).includes("bwrap: Can't find source path "+source+":")||
        !Number.isSafeInteger(ev.size)||ev.size<1||ev.size>64*1024**2||!ev.sha256||
        /\.(?:ex?\d\d|vmdk|vhdx?|qcow2|img|raw|mem|dmp|dd)$/i.test(path))throw e
     const at=args.indexOf(source)
     if(at<1||args[at-1]!=='--ro-bind')throw e
     ctx.signal?.throwIfAborted()
     const bytes=await fs.readFile(ev.path,{signal:ctx.signal})
     if(bytes.length!==ev.size||digest(bytes)!==ev.sha256)throw Error('SOURCE_CHANGED')
     args.splice(at-1,2,'--ro-bind-data','0')
     result=await cli('wsl',[...args,ev.sha256],ctx,bytes)
   }
   const body=JSON.parse(result.stdout)
   return {tool:'wsl',operation:a.action,program:body.program??'email.parser',stdout:body.text??result.stdout,truncated:!!body.truncated}
 }
 const spec=Object.hasOwn(commands,a.action)&&commands[a.action]
 if(!spec)throw Error('不支持此离线分析操作')
 return cli('wsl',[...opt,...spec],ctx)
}
function page(a) {
 const limit=a.limit??50,offset=a.offset??0
 if(!Number.isSafeInteger(limit)||limit<1||limit>500||!Number.isSafeInteger(offset)||offset<0)throw Error('limit 1–500，offset 非负整数')
 return {limit,offset}
}
async function sqlite(ev,a,ctx) {
 const dir=await fs.mkdtemp(join(ctx.workRoot,'db-'))
 try{
 const path=join(dir,'snapshot.db')
 const copy=async(s,d,hash)=>{
  await fs.copyFile(s,d)
  if(await hashFile(d,ctx.signal)!==hash)throw Error('数据库副本与登记哈希不一致')
 }
 await copy(ev.path,path,ev.sha256)
 const companions=ev.companions||[]
 for(const suffix of ['-wal','-shm','-journal']){
  const side=companions.find(s=>s.path===ev.path+suffix)
  if(side)await copy(side.path,path+suffix,side.sha256)
  else if(existsSync(ev.path+suffix))throw Error('需单独登记含 WAL 的主数据库，以便连同附属文件核验')
 }
 const result=await new Promise((ok,fail)=>{
   const worker=new Worker(new URL('./query-worker.js',import.meta.url),{workerData:{path,sql:a.sql,action:a.action,...page(a)},resourceLimits:{maxOldGenerationSizeMb:128}})
   let result
   const abort=()=>{worker.terminate();fail(Error('数据库查询超时或取消'))}
   const timer=setTimeout(abort,15000)
   ctx.signal?.addEventListener('abort',abort,{once:true})
   worker.once('message',m=>{result=m})
   worker.once('error',fail)
   worker.once('exit',()=>{clearTimeout(timer);ctx.signal?.removeEventListener('abort',abort);result?ok(result):fail(Error('查询终止'))})
 })
 return {...result,companions:companions.map(s=>({name:basename(s.path),sha256:s.sha256}))}
 }finally{await fs.rm(dir,{recursive:true,force:true,maxRetries:3,retryDelay:100})}
}
async function read(ev,a) {
 const offset=page(a).offset
 const h=await fs.open(ev.path,'r')
 try{
   const buf=Buffer.alloc(65536)
   const {bytesRead}=await h.read(buf,0,buf.length,offset)
   const data=buf.subarray(0,bytesRead)
   return {offset,nextOffset:offset+bytesRead<ev.size?offset+bytesRead:null,text:a.encoding==='hex'?data.toString('hex'):new TextDecoder(a.encoding||'utf-8').decode(data)}
 }finally{await h.close()}
}
async function search(ev,a,ctx) {
 const needle=Buffer.from(requireText(a.query,'检索词',1024),a.encoding==='utf-16le'?'utf16le':'utf8')
 const {offset,limit}=page(a)
 const h=await fs.open(ev.path,'r')
 try{
 const matches=[],buf=Buffer.alloc(1024*1024+needle.length+128)
 let next=offset
 while(next<ev.size&&matches.length<limit){
  ctx.signal?.throwIfAborted()
  const {bytesRead}=await h.read(buf,0,buf.length,next)
  if(!bytesRead)break
  const chunk=buf.subarray(0,bytesRead),step=Math.min(bytesRead,1024*1024)
  let index=0
  while((index=chunk.indexOf(needle,index))>=0&&index<step){
    const begin=Math.max(0,index-64)
    matches.push({byte:next+index,excerpt:chunk.subarray(begin,index+needle.length+96).toString(a.encoding==='utf-16le'?'utf16le':'utf8')})
    index+=needle.length
    if(matches.length===limit){next+=index;break}
  }
  if(matches.length!==limit)next+=step
 }
 return {matches,nextOffset:next<ev.size?next:null}
 }finally{await h.close()}
}
export async function analyze(tool,c,a,ctx) {
 const item=c.evidence.find(e=>e.id===a.evidenceId)
 if(!item)throw Error('请指定已登记的 evidenceId')
 if(item.stamp.main.dir&&!a.relativePath&&['tools','mount','source'].includes(tool)) {
   const {limit,offset}=page(a),entries=await fs.readdir(item.path,{withFileTypes:true})
   return {entries:entries.slice(offset,offset+limit).filter(e=>!e.isSymbolicLink()).map(e=>({name:e.name,dir:e.isDirectory()})),total:entries.length}
 }
 const ev=await inputFile(c,{...a,signal:ctx.signal}),p=ev.path
 let data
 const nativeDisk=['mount','tools'].includes(tool)&&/\.ex?01$/i.test(p)&&['mmls','fsstat','fls','ewfinfo'].includes(a.action)
 if(nativeDisk||tool==='mount'&&diskActions.includes(a.action))data=await diskOperation(ev,a,ctx)
 else if(tool==='search')data=await search(ev,a,ctx)
 else if(tool==='sqlite')data=await sqlite(ev,a,ctx)
 else if(tool==='pcap'){
   if(!a.action||a.action==='summary')data=await cli('capinfos',['-a','-e','-c','-s',p],ctx)
   else{
     const filters={dns:'dns',http:'http.request',flows:'tcp || udp',frames:'frame',tls:'tls.handshake.type == 1'}
     if(!Object.hasOwn(filters,a.action))throw Error('未知流量分析操作')
     const fields=['frame.number','frame.time_epoch','ip.src','ip.dst','tcp.stream','udp.stream','dns.qry.name','http.host','http.request.uri','tls.handshake.extensions_server_name']
     const {offset,limit}=page(a)
     data=await cli('tshark',['-n','-r',p,'-Y','('+filters[a.action]+') && frame.number > '+offset,'-c',String(offset+limit),'-T','fields','-E','header=y',...fields.flatMap(k=>['-e',k])],ctx)
     data.frameRange=[offset+1,offset+limit]
   }
 }else if(tool==='memory'){
   const plugins=['banners.Banners','windows.info','windows.pslist','windows.pstree','windows.netscan','linux.pslist','linux.pstree','mac.pslist']
   const plugin=a.plugin||'windows.info'
   if(!plugins.includes(plugin))throw Error('离线插件范围 '+plugins.join(', '))
   data=await cli('vol',['--offline','-q','-f',p,plugin],ctx)
   if(plugin==='linux.pslist')data.processCount=linuxTasks(data.stdout)?.length
 }else if(tool==='app'||tool==='archive'){
   if(tool==='app'&&[a.components,a.metadata,a.verifyDex,a.versionEntry!==undefined].filter(Boolean).length>1)
     throw Error('一次只选择一种 APK 读取方式')
   if(tool==='app'&&a.verifyDex){
     data={tool:'wsl',operation:'apk_dex_list',components:await apkComponents(ev,ctx,true)}
   }else if(tool==='app'&&a.versionEntry!==undefined){
     if(a.metadata||a.components||!/\.apk$/i.test(p)||!/^META-INF\/[a-zA-Z0-9][a-zA-Z0-9.-]{0,119}_[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}\.version$/.test(a.versionEntry))
       throw Error('请选择单个 APK 版本声明')
     const result=await cli('archive',['x','-tzip','-so','-spd','--',p,a.versionEntry],ctx)
     const version=result.stdout.trim()
     if(result.stderr||result.stdout.length>256||!/^[0-9][0-9a-zA-Z._+-]{0,79}$/.test(version))
       throw Error('无法独立读取 APK 版本声明')
     data={tool:'archive',operation:'apk_version',versionEntry:a.versionEntry,version,sha256:digest(result.stdout),stdout:result.stdout}
   }else if(a.components&&tool==='app'){
     data={tool:'wsl',operation:'apk_components',components:await apkComponents(ev,ctx)}
   }else if(a.metadata){
     if(!/\.(zip|ipa|apk)$/i.test(p))throw Error('仅支持 ZIP、IPA 或 APK 的结构化元数据')
     data=await isolate(ev,{action:'package_metadata'},ctx)
   }else data=await cli('archive',['l','-slt','-sccUTF-8','--',p],ctx)
 }
 else if(tool==='media'){
   if(a.action==='qr')data=await cli('zbar',['--quiet','--raw',p],ctx)
   else if(a.action==='frame_hash')data=await cli('ffmpeg',['-nostdin','-v','error','-protocol_whitelist','file','-format_whitelist','mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,png_pipe,jpeg_pipe,avi','-i',p,'-map','0:v:0','-frames:v','1','-f','framemd5','-'],ctx)
   else if(a.action==='ocr')data=await cli('ocr',[p,'stdout','-l',a.language==='eng'?'eng':'chi_sim+eng'],ctx)
   else if(a.action==='probe')data=await cli('ffprobe',['-v','error','-protocol_whitelist','file','-format_whitelist','mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,png_pipe,jpeg_pipe,mp3,ogg,wav,flac,avi,mpeg,mpegts,flv,aac,h264,hevc','-show_format','-show_streams','-of','json',p],ctx)
   else data=await cli('exiftool',['-j','-G1',p],ctx)
 }else if(['lnk','mft','prefetch','registry'].includes(a.action))data={windows:await inspectWindows(ev,a,ctx)}
 else if(a.action==='python'&&a.scriptArtifactId){
   const source=await getArtifact(c,a.scriptArtifactId)
   if(source.meta.tool!=='artifact'||a.script||!source.meta.name.endsWith('.py'))throw Error('请选择本案独立保存的 .py 脚本')
   data={...await isolate(ev,{...a,script:source.bytes.toString()},ctx),scriptSha256:source.meta.sha256}
 }
 else if(a.action==='read')data=await read(ev,a)
 else if(a.action==='evtx'){
   const {offset,limit}=page(a)
   const r=await cli('evtx',['-I','-B','-X','utf8',fileURLToPath(new URL('./evtx_read.py',import.meta.url)),p,String(offset),String(limit)],ctx)
   const out=JSON.parse(r.stdout)
   data={tool:'evtx',parser:'python-evtx',stdout:out.records.map(x=>x.xml).join('\n'),returned:out.records.length,offset:out.offset,nextOffset:out.nextOffset}
 }
 else if(a.action==='sqlite_cli'&&((item.companions?.length||item.stamp.sidecars?.length)||ev.child))throw Error('附属文件或目录内数据库请改用 dfir_sqlite，保留 WAL')
 else if(a.action==='hash'||tool==='source')data={sha256:await hashFile(p,ctx.signal),size:ev.size,kind:ev.kind}
 else data=await isolate(ev,a,ctx)
 return {source:{evidenceId:ev.id,relativePath:a.relativePath,sha256:ev.sha256,...ev.hashMode==='identity'?{hashMode:'identity',fileIdentity:ev.fileIdentity}:{}},...data}
}
