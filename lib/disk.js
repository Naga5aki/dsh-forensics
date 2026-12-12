import {homedir} from 'node:os'
import {join, isAbsolute, extname} from 'node:path'
import {lstat, realpath} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {images} from './vm/images.js'
import {invoke, same, requireValue as check} from './vm/runtime.js'
import {withReadGuard} from './vm/guard.js'

export const diskActions=['inspect','partition_sha256','systems','remote_sessions','iso_kernel']
const script=fileURLToPath(new URL('./disk_probe.py',import.meta.url))
export function diskPaths(settings={}){
  const d=settings.disk||{}
  return {python:d.python||join(homedir(),'AppData/Local/Programs/Python/Python312/python.exe'),
    library:d.library||join(process.env.ProgramFiles||'C:/Program Files','Honglian/BootMagixV4/libewf.dll'),
    parserRoot:d.parserRoot}
}
async function trusted(path,dir=false){
  check(typeof path==='string'&&isAbsolute(path)&&!path.startsWith('\\\\')&&!path.startsWith('//')&&same(path,await realpath(path)),'DISK_TOOL_PATH')
  const st=await lstat(path)
  check(dir?st.isDirectory():st.isFile(),'DISK_TOOL_PATH')
  return path
}
export async function diskRead(paths,opts={},ctx={}){
  const {python,library,parserRoot}=diskPaths(ctx.settings)
  const input={paths,action:opts.action||'inspect',sectorBytes:opts.sectorBytes??512}
  check((diskActions.includes(input.action)||['fsstat','fls'].includes(input.action))&&[512,1024,2048,4096,8192].includes(input.sectorBytes),'DISK_PARAMETERS')
  if(opts.prefetch&&input.action==='remote_sessions')input.prefetch=true
  if(input.action==='iso_kernel'&&opts.isoOffset!==undefined){
    check(Number.isSafeInteger(opts.isoOffset)&&opts.isoOffset>=0,'DISK_ISO_OFFSET')
    input.isoOffset=opts.isoOffset
  }
  if(input.action==='partition_sha256'||input.action==='iso_kernel'&&opts.partition!==undefined){
    check(Number.isSafeInteger(opts.partition)&&opts.partition>=1&&opts.partition<=4096,'DISK_PARTITION_REQUIRED')
    input.partition=opts.partition
  }
  if(['fsstat','fls'].includes(input.action)){
    check(opts.sector===undefined||opts.partition===undefined,'DISK_SELECT_PARTITION_OR_SECTOR')
    if(opts.sector!==undefined){
      check(Number.isSafeInteger(opts.sector)&&opts.sector>=0,'DISK_SECTOR')
      input.sector=opts.sector
    }
    if(opts.partition!==undefined){
      check(Number.isSafeInteger(opts.partition)&&opts.partition>=1&&opts.partition<=4096,'DISK_PARTITION_REQUIRED')
      input.partition=opts.partition
    }
    input.offset=opts.offset??0
    input.limit=opts.limit??50
    check(Number.isSafeInteger(input.offset)&&input.offset>=0&&input.offset<=1000000&&
          Number.isSafeInteger(input.limit)&&input.limit>=1&&input.limit<=500,'DISK_PAGE')
  }
  if(['systems','remote_sessions','fsstat','fls'].includes(input.action))input.parserRoot=await trusted(parserRoot,true)
  if(/^\.ex?01$/i.test(extname(paths[0])))input.library=await trusted(library)
  let finalLine,done=0,length
  input.reportBytes=input.action==='partition_sha256'&&typeof ctx.onPartitionProgress==='function'
  const onLine=input.reportBytes?line=>{
    check(finalLine===undefined,'DISK_DUPLICATE_RESULT')
    const row=/^bytes (\d+) (\d+)$/.exec(line)
    if(!row){finalLine=line;return}
    const n=Number(row[1]),size=Number(row[2])
    check(Number.isSafeInteger(n)&&Number.isSafeInteger(size)&&n>=done&&n<=size&&size>0&&
          (length===undefined||length===size),'DISK_INVALID_PROGRESS')
    if(n===done)return
    done=n
    length=size
    ctx.onPartitionProgress(n,size)
  }:undefined
  const result=await invoke(await trusted(python),['-I','-B','-S',script],{signal:ctx.signal,onLine,
     input:Buffer.from(JSON.stringify(input),'utf8'),timeout:['partition_sha256','iso_kernel'].includes(input.action)?12*3600000:3600000})
  check(result.code===0,'DISK_READ_FAILED_VERIFY_ORDER_OR_PARSER')
  const data=JSON.parse(onLine?finalLine:result.stdout)
  if(onLine)check(done>0&&done===length&&data.partitionDigest?.lengthBytes===length,'DISK_INCOMPLETE_PROGRESS')
  check(Number.isSafeInteger(data.mediaBytes)&&data.mediaBytes>0&&Array.isArray(data.partitions),'DISK_INVALID_RESULT')
  return data
}
export async function diskOperation(ev,args,ctx){
  check(!ev.child,'DISK_REGISTER_IMAGE_FILE')
  const idx=ctx.evidencePaths.indexOf(ev.path)
  const segments=args.segments||[idx]
  check(idx>=0&&Array.isArray(segments)&&segments[0]===idx,'DISK_FIRST_SEGMENT_REQUIRED')
  const [disk]=await images([segments],ctx)
  const paths=disk.map(p=>p.file)
  if(['ewfinfo','mmls'].includes(args.action))args={...args,action:'inspect'}
  return withReadGuard(paths,async(guard,loss)=>{
    const signal=AbortSignal.any([ctx.signal,loss].filter(Boolean))
    const data=await diskRead(paths,args,{...ctx,signal})
    await guard.assertHeld()
    return {tool:'disk_probe',data,segments,readOnly:'windows_share_read'}
  })
}