// Read-only APPAnalysis access. The model has no input for a port, case, app,
// file or hash. Only the local operator can bind a previously analyzed sample.
import {lstat} from 'node:fs/promises'
import {bindings,choose,same} from './binding.js'
import {runCli} from './transport.js'
import {apkComponents} from '../analysis.js'

const check=(ok,why='scope mismatch')=>{if(!ok)throw Error('APPAnalysis '+why)}
const text=value=>typeof value==='string'?value.slice(0,400):''
const title=row=>({name:text(row.name),company:text(row.company),suspected:row.suspected===true})
const kinds={'thunder.detail':'detail','thunder.permissions':'permissions','thunder.third-party':'third-party'}

async function invoke(ctx,p,port,args){
  const out=JSON.parse(await runCli(p.thunder,[...args,'--server','http://127.0.0.1:'+port,'--timeout','5s'],ctx.signal,ctx.workRoot))
  check(out?.success===true&&out.data,'reader failed')
  return out.data
}
export async function thunderHealth(ctx,p) {
  const fixed=ctx.settings?.vendors?.thunderPort
  const ports=fixed===undefined?[9112,9113]:[fixed]
  for(const port of ports){
    check(Number.isSafeInteger(port)&&port>=1024&&port<=65535,'invalid port')
    try{
      const health=await invoke(ctx,p,port,['health'])
      if(health.status==='ok'&&/^v\d{1,3}$/.test(health.api_version))
        return {status:'ok',version:health.api_version,port}
    }catch{ctx.signal?.throwIfAborted()}
  }
  throw Error('APPAnalysis local service unavailable')
}

export function staticFields(kind,data,source){
  const {cid,aid,sha256,size}=source
  check(data?.cid===cid&&data.aid===aid&&data.evidence_type==='APK')
  const view=data[kind.replace('-','_')]
  check(view?.support?.supported===true,'unsupported result')
  if(kind==='detail'){
    const {basic,file_hash}=view
    check(basic?.size_bytes===size&&file_hash?.sha256?.toLowerCase()===sha256)
    check(basic.analysis==='success'&&basic.package_name&&basic.app_version,'incomplete identity')
    return {packageName:text(basic.package_name),versionName:text(basic.app_version),appName:text(basic.app_name)}
  }
  if(kind==='permissions'){
    const {items,counts}=view
    const buckets=['normal','danger','other','signature'].map(k=>counts?.[k])
    check(Array.isArray(items)&&items.length<=4096&&items.every(x=>typeof x?.name==='string'&&x.name.length>0&&x.name.length<=400)
      &&buckets.every(n=>Number.isSafeInteger(n)&&n>=0)&&buckets.reduce((n,v)=>n+v,0)===items.length,'incomplete permissions')
    return {count:items.length,permissions:items.map(row=>({name:row.name,level:text(row.level)}))}
  }
  const {sdks,clues}=view
  check(kind==='third-party'&&[sdks,clues].every(x=>x===null||Array.isArray(x))&&
    (sdks?.length??0)+(clues?.length??0)<=4096,'invalid SDK list')
  const complete=sdks!==null&&clues!==null
  return {sdks:sdks?.map(title)??null,clues:clues?.map(row=>({name:text(row.name),className:text(row.className)}))??null,
    complete,...(complete?{}:{notice:'雷电未返回完整的组件列表。不能据此判断组件不存在。'})}
}

export async function readThunder(ctx,p,tool,index=0){
  const kind=kinds[tool]
  check(Object.hasOwn(kinds,tool),'unsupported operation')
  const file=await choose(ctx,index),pin=bindings(ctx)
  const {thunderCid:cid,thunderAid:aid}=pin
  const sha256=ctx.evidenceHashes?.[index]
  check(/\.apk$/i.test(file)&&typeof pin.file==='string'&&same(file,pin.file)&&/^[a-f0-9]{64}$/.test(sha256)
    &&pin.sha256===sha256&&[cid,aid].every(n=>Number.isSafeInteger(n)&&n>0),'bind the registered APK first')
  const stat=await lstat(file)
  check(stat.isFile())
  const source={index,sha256,size:stat.size,cid,aid}
  const {port}=await thunderHealth(ctx,p)
  const query=(...argv)=>invoke(ctx,p,port,argv)
  const confirm=async()=>{
    const current=await query('case','current')
    check(current.opened===true&&current.cid===cid)
    const hit=await query('evidence','by-hash','--algorithm','sha256','--hash',sha256,'--cid',String(cid))
    check(hit?.id===aid&&hit.cid===cid&&hit.sha256Val?.toLowerCase()===sha256&&hit.size===stat.size&&hit.analysis==='success')
  }
  await confirm()
  const result=staticFields(kind,await query('analysis',kind,'--cid',String(cid),'--aid',String(aid)),source)
  if(kind==='third-party'&&!result.complete){
    try{
      result.components=await apkComponents({path:file,size:source.size,sha256},ctx)
      result.notice='雷电的列表不完整。components 仅反映 APK 中可复查的版本声明与 DEX 命名空间，不证明实际运行、联网或 SDK 总数。'
    }catch(e){
      ctx.signal?.throwIfAborted()
      if(e.message==='SOURCE_CHANGED')throw e
      result.notice+=' 离线组件检查未成功，请检查 WSL 和 APK 格式。'
    }
  }
  await confirm()
  return {source,...result}
}
