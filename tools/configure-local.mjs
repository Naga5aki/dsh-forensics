/** Operator-only initialization. Only trusted local configuration is accepted, never tool arguments. */
import {join,dirname,basename,isAbsolute,resolve} from 'node:path'
import {fileURLToPath} from 'node:url'
import {lstat,readFile,writeFile,rename,realpath} from 'node:fs/promises'
import {randomUUID} from 'node:crypto'
import {dataRoot} from '../lib/boundary.js'
import {requireValue as check,digest,hashFile,same,checked,readJSON} from '../lib/vm/runtime.js'
import {fields,verifyIsolated,checkChain,requireIdle,smallFile} from '../lib/vm/chain.js'
import {fileIdentity} from '../lib/vm/guard.js'
import {machineId} from '../lib/vm/create-offline.js'
import {myosDatabase} from '../lib/vendors/binding.js'
import {diskPaths} from '../lib/disk.js'

const hash=/^[a-f0-9]{64}$/
async function canonical(f,dir=false){
  check(typeof f==='string'&&isAbsolute(f)&&!/^([\\/]{2})/.test(f)&&!f.slice(2).includes(':')&&same(f,await realpath(f)),'CONFIG_UNSAFE_PATH')
  const s=await lstat(f)
  check(dir?s.isDirectory():s.isFile()&&s.nlink===1,'CONFIG_UNSAFE_FILE')
  return resolve(f)
}
async function readOptional(f){
  try{return await readFile(await canonical(f),'utf8')}catch(e){if(e.code==='ENOENT')return null;throw e}
}
const uniq=(list,entry,replace)=>{
  check(Array.isArray(list),'CONFIG_EXPECT_LIST')
  const old=list.find(p=>same(p.file,entry.file))
  check(!old||JSON.stringify(old)===JSON.stringify(entry)||replace,'CONFIG_CONFLICT_USE_REPLACE')
  return [...list.filter(p=>!same(p.file,entry.file)),entry]
}
export async function prepare(manifest,base={},replace=false){
  const m=manifest
  check(base&&typeof base==='object'&&!Array.isArray(base)&&m&&hash.test(m.sha256)&&hash.test(m.verifier?.sha256),'CONFIG_DIGEST_REQUIRED')
  const file=await canonical(m.file)
  const outputRoot=await canonical(m.outputRoot,true)
  const parserRoot=await canonical(m.parserRoot,true)
  for(const f of ['dissect/ntfs','dissect/regf','dissect/eventlog'])await checked(parserRoot,join(parserRoot,f),true)
  const verifier={file:await canonical(m.verifier.file),sha256:m.verifier.sha256}
  check(!same(file,verifier.file)&&await hashFile(verifier.file)===verifier.sha256,'CONFIG_ANALYZER_MISMATCH')
  if(base.vm?.verifier)check(base.vm.verifier.sha256===verifier.sha256&&same(base.vm.verifier.file,verifier.file)||replace,'CONFIG_VERIFIER_CONFLICT')
  if(base.disk?.parserRoot)check(same(base.disk.parserRoot,parserRoot)||replace,'CONFIG_PARSER_CONFLICT')
  const disk={...base.disk,parserRoot}
  const deps=diskPaths({disk})
  await canonical(deps.python)
  await canonical(deps.library)
  const entry={file,sha256:m.sha256,fileIdentity:await fileIdentity(file),outputRoot,prefetch:m.prefetch===true,allowCreate:m.allowCreate===true,allowBoot:m.allowBoot===true,
    cliSha256:m.cliSha256,masterSha256:m.masterSha256}
  check(hash.test(entry.cliSha256)&&hash.test(entry.masterSha256),'CONFIG_ENGINE_PIN_REQUIRED')
  if(m.id){
    const id=m.id
    check(machineId.test(id),'CONFIG_INVALID_VM')
    const dir=await checked(outputRoot,join(outputRoot,id),true)
    await requireIdle(dir)
    const job=await readJSON(outputRoot,id+'.json')
    const jobSha256=await hashFile(await checked(outputRoot,join(outputRoot,id+'.json')))
    const vmx=await checked(dir,join(dir,'vm.vmx'))
    check(job.id===id&&job.state==='generated'&&job.guardVerified&&job.started===false&&job.accountAlert===false&&same(job.vmx,vmx)&&
          jobSha256===m.jobSha256&&job.cliSha256===m.cliSha256&&job.masterSha256===m.masterSha256,'CONFIG_JOB_PIN')
    const data=await smallFile(vmx)
    verifyIsolated(fields(data),id)
    const chain=await checkChain(dir)
    check(chain.baseSha256===m.baseSha256&&digest(data)===m.vmxSha256&&chain.firstSector===m.firstSector,'CONFIG_VM_PIN')
    entry.binding={id,baseSha256:chain.baseSha256,firstSector:chain.firstSector,vmxSha256:digest(data),jobSha256}
    entry.auditedRuns=[]
    for(const r of m.auditedRuns??[]){
      check(/^[a-f0-9]{32}$/.test(r.nonce)&&hash.test(r.sha256),'CONFIG_RECEIPT_REQUIRED')
      const name='dfir-'+r.nonce+'-run.json'
      const record=await readJSON(dir,name)
      check(record.id===id&&record.state==='complete'&&record.nonce===r.nonce&&record.restored&&record.guardVerified&&record.beforeSha256===digest(data)&&
            record.analyzerSha256===verifier.sha256&&record.subjectDescriptorSha256===chain.baseSha256&&
            r.sha256===await hashFile(await checked(dir,join(dir,name))),'CONFIG_RECEIPT_CHANGED')
      entry.auditedRuns.push({nonce:r.nonce,sha256:r.sha256})
    }
  }else check(entry.allowCreate,'CONFIG_NEEDS_VM_OR_CREATE')
  const vendors={...base.vendors}
  if(m.vendors){
    const v=m.vendors,p={file,sha256:m.sha256}
    if(v.gesUrl){
      check(/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/?$/.test(v.gesUrl)&&Number.isSafeInteger(v.gesCid)&&Number.isSafeInteger(v.gesEid)&&v.gesCid>=0&&v.gesEid>=0,'CONFIG_LOCAL_GES_REQUIRED')
      Object.assign(p,{gesUrl:v.gesUrl,gesCid:v.gesCid,gesEid:v.gesEid})
    }
    if(v.myosCaseId){
      check([v.myosCaseId,v.myosMaterialId].every(x=>typeof x==='string'&&/^[a-z0-9_-]{1,128}$/i.test(x)),'CONFIG_MYOS_SCOPE')
      Object.assign(p,{myosCaseId:v.myosCaseId,myosMaterialId:v.myosMaterialId,myosDbFile:await canonical(v.myosDbFile)})
      await myosDatabase({evidencePaths:[file],evidenceHashes:[m.sha256],settings:{vendors:{subjects:[p]}}},0)
    }
    vendors.subjects=uniq(vendors.subjects??[],p,replace)
  }
  const evidenceFiles=[...(base.evidenceFiles??[])]
  if(!evidenceFiles.some(f=>same(f,file)))evidenceFiles.push(file)
  return {...base,evidenceFiles,disk,vendors,vm:{...base.vm,verifier,protectedSources:uniq(base.vm?.protectedSources??[],entry,replace)}}
}
async function main(){
  const args=process.argv.slice(2)
  check(args.length>=2&&args[0]==='--manifest'&&args.slice(2).every(x=>['--replace','--apply'].includes(x)),'Usage: node configure-local.mjs --manifest operator.json [--apply] [--replace]')
  const manifest=JSON.parse((await readFile(await canonical(resolve(args[1])),'utf8')).replace(/^\uFEFF/,''))
  const dest=join(await canonical(dataRoot,true),'settings.json')
  const previous=await readOptional(dest)
  const settings=await prepare(manifest,JSON.parse((previous??'{}').replace(/^\uFEFF/,'')),args.includes('--replace'))
  const next=JSON.stringify(settings,null,2)+'\n'
  const applied=args.includes('--apply')
  let backup=null
  if(applied&&next!==previous){
    const tag=randomUUID()
    const temp=join(dataRoot,'settings-'+tag+'.tmp')
    if(previous!==null){
      backup=join(dataRoot,'settings-'+tag+'.bak')
      await writeFile(backup,previous,{flag:'wx',mode:0o600,flush:true})
    }
    await writeFile(temp,next,{flag:'wx',mode:0o600,flush:true})
    check(await readOptional(dest)===previous,'CONFIG_CONCURRENT_EDIT')
    await rename(temp,dest)
    check(await readOptional(dest)===next,'CONFIG_WRITE_VERIFY')
  }
  console.log(JSON.stringify({applied,changed:next!==previous,dest,backup,sha256:digest(next),subjects:settings.vm.protectedSources.length,registeredRuns:manifest.auditedRuns?.length??0,vm:manifest.id}))
}
if(process.argv[1]&&same(fileURLToPath(import.meta.url),resolve(process.argv[1])))await main()