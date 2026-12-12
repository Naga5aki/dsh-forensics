// A native computer overview normally enumerates the entire case's dev/*.
// Give it an isolated directory with one registered FS index and DiskPartitions.
// Never include other materials, ResultsStatistics or application databases.
import {basename,dirname,join} from 'node:path'
import {mkdtemp,realpath,lstat,readFile,writeFile,copyFile,mkdir,rm,statfs} from 'node:fs/promises'
import {createHash,randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {same,myosDatabase,bindings,myosRows} from './binding.js'
import {withReadGuard} from '../vm/guard.js'
import {hashFile} from '../case-store.js'
import {tmpdir} from 'node:os'

const check=(ok,msg='MYOS material snapshot mismatch')=>{if(!ok)throw Error(msg)}
const columns=[['Name','Count','Percentage'],['name','size','filesystem','encrypt','entryid']]
export function partitionStatistics(obj){
  check(Array.isArray(obj?.datas)&&obj.datas.length===2)
  const groups=columns.map(schema=>{
    const matches=obj.datas.filter(v=>isDeepStrictEqual(v.keys_en,schema))
    check(matches.length===1)
    const rows=matches[0].datas
    check(Array.isArray(rows)&&rows.length<=1024&&rows.every(r=>Array.isArray(r)&&r.length===schema.length&&r.every(v=>
      v===null||Number.isSafeInteger(v)||typeof v==='string'&&v.length<=1024&&!/[\x00-\x1f]/.test(v))))
    return rows
  })
  check(groups[1].length>0)
  return {fileTypes:groups[0].map(([category,count,share])=>({category,count,share})),
          partitions:groups[1].map(([name,size,fileSystem,encryption,entryId])=>({name,size,fileSystem,encryption,entryId}))}
}

async function checkedStat(path){
  const s=await lstat(path,{bigint:true})
  check(s.isFile()&&s.nlink===1n&&same(path,await realpath(path)))
  return [s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].map(String)
}
const companions=async db=>{
  const rows=[]
  for(const suffix of ['','-wal','-shm','-journal']){
    try{rows.push({suffix,stat:await checkedStat(db+suffix)})}
    catch(e){if(!suffix||e.code!=='ENOENT')throw e}
  }
  check(!rows.some(x=>x.suffix==='-journal'),'MYOS index has a pending journal')
  return rows
}
export function validateOverview(snapshot,scope,expected){
  const {leaf,temp,name}=scope
  const root=join(temp,name),dev=join(root,'dev')
  check(same(snapshot?.caseDir,temp)&&snapshot.caseName===name&&same(snapshot.caseRootPath,root)&&
    same(snapshot.materialsRootPath,dev)&&snapshot.sanitizePasswords===true&&snapshot.materials?.length===1)
  const material=snapshot.materials[0]
  check(material.materialDirName===leaf&&same(material.materialDir,join(dev,leaf))&&material.hasFSDataMfs===true)
  check(material['ResultsStatistics.json']==null&&isDeepStrictEqual(material['DiskPartitions.json'],expected))
  check(Array.isArray(material.errors)&&material.errors.every(s=>typeof s==='string'&&s.startsWith('file not exists: ')&&
    same(s.slice('file not exists: '.length),join(dev,leaf,'data','ResultsStatistics.json'))))
  return partitionStatistics(expected)
}
export async function myosOverview(ctx,c,lookup,run){
  const pin=bindings(ctx)
  check(ctx.evidencePaths.length===1&&pin.myosMaterialId&&pin.myosDbFile&&same(pin.file,ctx.evidencePaths[0]))
  const db=await myosDatabase(ctx,0)
  const folder=dirname(db),file=join(folder,'DiskPartitions.json')
  const leaf=basename(dirname(folder))
  check(basename(db)==='FSData.mfs'&&basename(folder)==='data'&&leaf===basename(pin.file)&&
    !/[\\/:<>?*"\x00-\x1f]/.test(leaf)&&leaf!=='.'&&leaf!=='..')
  const stat=await checkedStat(file)
  check(Number(stat[2])>0&&Number(stat[2])<=4*1024**2)
  const verify=async()=>{
    const data=await c.call(lookup,{caseId:pin.myosCaseId,statusOnly:true})
    myosRows(ctx,data)
    check(same(await myosDatabase(ctx,0),db)&&isDeepStrictEqual(stat,await checkedStat(file)))
  }
  return withReadGuard([file],async guard=>{
    const raw=await readFile(file)
    const expected=JSON.parse(raw.toString('utf8').replace(/^\ufeff/,''))
    partitionStatistics(expected)
    const sha256=createHash('sha256').update(raw).digest('hex')
    const source=await companions(db)
    const bytes=source.reduce((n,x)=>n+Number(x.stat[2]),0)
    const parent=await realpath(tmpdir()),space=await statfs(parent)
    check(Number.isSafeInteger(bytes)&&bytes<=2*1024**3&&space.bavail*space.bsize>bytes+512*1024**2,
       'Insufficient space or oversized MYOS index for a scoped snapshot')
    const temp=await realpath(await mkdtemp(join(parent,'dsh-myos-')))
    const name='dfir-'+randomUUID(),target=join(temp,name,'dev',leaf,'data')
    check(dirname(temp)===parent&&basename(temp).startsWith('dsh-myos-'))
    try{
      await mkdir(target,{recursive:true})
      await writeFile(join(target,'DiskPartitions.json'),raw,{flag:'wx'})
      const hashes=[]
      for(const {suffix} of source){
        ctx.signal?.throwIfAborted()
        const path=db+suffix,copy=join(target,basename(path))
        await copyFile(path,copy,1)
        const sha=await hashFile(copy,ctx.signal)
        check(await hashFile(path,ctx.signal)===sha,'MYOS live index changed')
        hashes.push({suffix,sha256:sha})
      }
      check(isDeepStrictEqual(source,await companions(db)),'MYOS live index changed')
      await guard.assertHeld()
      await verify()
      const data=await run({caseDir:temp,caseName:name,devDirName:'dev',sanitizePasswords:true})
      const result=validateOverview(data,{temp,name,leaf},expected)
      await guard.assertHeld()
      await verify()
      check(isDeepStrictEqual(source,await companions(db)),'MYOS live index changed')
      return {scope:'single-material-partitions',materialId:pin.myosMaterialId,partial:true,
        omitted:['ResultsStatistics.json','IntegrateForensics'],...result,
        source:{file:'DiskPartitions.json',sha256,bytes:raw.length,indexComponents:hashes,guardVerified:true}}
    }finally{
      check(same(temp,await realpath(temp))&&dirname(temp)===parent&&basename(temp).startsWith('dsh-myos-'))
      await rm(temp,{recursive:true,force:true,maxRetries:3})
    }
  })
}
