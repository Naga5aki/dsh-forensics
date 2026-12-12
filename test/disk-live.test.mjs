import {test} from 'node:test'
import assert from 'node:assert/strict'
import {writeFile,mkdtemp,realpath,rm,readFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createRuntime} from '../lib/runtime.js'
import {digest} from '../lib/vm/runtime.js'
import {cacheWindow,withDiskCache} from '../lib/vm/preload.js'
import {bindings,myosRows} from '../lib/vendors/binding.js'
const MiB=1024**2
const fixture=()=>{
 const size=6*MiB,buf=Buffer.alloc(size),start=MiB
 buf.writeUInt16LE(0xaa55,510)
 buf[450]=0x83;buf.writeUInt32LE(start/512,454);buf.writeUInt32LE((size-start)/512,458)
 const iso=start+16384
 function pair(at,n,b){
   buf.writeUIntLE(n,at,b)
   buf.writeUIntBE(n,at+b,b)
 }
 function entry(at,name,block,bytes,dir){
   const length=34+name.length-(name.length%2)
   buf[at]=length
   pair(at+2,block,4)
   pair(at+10,bytes,4)
   buf[at+25]=dir?2:0
   pair(at+28,1,2)
   buf[at+32]=name.length
   buf.write(name,at+33,'ascii')
 }
 const p=iso+16*2048
 buf.write('\x01CD001\x01',p,'ascii');buf.write('Ubuntu lab CD',p+40)
 pair(p+80,128,4);pair(p+128,2048,2)
 entry(p+156,'\0',18,2048,true)
 entry(iso+18*2048,'CASPER',19,2048,true)
 entry(iso+19*2048,'VMLINUZ.;1',20,131072,false)
 const kernel=iso+20*2048
 buf[kernel+0x1f1]=15
 buf.writeUInt16LE(0xaa55,kernel+0x1fe)
 buf.write('HdrS',kernel+0x202)
 buf.writeUInt16LE(0x20d,kernel+0x206)
 buf.writeUInt16LE(0x120,kernel+0x20e)
 buf.write('7.2.1-7-generic (local fixture)\x00',kernel+0x320)
 // Also include a false positive in unrelated data.
 buf.write('\x01CD001\x01',start+2*MiB,'ascii')
 return {buf,iso,kernel,p,start}
}
test('direct reads and cache warming are bounded to the registered image',async t=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'dfir-hint-')))
 t.after(()=>rm(root,{recursive:true,force:true}))
 const {buf}=fixture()
 const file=join(root,'lab.raw')
 await writeFile(file,buf)
 const index={step:32*MiB,size:buf.length,length:buf.length,offsets:[8,buf.length]}
 const partition={offsetBytes:2048,lengthBytes:buf.length-2048}
 assert.equal(cacheWindow(index,partition,0).stop,buf.length)
 assert.throws(()=>cacheWindow(index,partition,buf.length),/PREFETCH/)
 const guard={files:[file],assertHeld:async()=>{}}
 await assert.rejects(withDiskCache({file,guard,index:{...index,offsets:[9,8]},partition},()=>true),/INDEX/)
 await withDiskCache({file,guard,index,partition},async note=>{
   note({state:'running',lastEvent:'hashing'})
   const progress={state:'running',lastEvent:'progress',progressBytes:4096}
   for(let i=0;i<80;i++){
     if(note(progress).readBytes)break
     await new Promise(r=>setTimeout(r,30))
   }
   assert.equal(note(progress).readBytes,buf.length-8)
 })
 assert.equal(digest(await readFile(file)),digest(buf))
})
test('bindings require exact evidence file and SHA-256 and hide unrelated MYOS records',()=>{
 const p={file:join(tmpdir(),'lab.E01'),sha256:digest('lab'),myosCaseId:'c',myosMaterialId:'m'}
 const ctx={caseId:'binding',settings:{vendors:{subjects:[p]}},evidencePaths:[p.file],evidenceHashes:[p.sha256]}
 assert.equal(bindings(ctx).myosCaseId,'c')
 assert.deepEqual(bindings({...ctx,evidenceHashes:[digest('other')]}),{})
 const data={caseId:'c',materials:[{name:'lab.E01',materialId:'m'},{name:'different',materialId:'other'}]}
 assert.equal(myosRows(ctx,data).count,1)
 assert.throws(()=>myosRows(ctx,{...data,caseId:'another'}),/changed/)
})
test('Windows protected disk actions parse ISO extents, reject false positives and digest the exact partition',
 {skip:process.env.DFIR_TEST_NATIVE!=='1'||process.platform!=='win32'},async t=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'dfir-iso-')))
 t.after(()=>rm(root,{recursive:true,force:true,maxRetries:3}))
 const {buf,iso,kernel,p,start}=fixture()
 const wrong=Buffer.from(buf)
 wrong[p+84]^=1
 await writeFile(join(root,'good.img'),buf)
 await writeFile(join(root,'damaged.img'),wrong)
 const rt=createRuntime({dataDir:join(root,'ledger')})
 const scope={sessionId:'iso-check',workspace:root}
 const opened=await rt.call('dfir_open',{caseName:'Synthetic media',evidence:[{path:'good.img'},{path:'damaged.img'}]},scope)
 const disk=(action,args={})=>rt.call('dfir_mount',{action,evidenceId:opened.evidence[0].id,...args},scope).then(r=>r.result.data)
 const scan=(await disk('iso_kernel')).isoScan
 assert.equal(scan.candidates,2)
 assert.equal(scan.matches.length,1)
 assert.equal(scan.matches[0].kernelVersion,'7.2.1-7-generic')
 assert.equal(scan.matches[0].versionOffset,kernel+0x320)
 assert.equal((await disk('iso_kernel',{isoOffset:iso,partition:1})).isoScan.matches.length,1)
 assert.equal((await disk('iso_kernel',{evidenceId:opened.evidence[1].id})).isoScan.matches.length,0)
 let progress
 scope.onPartitionProgress=(done,total)=>{progress=[done,total]}
 const hash=(await disk('partition_sha256',{partition:1})).partitionDigest
 assert.deepEqual(progress,[buf.length-start,buf.length-start])
 assert.equal(hash.sha256,digest(buf.subarray(start)))
 assert.equal(hash.lengthBytes,buf.length-start)
 await assert.rejects(disk('partition_sha256',{partition:0}),/PARTITION_REQUIRED/)
 await assert.rejects(disk('iso_kernel',{isoOffset:-1}),/ISO_OFFSET/)
})