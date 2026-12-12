import {vm} from '../lib/vm.js'
import {discover,checkResources} from '../lib/capabilities.js'
import {readJson,dataRoot} from '../lib/boundary.js'
import {join} from 'node:path'
import {closeVendors} from '../lib/vendors.js'
const lite=process.argv.includes('--offline')
try{
 const settings=await readJson(join(dataRoot,'settings.json'),{})
 const {executables,virtual,backends,inventory}=await discover({action:lite?'list':'probe'},settings,AbortSignal.timeout(90000))
 const {DatabaseSync}=await import('node:sqlite')
 const sqliteAuthorizer=typeof DatabaseSync.prototype.setAuthorizer==='function'
 const missing=backends.filter(b=>b.state==='unavailable'||b.callableCount===0).map(b=>b.id)
 // Installation diagnostics inspect explicit operator registrations only.
 // A profile preflight does not prove that the guest or license works.
 const profiles=[]
 if(!lite)for(const [index,p] of (settings.vm?.protectedSources||[]).entries()){
   try{
     const pre=await vm('preflight',{disks:[[0]]},{settings,workRoot:dataRoot,evidencePaths:[p.file],evidenceHashes:[p.sha256],signal:AbortSignal.timeout(45000)})
     profiles.push({index,ready:pre.ready&&pre.directReadOnly===true,blockers:pre.blockers,bound:!!pre.vmId,network:pre.network,auditedRuns:p.auditedRuns?.length??0})
   }catch(e){profiles.push({index,ready:false,blockers:[e.code||'VM_PROFILE_CHECK_FAILED']})}
 }
 const result={profiles,version:process.version,resources:checkResources(),sqliteAuthorizer,inventorySize:inventory.total,
  executables:Object.fromEntries(Object.entries(executables).map(([id,e])=>[id,e.state])),
  backends,vm:virtual&&{bootmagix:!!virtual.cli,vmrun:!!virtual.vmrun,masterRunning:virtual.masterRunning,
  available:virtual.available,license:virtual.license,guest:virtual.guest,openssh:virtual.openssh,unboundBlockers:virtual.blockers},
  missing,scope:lite?'offline_inventory':'discovery_and_handshake_only'}
 console.log(JSON.stringify(result,null,2))
 if(!sqliteAuthorizer||process.argv.includes('--strict')&&(lite||missing.length||!virtual?.available||!profiles.length||profiles.some(p=>!p.ready)||Object.values(executables).some(e=>e.state!=='located')))process.exitCode=1
}finally{await closeVendors()}
