import { realpath, readdir, statfs, lstat } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { requireValue as check, checked, subdir, same, locked, readJSON, writeJSON, digest, hashFile, environment, invoke } from './vm/runtime.js';
import { createMachine, images, readIdentity, verifySource } from './vm/images.js';
import {protectedFlow,protectedProfile,protectedStatus} from './vm/flow.js'
import { guestOperation } from './vm/guest.js';

const validId = /^dfir-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const publicRecord = m => ({vmId:m.vmId,state:m.state,network:m.network,createdAt:m.createdAt,lastCheck:m.lastCheck,changes:m.changes,checkpoint:m.checkpoint});
async function rootFor(ctx) {
  check(typeof ctx.caseId==='string'&&ctx.caseId.length&&ctx.workRoot&&isAbsolute(ctx.workRoot),'VM_CASE_REQUIRED');
  const work=await realpath(ctx.workRoot);
  check(same(work,ctx.workRoot)&&(await lstat(work)).isDirectory(),'VM_UNSAFE_WORK_ROOT');
  return subdir(work,'.dfir-vm');
}
async function getMachine(root,id,ctx){
  check(validId.test(id),'VM_IDENTITY_INVALID');
  const dir=await checked(root,join(root,id),true);
  const m=await readJSON(dir,'session.json');
  check(m.caseId===ctx.caseId&&m.vmId===id&&Array.isArray(m.images)&&m.images.length,'VM_IDENTITY_CASE_MISMATCH');
  check(m.images.flat().every(part=>ctx.evidencePaths?.[part.index]&&same(part.file,ctx.evidencePaths[part.index])),'VM_EVIDENCE_SCOPE_CHANGED');
  const path=join(dir,'machine',id,'vm.vmx');
  check(same(path,m.vmx)&&digest(path.toLowerCase())===m.vmxKey,'VM_IDENTITY_PATH_CHANGED');
  const current=await readIdentity(dir,path,id,m.network);
  check(!m.uuid||m.uuid===current.uuid,'VM_IDENTITY_UUID_CHANGED');
  check(!m.macs.length||JSON.stringify(m.macs)===JSON.stringify(current.macs),'VM_IDENTITY_MAC_CHANGED');
  check(JSON.stringify(m.disks)===JSON.stringify(current.disks),'VM_IDENTITY_DISKS_CHANGED');
  return {dir,m:{...m,...current}};
}
async function list(root,caseId){
  const machines=[],pending=[];
  for(const id of await readdir(root)){
    if(!validId.test(id))continue;
    const dir=await checked(root,join(root,id),true);
    try{
      const m=await readJSON(dir,'session.json');
      if(m.caseId===caseId&&m.vmId===id)machines.push(publicRecord(m));
    }catch(e){
      if(e.code!=='ENOENT')throw e;
      try{
        const p=await readJSON(dir,'pending.json');
        if(p.caseId===caseId&&p.vmId===id)pending.push({vmId:id,state:'outcome_unknown'});
      }catch(err){if(err.code!=='ENOENT')throw err;}
    }
  }
  return {machines,pending};
}

export function createVmApi({invoke:run=invoke,environment:probe=environment}={}){
  async function dispatch(kind,action,args={},ctx={}){
    const inputKeys=kind==='vm'?['vmId','disks','partition','nonce','delaySeconds']:['vmId','query','fileId','frameId','input','x','y'];
    check(args&&Object.keys(args).every(key=>inputKeys.includes(key)||key==='action'),'VM_UNSUPPORTED_PARAMETER');
    ctx.signal?.throwIfAborted();
    const protectedEntry=kind==='vm'?protectedProfile(ctx,args):null;
    if(protectedEntry&&['create','solve','capture','review_run','status'].includes(action)){
      const env=await probe(ctx.settings?.vm,ctx.signal);
      return protectedFlow(action,args,ctx,protectedEntry,env);
    }
    if(kind==='vm'&&['solve','capture','review_run'].includes(action))check(false,'VM_PROTECTED_SOURCE_NOT_REGISTERED');
    if(kind==='vm'&&action==='preflight'){
      const env=await probe(ctx.settings?.vm,ctx.signal);
      if(protectedEntry){
        await images([[protectedEntry.index]],ctx);
        return {...env,...protectedStatus(protectedEntry,env)};
      }
      const blockers=[];
      if(!env.cli)blockers.push('BOOTMAGIX_CLI_NOT_FOUND');
      if(!env.vmrun)blockers.push('VMWARE_NOT_FOUND');
      if(!env.masterRunning)blockers.push('BOOTMAGIX_MASTER_NOT_CONFIRMED');
      const policy=ctx.settings?.vm||{};
      const result={...env,blockers,network:policy.network==='hostonly'?'hostonly':'none'};
      if(ctx.caseId&&ctx.workRoot&&ctx.evidencePaths?.length){
        const groups=await images(args.disks,ctx);
        const fs=await statfs(ctx.workRoot);
        result.diskCount=groups.length;
        result.inputBytes=groups.flat().reduce((n,p)=>n+p.bytes,0);
        result.freeBytes=fs.bavail*fs.bsize;
        result.hasCopySpace=result.freeBytes>result.inputBytes+64*1024**2;
        if(!result.hasCopySpace)blockers.push('VM_STAGING_SPACE');
        const records=Array.isArray(policy.verifiedKeep)?policy.verifiedKeep:[];
        const applicable=records.filter(s=>env.cliSha256&&env.masterSha256&&s.cliSha256===env.cliSha256&&s.masterSha256===env.masterSha256);
        if(applicable.length){
          const hashes=[];
          for (const p of groups[0])hashes.push(await hashFile(p.file,ctx.signal));
          if(applicable.some(s=>JSON.stringify(s.systemDisk)===JSON.stringify(hashes)))result.accountPreservation='matched_local_record';
        }
        if(result.accountPreservation!=='matched_local_record')blockers.push('VM_KEEP_UNVERIFIED');
      }else blockers.push('VM_DISK_ORDER_REQUIRED');
      return {...result,ready:env.available&&blockers.length===0};
    }
    const root=await rootFor(ctx);
    if(kind==='vm'&&action==='list'){
      const items=await list(root,ctx.caseId);
      if(protectedEntry?.binding?.id)items.machines.push({vmId:protectedEntry.binding.id,network:'none',readOnly:true,state:'registered_check_status'});
      return items;
    }
    if(kind==='vm'&&action==='create'){
      const env=await probe(ctx.settings?.vm,ctx.signal);
      return locked('bootmagix.master',()=>createMachine(root,ctx,args,env,run));
    }
    check(typeof args.vmId==='string'&&validId.test(args.vmId),'VM_IDENTITY_INVALID');
    return locked('vmware-'+args.vmId,async()=>{
      const {m,dir}=await getMachine(root,args.vmId,ctx);
      const env=await probe(ctx.settings?.vm,ctx.signal);
      check(env.vmrun,'VMWARE_NOT_FOUND');
      const control=async (op,...tail)=>{
        const a=['-T','ws',op,...(op==='list'?[]:[m.vmx]),...tail];
        const r=await run(env.vmrun,a,{signal:ctx.signal,timeout:120000});
        check(r.code===0,'VMWARE_'+op.toUpperCase()+'_FAILED');
        return r.stdout.trim();
      };
      async function running(){
        const [heading,...items]=(await control('list')).split(/\r?\n/);
        check(/:\s*\d+\s*$/.test(heading)&&Number(heading.split(':').pop())===items.length&&
              items.every(p=>isAbsolute(p.trim())),'VMWARE_LIST_UNRECOGNIZED');
        return items.some(path=>same(path.trim(),m.vmx));
      }
      let active=await running();
      const persist=async state=>{
        m.state=state;
        m.lastCheck=new Date().toISOString();
        await writeJSON(dir,'session.json',m);
      };
      if(kind==='guest'){
        check(active,'VM_GUEST_POWERED_OFF');
        await persist('running');
        return guestOperation(action,args,{ctx,m,dir,control,env,run});
      }
      if(action==='start'&&!active){
        await persist('start_requested');
        await control('start','gui');
        active=await running();
        check(active,'VM_START_OUTCOME_UNKNOWN');
        const updated=await readIdentity(dir,m.vmx,m.vmId,m.network);
        check(!m.uuid||updated.uuid===m.uuid,'VM_IDENTITY_UUID_CHANGED');
        Object.assign(m,updated);
        m.changes.push('guest_boot:'+new Date().toISOString());
      }else if(action==='stop'&&active){
        await persist('stop_requested');
        await control('stop','soft');
        active=await running();
        check(!active,'VM_STOP_PENDING');
        await verifySource(m.images,ctx.signal);
      }else if(action==='checkpoint'){
        m.checkpoint={at:new Date().toISOString(),running:active,type:'binding_only'};
      }else check(['start','stop','status','resume'].includes(action),'VM_UNKNOWN_ACTION');
      await persist(active?'running':'stopped');
      let tools='unavailable';
      if(active){
        try{
          const state=(await control('checkToolsState')).toLowerCase();
          if(['running','installed','not installed','unknown'].includes(state))tools=state;
        }catch(e){if(e.code!=='VMWARE_CHECKTOOLSSTATE_FAILED')throw e;}
      }
      return {...publicRecord(m),running:active,tools,guest:'needs_probe'};
    });
  }
  return {vm:(...args)=>dispatch('vm',...args),guest:(...args)=>dispatch('guest',...args)};
}
export const {vm,guest}=createVmApi();
