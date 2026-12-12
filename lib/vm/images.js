import { copyFile, constants, lstat, realpath, statfs, readFile, readdir } from 'node:fs/promises';
import { basename, dirname, join, isAbsolute } from 'node:path';
import { randomUUID } from 'node:crypto';
import { requireValue as check, checked, subdir, same, within, writeJSON, hashFile, digest } from './runtime.js';

const numbered=/^(.+)\.(E|Ex)(\d{2})$/i;
const allowed=/\.(?:raw|dd|img|e01|ex01)$/i;
export async function images(disks,ctx){
  const paths=ctx.evidencePaths;
  check(Array.isArray(paths)&&paths.length,'VM_NO_EVIDENCE');
  if(!disks&&paths.length===1)disks=[[0]];
  check(Array.isArray(disks)&&disks.length>0&&disks.length<=16,'VM_DISK_ORDER_REQUIRED');
  const seen=new Set(),groups=[];
  for(const disk of disks){
    check(Array.isArray(disk)&&disk.length&&disk.length<100,'VM_INVALID_DISK');
    const parts=[];
    for(const index of disk){
      check(Number.isSafeInteger(index)&&index>=0&&index<paths.length,'VM_DISK_INDEX');
      const original=paths[index];
      check(isAbsolute(original)&&!original.startsWith('\\\\')&&!original.startsWith('//'),'VM_DISK_NOT_LOCAL');
      const file=await realpath(original);
      const info=await lstat(file);
      check(same(file,original)&&info.isFile()&&info.size>0&&!seen.has(file.toLowerCase()),'VM_DISK_INVALID_OR_DUPLICATE');
      seen.add(file.toLowerCase());
      const name=basename(file);
      check(!/[:\x00-\x1f]/.test(name)&&!within(ctx.workRoot,file),'VM_DISK_INSIDE_WORK');
      parts.push({index,file,name,bytes:info.size});
    }
    const first=parts[0];
    check(allowed.test(first.name),'VM_UNSUPPORTED_IMAGE_USE_SELF_CONTAINED_RAW_OR_EWF');
    const match=first.name.match(numbered);
    if(match){
      const expected=(match[1]+'.'+match[2]).toLowerCase();
      const members=(await readdir(dirname(first.file))).filter(n=>n.toLowerCase().startsWith(expected)&&/^(?:\d{2}|[A-Z]{2})$/i.test(n.slice(expected.length)));
      check(members.length===parts.length,'VM_INCOMPLETE_SEGMENTS');
      for(const [i,p] of parts.entries()){
        check(same(dirname(p.file),dirname(first.file))&&p.name.toLowerCase()===expected+String(i+1).padStart(2,'0'),'VM_SEGMENT_ORDER');
      }
    } else check(parts.length===1,'VM_UNEXPECTED_SEGMENT');
    groups.push(parts);
  }
  return groups;
}
export async function copyImages(groups,dir,signal) {
  const entries=[];
  for(const [i,parts] of groups.entries()){
    const dest=await subdir(dir,'disk-'+i);
    for(const part of parts){
      signal?.throwIfAborted();
      const to=join(dest,part.name);
      // Only the new copy is ever passed to the emulation backend.
      await copyFile(part.file,to,constants.COPYFILE_EXCL);
      check(await hashFile(to,signal)===part.sha256,'VM_COPY_VERIFICATION_FAILED');
      if(part===parts[0])entries.push(to);
    }
  }
  return entries;
}
export async function verifySource(groups,signal){
  for(const p of groups.flat())check(await hashFile(p.file,signal)===p.sha256,'VM_SOURCE_CHANGED');
}

export async function readIdentity(directory,vmx,id,network){
  const verified=await checked(directory,vmx);
  check((await lstat(verified)).size<4*1024*1024,'VM_CONFIG_SIZE');
  const raw=await readFile(verified,'utf8');
  const fields=new Map();
  for(const line of raw.split(/\r?\n/)){
    const pair=line.match(/^\s*([\w.:-]+)\s*=\s*"([^"]*)"\s*$/);
    if(!pair)continue;
    const key=pair[1].toLowerCase();
    check(!fields.has(key),'VM_DUPLICATE_CONFIG');
    fields.set(key,pair[2]);
  }
  check(fields.get('displayname')===id,'VM_IDENTITY_MISMATCH');
  const uuid=fields.get('uuid.bios')?.replace(/[- ]/g,'').toLowerCase();
  check(!uuid||/^[a-f0-9]{32}$/.test(uuid),'VM_IDENTITY_MALFORMED');
  const macs=[],disks=[];
  let nicCount=0;
  for(const [k,v] of fields){
    const nic=k.match(/^(ethernet\d+)\.present$/);
    if(nic&&v.toLowerCase()==='true'){
      nicCount++;
      check(network==='hostonly'&&fields.get(nic[1]+'.connectiontype')?.toLowerCase()==='hostonly','VM_UNEXPECTED_NETWORK');
      const mac=fields.get(nic[1]+'.address')||fields.get(nic[1]+'.generatedaddress');
      if(mac)macs.push(mac.toLowerCase());
    }
    check(!(/^sharedfolder\d+\.enabled$/.test(k)&&v.toLowerCase()==='true'),'VM_SHARED_FOLDER_UNSUPPORTED');
    if(/^(scsi|sata|ide|nvme)\d+:\d+\.filename$/.test(k)){
      const prefix=k.slice(0,-'filename'.length);
      if(fields.get(prefix+'present')?.toLowerCase()==='false')continue;
      const type=fields.get(prefix+'devicetype')?.toLowerCase()||'';
      if(type.startsWith('cdrom'))continue;
      check(/\.vmdk$/i.test(v)&&!type.includes('raw'),'VM_UNSUPPORTED_DISK');
      const disk=isAbsolute(v)?v:join(dirname(vmx),v);
      disks.push(await checked(directory,disk));
    }
  }
  check(disks.length>0,'VM_NO_DERIVED_DISK');
  check(nicCount===(network==='none'?0:1),'VM_UNEXPECTED_NETWORK');
  return {uuid:uuid||null,macs:macs.sort(),disks:disks.sort()};
}
export async function createMachine(root,ctx,args,env,invoke){
  const policy=ctx.settings?.vm||{};
  const groups=await images(args.disks,ctx);
  check(env.available,'VM_BOOTMAGIX_OR_VMWARE_NOT_READY');
  check(env.cliSha256&&env.masterSha256&&Array.isArray(policy.verifiedKeep)&&policy.verifiedKeep.some(s=>s.cliSha256===env.cliSha256&&s.masterSha256===env.masterSha256),'VM_KEEP_UNVERIFIED');
  const fs=await statfs(root);
  const inputBytes=groups.flat().reduce((size,p)=>size+p.bytes,0);
  check(fs.bavail*fs.bsize>inputBytes+64*1024**2,'VM_STAGING_SPACE');
  for(const part of groups.flat())part.sha256=await hashFile(part.file,ctx.signal);
  const systemDisk=groups[0].map(p=>p.sha256);
  check(policy.verifiedKeep.some(s=>s.cliSha256===env.cliSha256&&s.masterSha256===env.masterSha256&&
    JSON.stringify(s.systemDisk)===JSON.stringify(systemDisk)),'VM_KEEP_UNVERIFIED');
  const vmId='dfir-'+randomUUID(),dir=await subdir(root,vmId);
  const network=policy.network==='hostonly'?'hostonly':'none';
  const record={caseId:ctx.caseId,vmId,jobId:ctx.jobId,network,createdAt:new Date().toISOString(),
    images:groups,cliSha256:env.cliSha256,masterSha256:env.masterSha256,
    changes:['derived_copies','vendor_boot_repair_possible','keep_requested','openssh_install_disabled'],events:[]};
  await writeJSON(dir,'pending.json',record);
  const entries=await copyImages(groups,dir,ctx.signal);
  const output=await subdir(dir,'machine');
  const argv=['create',...entries.flatMap(p=>['--image',p]),'--save-path',output,'--name',vmId,
    '--account-action','keep','--no-start','--openssh=false','--nic',network==='none'?'':'hostonly'];
  let terminal=null,accountChanged=false;
  const onLine=line=>{
    const e=JSON.parse(line);
    const stage=['discovering','connecting','auth','env_check','mounting','detecting_os','detecting_ssh','detecting_account','creating','starting','done'].includes(e.stage)?e.stage:'unknown';
    const progress=Number.isFinite(e.progress)?Math.max(0,Math.min(100,e.progress)):null;
    if(record.events.length<200)record.events.push({stage,progress});
    if(/重置密码|清空密码|重置.*账户|reset.*password|password.*reset|跳过登录/i.test(String(e.message)))accountChanged=true;
    if(['result','prompt','error'].includes(e.type)) {
      check(!terminal,'VM_DUPLICATE_RESULT');
      terminal=e;
    }
  };
  let response;
  try {
    response=await invoke(env.cli,argv,{signal:ctx.signal,timeout:1800000,onLine});
  } finally {
    // Even a failed CLI may have submitted a background job. Never replay it automatically.
    await writeJSON(dir,'pending.json',{...record,state:'outcome_unknown'});
    await verifySource(groups,ctx.signal);
  }
  check(response.code!==10&&terminal?.type!=='prompt','VM_ACCOUNT_DECISION_REQUIRED');
  check(!accountChanged,'VM_ACCOUNT_CHANGE_REPORTED');
  check(response.code===0&&terminal?.type==='result'&&terminal.started===false&&terminal.vm?.location,'VM_CREATE_OUTCOME_UNKNOWN');
  check(same(terminal.vm.location,join(output,vmId)),'VM_IDENTITY_LOCATION');
  const vmDir=await checked(output,terminal.vm.location,true);
  const vmx=await checked(vmDir,join(vmDir,'vm.vmx'));
  const identity=await readIdentity(dir,vmx,vmId,network);
  const nativeId=String(terminal.vm.id??'');
  check(/^[a-z0-9_-]{1,100}$/i.test(nativeId),'VM_IDENTITY_NATIVE_ID');
  const session={...record,...identity,vmx,nativeId,vmxKey:digest(vmx.toLowerCase()),state:'created'};
  await writeJSON(dir,'session.json',session);
  return {vmId,state:'created',running:false,network,sourceVerified:true,changes:record.changes};
}
