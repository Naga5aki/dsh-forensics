import { lstat, writeFile } from 'node:fs/promises';
import { join, isAbsolute, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { requireValue as check, subdir, checked, readJSON, writeJSON, locked, hashFile, shell, ssh, sftp } from './runtime.js';

const helper=fileURLToPath(new URL('./console.ps1',import.meta.url));
const commands={
  windows:{hostname:'hostname.exe',processes:'tasklist.exe /FO CSV',time:'powershell.exe -NoProfile -NonInteractive -Command Get-Date -Format o',os:'cmd.exe /d /c ver'},
  linux:{hostname:'/bin/hostname',processes:'/bin/ps -eo pid,ppid,comm',time:'/bin/date -Is',os:'/bin/uname -sr'}
};
const keyPattern=/^[\w-]{1,64}$/;
const activeInput=['click','up','down','left','right','tab','pageup','pagedown'];
async function channel(runtime,profile){
  const {m,run,ctx,control}=runtime;
  check(profile&&m.network==='hostonly'&&m.uuid&&profile.uuid===m.uuid&&
    m.macs.includes(profile.mac)&&Object.hasOwn(commands,profile.os),'VM_GUEST_PROFILE_REQUIRED');
  check(isIPv4(profile.address)&&/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(profile.address)&&
    /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}$/.test(profile.user)&&
    Number.isInteger(profile.port)&&profile.port>0&&profile.port<=65535&&isAbsolute(profile.knownHosts)&&
    isAbsolute(profile.identityFile),'VM_GUEST_PROFILE_INVALID');
  let ip='';
  try{ip=await control('getGuestIPAddress');}
  catch(e){if(e.code!=='VMWARE_GETGUESTIPADDRESS_FAILED')throw e;}
  if(!ip){
    // Use an existing host-only neighbor entry. No probing of the subnet.
    check(/^VMware Network Adapter VMnet\d+$/.test(profile.adapter),'VM_GUEST_ADDRESS_UNVERIFIED');
    const response=await run(shell,['-NonInteractive','-NoProfile','-Command',
      "Get-NetNeighbor -AddressFamily IPv4 -InterfaceAlias '"+profile.adapter+"' -IPAddress '"+profile.address+"' -ErrorAction Stop | Select-Object -ExpandProperty LinkLayerAddress"],{signal:ctx.signal,timeout:15000});
    check(response.code===0&&response.stdout.trim().toLowerCase().replaceAll('-',':')===profile.mac,'VM_GUEST_MAC_MISMATCH');
  }else check(ip===profile.address,'VM_GUEST_ADDRESS_CHANGED');
  const opts=['-F','NUL','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','UserKnownHostsFile="'+profile.knownHosts.replaceAll('\\','/')+'"','-o','GlobalKnownHostsFile=NUL',
    '-o','IdentitiesOnly=yes','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','ConnectTimeout=8',
    '-o','PasswordAuthentication=no','-i',profile.identityFile];
  const dest=profile.user+'@'+profile.address;
  async function query(name) {
    check(Object.hasOwn(commands[profile.os],name),'VM_GUEST_QUERY_DENIED');
    const r=await run(ssh,[...opts,'-p',String(profile.port),'-T',dest,commands[profile.os][name]],{signal:ctx.signal});
    check(r.code===0,'VM_GUEST_QUERY_FAILED');
    return r.stdout;
  }
  const hostname=(await query('hostname')).trim();
  check(hostname&&hostname===profile.hostname,'VM_GUEST_HOSTNAME_MISMATCH');
  return {hostname,query,pull:async (id,dir)=>{
    check(typeof id==='string'&&keyPattern.test(id)&&Object.hasOwn(profile.files||{},id),'VM_GUEST_FILE_DENIED');
    const path=profile.files[id];
    check(typeof path==='string'&&/^\/(?:[\p{L}\p{N}_ .:@()-]+\/)*[\p{L}\p{N}_ .@()-]+$/u.test(path)&&
      !path.split('/').some(p=>p==='.'||p==='..'),'VM_GUEST_FILE_DENIED');
    const r=await run(sftp,[...opts,'-P',String(profile.port),'-b','-',dest],{
      cwd:dir,input:'get "'+path+'" evidence.bin\n',signal:ctx.signal,timeout:180000});
    check(r.code===0,'VM_GUEST_TRANSFER_FAILED');
    return {file:join(dir,'evidence.bin'),source:path};
  }};
}
async function save(runtime,dir,file,source,extra={}){
  const {m,ctx}=runtime;
  const verified=await checked(dir,file);
  const size=(await lstat(verified)).size;
  check(size>0,'VM_EMPTY_ARTIFACT');
  const artifact={caseId:ctx.caseId,jobId:ctx.jobId,vmId:m.vmId,uuid:m.uuid,parentEvidence:m.images.flat().map(p=>({index:p.index,sha256:p.sha256})),
    origin:'simulation',createdAt:new Date().toISOString(),changes:m.changes,
    source,path:verified,bytes:size,sha256:await hashFile(verified,ctx.signal),...extra};
  await writeJSON(dir,'provenance.json',artifact);
  return {artifact};
}
async function consoleAction(runtime,action,args,dir){
  const {env,m,ctx,run}=runtime;
  const result=join(dir,'console.png');
  const argv=['-NonInteractive','-NoProfile','-File',helper,'-VmName',m.vmId,
    '-VmwareExe',join(dirname(env.vmrun),'vmware.exe'),'-OutputFile',result];
  if(action==='ui_action'){
    check(activeInput.includes(args.input)&&/^[a-f0-9-]{36}$/.test(args.frameId),'VM_FRAME_INVALID');
    const oldDir=await checked(runtime.dir,join(runtime.dir,'captures',args.frameId),true);
    const old=await readJSON(oldDir,'provenance.json');
    const age=Date.now()-Date.parse(old.createdAt);
    check(old.caseId===ctx.caseId&&old.vmId===m.vmId&&old.frameId===args.frameId&&old.source==='vmware-console'&&
      age>=0&&age<=60000&&/^\d+$/.test(old.window)&&Number.isSafeInteger(old.width)&&Number.isSafeInteger(old.height),'VM_FRAME_REQUIRED');
    argv.push('-InputName',args.input,'-ExpectedWindow',old.window,'-Width',String(old.width),'-Height',String(old.height));
    if(args.input==='click'){
      check(Number.isInteger(args.x)&&Number.isInteger(args.y)&&args.x>=0&&args.y>=0&&args.x<old.width&&args.y<old.height,'VM_FRAME_BOUNDS');
      argv.push('-X',String(args.x),'-Y',String(args.y));
    }
    await writeFile(join(oldDir,'consumed'),new Date().toISOString(),{flag:'wx'});
  }
  const r=await run(shell,argv,{signal:ctx.signal,timeout:20000});
  check(r.code===0,'VM_CONSOLE_NOT_BOUND');
  const frame=JSON.parse(r.stdout);
  check(/^\d+$/.test(frame.window)&&Number.isInteger(frame.width)&&Number.isInteger(frame.height),'VM_FRAME_INVALID');
  return save(runtime,dir,result,'vmware-console',{frameId:basename(dir),window:frame.window,width:frame.width,height:frame.height,
    ...(action==='ui_action'?{input:args.input,priorFrame:args.frameId,x:args.x,y:args.y}:{})});
}
export async function guestOperation(action,args,runtime){
  const {ctx,m,dir,control}=runtime;
  const settings=ctx.settings?.vm;
  const profile=settings?.guests?.[m.vmId];
  if(action==='probe'){
    let tools='unknown';
    try{tools=await control('checkToolsState');}catch(e){if(e.code!=='VMWARE_CHECKTOOLSSTATE_FAILED')throw e;}
    const conn=profile?await channel(runtime,profile):null;
    return {vmId:m.vmId,uuid:m.uuid,macs:m.macs,running:true,tools,sshReady:!!conn,hostname:conn?.hostname,
      fileIds:conn?Object.keys(profile.files||{}):[],console:settings?.console?'needs_screenshot':'disabled'};
  }
  check(['exec','pull','screenshot','ui_action'].includes(action),'VM_GUEST_UNSUPPORTED_ACTION');
  const captures=await subdir(dir,'captures');
  const dest=await subdir(captures,randomUUID());
  if(action==='screenshot'||action==='ui_action'){
    if(settings?.console===true||action==='ui_action'){
      check(settings?.console===true,'VM_FRAME_CONSOLE_DISABLED');
      return locked('vmware-console-input',async()=>{
        const shot=await consoleAction(runtime,action,args,dest);
        return {...shot,frameId:shot.artifact.frameId};
      });
    }
    const file=join(dest,'guest.png');
    await control('captureScreen',file);
    return {...await save(runtime,dest,file,'vmrun.captureScreen',{frameId:basename(dest)}),frameId:basename(dest),interactive:false};
  }
  const conn=await channel(runtime,profile);
  if(action==='pull'){
    const {file,source}=await conn.pull(args.fileId,dest);
    return save(runtime,dest,file,source,{hostname:conn.hostname,method:'sftp'});
  }
  const result=await conn.query(args.query);
  const file=join(dest,'query.txt');
  await writeFile(file,result,{flag:'wx',mode:0o600});
  return {...await save(runtime,dest,file,args.query,{hostname:conn.hostname,method:'ssh'}),output:result.slice(0,4000),truncated:result.length>4000};
}
