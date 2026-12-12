import { spawn } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { stat, lstat, realpath, mkdir, writeFile, readFile, rename, unlink } from 'node:fs/promises';
import { join, resolve, isAbsolute, relative, sep, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';

export function requireValue(condition,code){
  if(!condition) throw Object.assign(new Error(code),{code});
}
export const digest = x=>createHash('sha256').update(x).digest('hex');
export async function hashFile(file,signal){
  const sha=createHash('sha256');
  for await(const chunk of createReadStream(file,{signal,highWaterMark:4*1024**2})) sha.update(chunk);
  return sha.digest('hex');
}
export function same(a,b){ return relative(resolve(a),resolve(b))===''; }
export function within(root,path){
  const rel=relative(root,path);
  return rel!=='' && !isAbsolute(rel) && rel!=='..' && !rel.startsWith('..'+sep);
}
export async function checked(root,original,isDir=false){
  const resolved=await realpath(original);
  requireValue(within(root,resolved)&&same(resolved,original),'VM_PATH_OUTSIDE_CASE');
  const info=await lstat(resolved);
  requireValue(isDir?info.isDirectory():info.isFile()&&info.nlink===1,'VM_UNSAFE_LINK');
  return resolved;
}
export async function subdir(root,name,create=true){
  const path=join(root,name);
  requireValue(within(root,path),'VM_PATH_OUTSIDE_CASE');
  if(create) await mkdir(path,{mode:0o700}).catch(e=>{ if(e.code!=='EEXIST') throw e; });
  return checked(root,path,true);
}
export async function writeJSON(dir,name,obj) {
  const tmp=join(dir,randomUUID()+'.tmp');
  await writeFile(tmp,JSON.stringify(obj,null,2),{flag:'wx',mode:0o600});
  await rename(tmp,join(dir,name));
}
export async function readJSON(dir,name){
  const file=await checked(dir,join(dir,name));
  requireValue((await stat(file)).size<2*1024*1024,'VM_METADATA_SIZE');
  return JSON.parse(await readFile(file,'utf8'));
}
export async function locked(resource,fn) {
  // One process per machine resource. Abandoned locks are left for manual reconciliation.
  const lock=join(tmpdir(),'dsh-vm-'+digest(resource.toLowerCase())+'.lock');
  await writeFile(lock,JSON.stringify({pid:process.pid,when:new Date().toISOString()}),{flag:'wx',mode:0o600})
    .catch(e=>{ if(e.code==='EEXIST') requireValue(false,'VM_RESOURCE_BUSY'); throw e; });
  try { return await fn(); } finally { await unlink(lock); }
}
const systemRoot=process.env.SystemRoot||'C:/Windows';
export const shell=join(systemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
export const ssh=join(systemRoot,'System32','OpenSSH','ssh.exe');
export const sftp=join(systemRoot,'System32','OpenSSH','sftp.exe');
export async function invoke(exe,args,{signal,timeout=30000,onLine,input,cwd}={}){
  signal?.throwIfAborted();
  return new Promise((resolve,reject)=>{
    const proc=spawn(exe,args,{shell:false,windowsHide:true,stdio:['pipe','pipe','ignore'],cwd});
    let fault,buffer='',size=0;
    const decoder=new StringDecoder('utf8');
    const abort=reason=>{ fault ||= reason; proc.kill(); };
    const cancel=()=>abort('VM_CANCELLED_OUTCOME_UNKNOWN');
    const timer=setTimeout(()=>abort('VM_TIMEOUT_OUTCOME_UNKNOWN'),timeout);
    signal?.addEventListener('abort',cancel,{once:true});
    proc.on('error',()=>{fault ||= 'VM_EXEC_FAILED';});
    proc.stdout.on('data',chunk=>{
      if(fault)return;
      size+=chunk.length;
      if(size>8*1024*1024)return abort('VM_OUTPUT_LIMIT');
      buffer+=decoder.write(chunk);
      if(onLine) {
        const lines=buffer.split(/\r?\n/);
        buffer=lines.pop();
        for(const line of lines) {
          if(!line.trim())continue;
          try { onLine(line); } catch { abort('VM_EVENT_INVALID'); break; }
        }
      }
    });
    proc.once('close',code=>{
      clearTimeout(timer);
      signal?.removeEventListener('abort',cancel);
      buffer+=decoder.end();
      if(!fault&&onLine&&buffer.trim()) {
        try{ onLine(buffer); }catch{ fault='VM_EVENT_INVALID'; }
      }
      if(fault) reject(Object.assign(new Error(fault),{code:fault}));
      else resolve({code,stdout:onLine?'':buffer});
    });
    proc.stdin.on('error',()=>{});
    proc.stdin.end(input);
  });
}

async function locate(candidates){
  for(const f of candidates.filter(Boolean)) {
    if(!isAbsolute(f))continue;
    try { if((await stat(f)).isFile()) return await realpath(f); } catch {}
  }
  return null;
}
export function matchMaster(rows,exe){
  const name=exe.split(/[\\/]/).at(-1).toLowerCase()
  for(const row of rows){
    if(row.Name?.toLowerCase()!==name)continue
    if(row.ExecutablePath){
      if(same(row.ExecutablePath,exe))return 'exact_path'
      continue
    }
    // The admin process path can be hidden from the non-elevated desktop.
    if(name!=='bootmagix_master.exe'||!Number.isInteger(row.ParentProcessId))continue
    const parent=rows.find(p=>p.ProcessId===row.ParentProcessId)
    if(parent?.Name?.toLowerCase()==='bootmagix_master_user.exe'&&parent.ExecutablePath&&
       same(parent.ExecutablePath,join(dirname(exe),'bootmagix_master_user.exe')))return 'installed_parent'
  }
  return null
}
export async function environment(settings={},signal){
  const programFiles=process.env.ProgramFiles||'C:/Program Files';
  const [cli,vmrun]=await Promise.all([
    locate(settings.bootmagix?[settings.bootmagix]:[join(programFiles,'Honglian/BootMagixV4/skills/create-vm/bootmagix-cli.exe')]),
    locate(settings.vmrun?[settings.vmrun]:[programFiles,process.env['ProgramFiles(x86)']].filter(Boolean).map(p=>join(p,'VMware/VMware Workstation/vmrun.exe')))
  ]);
  const app=cli&&dirname(dirname(dirname(cli)));
  const master=app&&await locate(['bootmagix_master.exe','master.exe'].map(name=>join(app,name)));
  let masterRunning=null,masterMatch=null;
  if(master&&process.platform==='win32'){
    const query="[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)\n"+
      "Get-CimInstance Win32_Process -Filter \"Name='bootmagix_master.exe' OR Name='bootmagix_master_user.exe' OR Name='master.exe'\" -ErrorAction Stop | Select-Object Name,ExecutablePath,ProcessId,ParentProcessId | ConvertTo-Json -Compress";
    const p=await invoke(shell,['-NonInteractive','-NoProfile','-Command',query],{signal,timeout:16000});
    if(p.code===0){
      const list=p.stdout.trim()?JSON.parse(p.stdout.trim()):[]
      masterMatch=matchMaster([list].flat(),master)
      masterRunning=!!masterMatch
    }
  }
  const [cliSha256,masterSha256,openssh]=await Promise.all([cli&&hashFile(cli,signal),master&&hashFile(master,signal),locate([ssh])]);
  return {cli,vmrun,masterRunning,masterMatch,cliSha256,masterSha256,openssh:!!openssh,
    available:!!(cli&&vmrun&&master&&masterRunning),
    accountPreservation:'requires_matching_verifiedKeep',license:'not_verified',guest:'not_verified'};
}
