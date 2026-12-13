import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { dirname, join, delimiter, win32 } from 'node:path';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';

const exec = promisify(execFile);
const limit = 8*1024*1024;
const version='2025-06-18';
function deadline(signal, ms=15000) {
  const tick=AbortSignal.timeout(ms);
  return signal ? AbortSignal.any([signal,tick]) : tick;
}

function processOpts(file, cwd) {
  const env=Object.fromEntries(Object.entries(process.env).filter(([k]) =>
    /^(SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|PATHEXT|TEMP|TMP|APPDATA|LOCALAPPDATA|USERPROFILE|PROGRAMDATA|HOMEDRIVE|HOMEPATH|USERNAME|DBUS_SESSION_BUS_ADDRESS)$/i.test(k)));
  const system=process.env.SystemRoot || 'C:/Windows';
  env.PATH=[dirname(file),join(system,'System32'),system,'C:/ProgramData/Meiya/DBus/bin'].join(delimiter);
  // The packaged LC CLI imports libcrypto-3 even when its GUI ships libcrypto-4.
  if(/lovelycarve-cli\.exe$/i.test(file)) env.PATH+=delimiter+'C:/Program Files/MySQL/MySQL Server 8.4/bin';
  env.NO_PROXY='127.0.0.1,localhost,::1';
  env.LOVELYCARVE_AGENT='1';
  env.NO_COLOR='1';
  return {env,cwd:cwd||dirname(file),windowsHide:true,shell:false};
}

export async function runCli(file,args,signal,cwd) {
  try {
    return (await exec(file,args,{...processOpts(file,cwd),maxBuffer:limit,signal:deadline(signal,30000)})).stdout.trim();
  } catch(e) {
    signal?.throwIfAborted();
    throw new Error('CLI failed ('+(e.code || e.name)+'). Verify installation, authorization and sample format.');
  }
}

// Persistent request/reply, one JSON document per line. We never forward stderr
// or malformed lines into the agent conversation.
export function lines(file,argv=[],cwd) {
  const child=spawn(file,argv,processOpts(file,cwd));
  const pending=new Map();
  let buffer='', failed;
  child.stderr.resume();
  function stop(err=new Error('Backend session closed')) {
    failed ??= err;
    for (const p of pending.values()) p.reject(failed);
    pending.clear();
    if (child.exitCode===null && child.pid && !child.killed) child.kill();
  }
  child.on('error',()=>stop(new Error('Unable to start local vendor process')));
  child.on('close',()=>stop());
  child.stdin.on('error',()=>stop());
  child.stdout.setEncoding('utf8');
  child.stdout.on('data',chunk=>{
    buffer+=chunk;
    if(buffer.length>limit)return stop(new Error('Response too large, narrow the query'));
    for(let i;(i=buffer.indexOf('\n'))>=0;){
      const line=buffer.slice(0,i).trim();
      buffer=buffer.slice(i+1);
      if(!line) continue;
      let result;
      try { result=JSON.parse(line) } catch { return stop(new Error('Invalid JSONL from vendor')); }
      if(result?.method || result?.id==null) continue;
      pending.get(result.id)?.resolve(result);
    }
  });
  return {
    get closed(){return !!failed},
    async exchange(request,signal){
      if(failed)throw failed;
      const timeout=deadline(signal,30000);
      timeout.throwIfAborted();
      if(request.id==null) { child.stdin.write(JSON.stringify(request)+'\n');return; }
      const wait=Promise.withResolvers();
      const abort=()=>stop(timeout.reason);
      pending.set(request.id,wait);
      timeout.addEventListener('abort',abort,{once:true});
      try {
        child.stdin.write(JSON.stringify(request)+'\n');
        return await wait.promise;
      } finally {
        timeout.removeEventListener('abort',abort);
        pending.delete(request.id);
      }
    },
    async send(msg,signal){if(msg.id==null)return this.exchange(msg,signal);return unpack(await this.exchange(msg,signal),msg.id)},
    async close(){
      if(failed)return;
      child.stdin.end();
      await new Promise(resolve=>{
        const timer=setTimeout(()=>{ stop();resolve() },1000);
        child.once('close',()=>{ clearTimeout(timer);resolve() });
      });
    }
  }
}

function unpack(frame,id) {
  if(frame?.id!==id || frame?.jsonrpc!=='2.0') throw new Error('MCP response mismatch');
  if(frame.error) throw new Error('MCP request failed ('+Number(frame.error.code)+')');
  if(!Object.hasOwn(frame,'result')) throw new Error('Invalid MCP response');
  return frame.result;
}

async function readHttp(res,id){
  const sse=res.headers.get('content-type')?.startsWith('text/event-stream');
  let buffer='', total=0;
  if(!res.body)throw new Error('Empty MCP response');
  const decoder=new TextDecoder();
  for await(const bytes of res.body) {
    total+=bytes.length;
    if(total>limit)throw new Error('MCP response too large, narrow the query');
    buffer+=decoder.decode(bytes,{stream:true});
    if(!sse)continue;
    const events=buffer.split(/\r?\n\r?\n/);
    buffer=events.pop();
    for(const event of events) {
      const text=event.split(/\r?\n/).filter(l=>l.startsWith('data:')).map(l=>l.slice(5).trimStart()).join('\n');
      if(!text)continue;
      const frame=JSON.parse(text);
      if(frame.id===id&&!frame.method)return unpack(frame,id);
    }
  }
  if(sse)throw new Error('Incomplete event stream');
  return unpack(JSON.parse(buffer+decoder.decode()),id);
}

export function httpChannel(endpoint, token) {
  const u=new URL(endpoint);
  if(u.protocol!=='http:' || u.hostname!=='127.0.0.1' || u.username || u.password || u.pathname!=='/mcp' || u.search || u.hash)throw new Error('Only loopback MCP is allowed');
  const headers={Accept:'application/json, text/event-stream','Content-Type':'application/json',Authorization:'Bearer '+token};
  return {
    async send(msg,signal){
      const ms=msg.method==='tools/call'&&msg.params.name==='analyze_pcap'?180000:20000;
      const res=await fetch(u,{method:'POST',redirect:'error',headers,body:JSON.stringify(msg),signal:deadline(signal,ms)});
      if (!res.ok){
        const reader=res.body?.getReader();
        const chunk=await reader?.read().finally(()=>reader.cancel().catch(()=>{}));
        const reason=new TextDecoder().decode(chunk?.value?.subarray(0,1024));
        if(res.status===403&&/许可证未授权|license.*(denied|unauthori[zs]ed)/i.test(reason))throw new Error('license_required');
        throw new Error('MCP HTTP '+res.status);
      }
      const id=res.headers.get('mcp-session-id');
      if(msg.method==='initialize'&&id)headers['Mcp-Session-Id']=id;
      if(msg.id==null){await res.body?.cancel();return}
      const data=await readHttp(res,msg.id);
      if(msg.method==='initialize')headers['MCP-Protocol-Version']=data.protocolVersion;
      return data;
    },
    async close(){
      if(!headers['Mcp-Session-Id'])return;
      await fetch(u,{method:'DELETE',redirect:'error',headers,signal:deadline(null,1500)}).then(r=>r.body?.cancel()).catch(()=>{});
    }
  }
}

function wrongMemoryHost(){
  return Object.assign(new Error('LovelyMem v3 未匹配。请确认 lovelymem.v3.exe 正在本机提供 MCP，并核对配置的程序路径。'),{code:'lovelymem_mismatch'});
}

export function checkMemoryOwner(expected,owner) {
  const path=p=>typeof p==='string'&&/^[a-z]:[\\/][^:*?"<>|\x00-\x1f]+\.exe$/i.test(p)&&win32.normalize(p).toLowerCase();
  const v=typeof owner?.version==='string'&&/^(3\.\d{1,5}\.\d{1,5})(?:\.\d{1,5})?$/.exec(owner.version);
  if(!path(expected)||path(expected)!==path(owner?.image)||!v)throw wrongMemoryHost();
  return v[1];
}

// Only the path and PE version of the exact loopback listener leave this process.
// The configured path is compared in JS. It is never executed or interpolated.
async function memoryOwner(expected,signal) {
  const script=String.raw`$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$owners=@(& (Join-Path $env:SystemRoot 'System32/netstat.exe') -ano -p TCP | ForEach-Object {
 if($_ -match '^\s*TCP\s+127\.0\.0\.1:17621\s+0\.0\.0\.0:0\s+\S+\s+(\d+)\s*$'){[int]$Matches[1]}
})
if($LASTEXITCODE -ne 0){throw 'Local listener unavailable'}
if(!$owners.Count){[Console]::Write('offline');exit}
if($owners.Count -ne 1){throw 'Ambiguous listener'}
$app=(Get-Process -Id $owners[0]).MainModule.FileVersionInfo
[Console]::Write((@{version=$app.FileVersion;image=$app.FileName}|ConvertTo-Json -Compress))`;
  try{
    const raw=await runCli(join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),
      ['-NoProfile','-NonInteractive','-Command',script],signal);
    if(raw==='offline')throw Object.assign(new Error('请启动 LovelyMem v3 的本机 MCP 服务。'),{code:'service_offline'});
    return checkMemoryOwner(expected,JSON.parse(raw));
  }catch(e){
    signal?.throwIfAborted();
    if(e.code==='service_offline')throw e;
    throw wrongMemoryHost();
  }
}

export async function connectMcp(channel,signal,id,ownerVersion) {
  let sequence=0;
  const rpc=(method,params={})=>channel.send({jsonrpc:'2.0',method,params,id:++sequence},signal);
  try {
    const hello=await rpc('initialize',{protocolVersion:version,capabilities:{},clientInfo:{name:'dsh-forensics',version:'1.0.0'}});
    if(id==='lovelymem.mcp'){
      const info=hello.serverInfo;
      if(info?.name!=='lovelymem'||typeof info.version!=='string'||!/^3\.\d{1,5}\.\d{1,5}$/.test(info.version)||
        ownerVersion&&ownerVersion!==info.version)throw wrongMemoryHost();
    }
    if(!['2024-11-05','2025-03-26','2025-06-18','2025-11-25'].includes(hello.protocolVersion)|| !hello.capabilities?.tools)
      throw new Error('MCP server does not advertise a supported tools protocol');
    await channel.send({jsonrpc:'2.0',method:'notifications/initialized'},signal);
    const tools=[], seen=new Set(),names=new Set();
    let cursor;
    do {
      const page=await rpc('tools/list',cursor?{cursor}:{});
      if(!Array.isArray(page?.tools))throw new Error('Incomplete MCP catalog');
      for(const tool of page.tools) {
        if(typeof tool?.name!=='string'||tool.inputSchema?.type!=='object')throw new Error('Invalid MCP tool schema');
        if(names.has(tool.name))throw new Error('Duplicate MCP tool');
        tools.push(tool); names.add(tool.name);
      }
      cursor=page.nextCursor;
      if(cursor && (typeof cursor!=='string'||seen.has(cursor)||seen.size>=127))throw new Error('Repeated or invalid MCP cursor');
      seen.add(cursor);
    } while(cursor);
    return { info:hello.serverInfo,tools, close:()=>channel.close(), async call(name,args){
      if(!names.has(name))throw new Error('MCP tool not advertised');
      const r=await rpc('tools/call',{name,arguments:args});
      if(r?.isError)throw new Error('MCP tool returned an error. Check service readiness, case binding and tool arguments.');
      if(r?.structuredContent!=null)return r.structuredContent;
      if(!Array.isArray(r?.content)||r.content.some(block=>block.type!=='text'))throw new Error('MCP result content type not supported');
      const values=r.content.map(({text})=>{try{return JSON.parse(text)}catch{return text}});
      return values.length===1?values[0]:values;
    }};
  } catch(err) {await channel.close();throw err}
}

export async function openMcp(id, paths, signal) {
  if(id==='myos.mcp')return connectMcp(lines(paths.myos),signal);
  const isMem=id==='lovelymem.mcp';
  const port=isMem?17621:8765;
  const root=process.env.APPDATA;
  if(!root)throw new Error('Missing APPDATA for local MCP configuration');
  const ownerVersion=isMem&&paths?.lovelymem!==undefined?await memoryOwner(paths.lovelymem,signal):undefined;
  const configPath=join(root,isMem?'lovelymemluxe/.mcp_token':'lovelyspark/mcp-server-config.json');
  let raw=(await readFile(configPath,'utf8')).replace(/^\uFEFF/,'').trim();
  if(!isMem) {
    const conf=JSON.parse(raw);
    if(conf.enabled!==true||conf.port!==port)throw new Error('LovelySpark MCP is disabled or has a different port');
    raw=conf.token;
  } else if(raw.startsWith('AQAAANCM')) {
    // DPAPI unprotect is restricted to the vendor's current-user token. No secret in argv or diagnostics.
    const script="[void][Reflection.Assembly]::LoadWithPartialName('System.Security');$p=Join-Path $env:APPDATA 'lovelymemluxe/.mcp_token';$b=[Convert]::FromBase64String([IO.File]::ReadAllText($p).Trim());[Console]::Write([Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)))";
    raw=await runCli(join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')],signal);
  }
  if(typeof raw!=='string'||!/^[\x21-\x7e]{1,4096}$/.test(raw))throw new Error('Invalid local MCP authorization');
  return connectMcp(httpChannel('http://127.0.0.1:'+port+'/mcp',raw),signal,id,ownerVersion);
}

export const requestId=()=>randomUUID().replaceAll('-','');
