// A Windows deny-write handle stays open across the entire direct-source operation.
// No path from the case is interpolated into the child command line.
import {AsyncLocalStorage} from 'node:async_hooks'
import {spawn} from 'node:child_process'
import {lstat,realpath} from 'node:fs/promises'
import {isAbsolute} from 'node:path'
import {createInterface} from 'node:readline'
import {shell,same,requireValue as check} from './runtime.js'

const guardProgram=String.raw`
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$handles = @()
try {
    $paths = [Console]::ReadLine() | ConvertFrom-Json
    foreach ($name in $paths.files) {
        $handle = [IO.File]::Open($name, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $handles += $handle
    }
    if ($handles.Count -lt 1) { throw 'Empty input' }
    [Console]::WriteLine('held ' + $handles.Count)
    while (($line = [Console]::ReadLine()) -eq 'check') {
        if (@($handles | Where-Object { !$_.CanRead -or $_.SafeFileHandle.IsClosed }).Count -gt 0) { throw 'Lost handle' }
        [Console]::WriteLine('held ' + $handles.Count)
    }
} finally {
    foreach ($handle in $handles) { $handle.Dispose() }
}
`

// This identifier compares file metadata. It never denotes a digest of the file contents.
export async function fileIdentity(file){
  const st=await lstat(file,{bigint:true})
  check(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1n&&st.ino>0n&&st.size>0n&&same(await realpath(file),file),'VM_GUARD_UNSAFE_FILE')
  return ['v1',st.dev,st.ino,st.size,st.mtimeNs,st.ctimeNs,st.birthtimeNs].join(':')
}
export async function protectFiles(files) {
  check(process.platform==='win32','VM_GUARD_REQUIRES_WINDOWS')
  check(Array.isArray(files)&&files.length>0&&files.length<=128,'VM_GUARD_INVALID_FILES')
  const before=[]
  for(const file of files) {
    check(isAbsolute(file)&&/^[a-z]:[\\/]/i.test(file)&&!file.slice(2).includes(':')&&same(file,await realpath(file)),'VM_GUARD_PATH')
    const st=await lstat(file,{bigint:true})
    check(st.isFile()&&st.nlink===1n&&st.size>0n,'VM_GUARD_UNSAFE_FILE')
    before.push(st)
  }
  const child=spawn(shell,['-NonInteractive','-NoProfile','-Command',guardProgram],{windowsHide:true,shell:false,stdio:['pipe','pipe','ignore']})
  child.stdin.on('error',()=>{})
  const done=new Promise(resolve=>{child.once('close',resolve);child.once('error',()=>resolve(-1))})
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]()
  let released=false
  const ping=async request=>{
    check(!released&&child.exitCode===null&&!child.killed,'VM_GUARD_INTERRUPTED')
    child.stdin.write(request+'\n')
    let timer
    try{
      const r=await Promise.race([lines.next(),done.then(()=>null),new Promise(resolve=>{timer=setTimeout(()=>resolve(null),15000)})])
      check(r&&!r.done&&r.value==='held '+files.length,'VM_GUARD_CONFLICT_OR_UNAVAILABLE')
    }finally{clearTimeout(timer)}
  }
  async function assertHeld(){
    await ping('check')
    for(const [i,file] of files.entries()){
      const after=await lstat(file,{bigint:true})
      check(['dev','ino','nlink','size','mtimeNs','ctimeNs'].every(k=>before[i][k]===after[k])&&same(file,await realpath(file)),'VM_GUARD_FILE_CHANGED')
    }
  }
  async function release(){
    if(released)return
    released=true
    child.stdin.end()
    const timer=setTimeout(()=>child.kill(),5000)
    try{await done}finally{clearTimeout(timer)}
  }
  try {
    await ping(JSON.stringify({files}))
    await assertHeld()
    return {assertHeld,release,done,files:[...files]}
  }catch(e){await release();throw e}
}

const lockedReadScope=new AsyncLocalStorage()
// A digest can be reused only while the same operating-system handles continuously
// deny writers. It is never accepted from the caller, a JSON file or a prior process.
export async function underGuard(file,compute){
  const ctx=lockedReadScope.getStore()
  if(!ctx||!ctx.guard.files.some(f=>same(file,f)))return compute()
  const key=file.toLowerCase()
  await ctx.guard.assertHeld()
  if(!ctx.completed.has(key)){
    const value=await compute()
    await ctx.guard.assertHeld()
    ctx.completed.set(key,value)
  }
  return ctx.completed.get(key)
}
export async function withReadGuard(files,run){
  const guard=await protectFiles(files)
  const loss=new AbortController()
  let finished=false
  guard.done.then(()=>{if(!finished)loss.abort(new Error('VM_GUARD_INTERRUPTED'))})
  try{
    const result=await lockedReadScope.run({guard,completed:new Map()},()=>run(guard,loss.signal))
    await guard.assertHeld()
    return result
  }finally{finished=true;await guard.release()}
}