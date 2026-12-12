import {test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,rm,writeFile,readFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {inspectWindows} from '../lib/windows-artifacts.js'

const stamp=133485408000000123n
const iso='2024-01-01T00:00:00.0000123Z'
async function sample(t,action,bytes,params={},ctx={}){
  const dir=await mkdtemp(join(tmpdir(),'dfir-win-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  const path=join(dir,'fixture.bin')
  await writeFile(path,bytes)
  try{return await inspectWindows({path},{action,...params},ctx)}
  finally{assert.deepEqual(await readFile(path),bytes)}
}

test('LNK reads local metadata and inert names without exposing command arguments',async t=>{
  const b=Buffer.alloc(160)
  b.writeUInt32LE(76)
  b.write('0114020000000000c000000000000046',4,'hex')
  b.writeUInt32LE(0xaa,20)
  b.writeBigUInt64LE(stamp,44)
  b.writeUInt32LE(40,76)
  b.writeUInt32LE(28,80)
  b.writeUInt32LE(1,84)
  b.writeUInt32LE(28,92)
  b.write('C:\\docs',104)
  b.writeUInt16LE(7,116)
  b.write('abc.txt',118,'utf16le')
  b.writeUInt16LE(5,132)
  b.write('never',134,'utf16le')
  const r=await sample(t,'lnk',b)
  assert.equal(r.localBasePath,'C:\\docs')
  assert.equal(r.relativePath,'abc.txt')
  assert.equal(r.targetWritten,iso)
  assert.equal(r.argumentsPresent,true)
  assert.doesNotMatch(JSON.stringify(r),/never/)
  b.writeUInt32LE(0xffffffff,76)
  await assert.rejects(sample(t,'lnk',b),/越界/)
})

test('SCCA distinguishes both v30 variants, older layouts and compressed files',async t=>{
  for(const [version,metrics,count] of [[17,152,144],[23,240,152],[26,304,208],[30,304,208],[30,296,200]]){
    const b=Buffer.alloc(400)
    b.writeUInt32LE(version)
    b.write('SCCA',4)
    b.writeUInt32LE(b.length,12)
    b.write('TEST.EXE',16,'utf16le')
    b.writeUInt32LE(metrics,84)
    b.writeBigUInt64LE(stamp,version===17?120:128)
    b.writeUInt32LE(31,count)
    const r=await sample(t,'prefetch',b)
    assert.equal(r.executable,'TEST.EXE')
    assert.equal(r.runCount,31)
    assert.deepEqual(r.runTimes,[iso])
  }
  await assert.rejects(sample(t,'prefetch',Buffer.from('MAM\x04')),/压缩/)
})

test('REGF validates checksum and identifies an unreplayed root key',async t=>{
  const b=Buffer.alloc(8192)
  b.write('regf')
  b.writeUInt32LE(2,4)
  b.writeUInt32LE(1,8)
  b.writeUInt32LE(1,20)
  b.writeUInt32LE(5,24)
  b.writeUInt32LE(1,32)
  b.writeUInt32LE(32,36)
  b.writeUInt32LE(4096,40)
  b.write('hbin',4096)
  b.writeUInt32LE(4096,4104)
  const p=4096+32
  b.writeInt32LE(-88,p)
  b.write('nk',p+4)
  b.writeUInt16LE(36,p+6)
  b.writeBigUInt64LE(stamp,p+8)
  b.writeUInt32LE(3,p+24)
  b.writeUInt32LE(2,p+40)
  b.writeUInt16LE(4,p+76)
  b.write('ROOT',p+80)
  let checksum=0
  for(let i=0;i<508;i+=4)checksum^=b.readUInt32LE(i)
  b.writeUInt32LE(checksum>>>0,508)
  const r=await sample(t,'registry',b)
  assert.ok(r.dirty)
  assert.deepEqual(r.root,{offset:p,name:'ROOT',lastWritten:iso,subkeyCount:3,valueCount:2})
  b[4]++
  await assert.rejects(sample(t,'registry',b),/校验/)
})

test('MFT restores sector trailers in memory, checks record boundaries and pages records',async t=>{
  const b=Buffer.alloc(2048)
  b.write('FILE')
  b.writeUInt16LE(48,4)
  b.writeUInt16LE(3,6)
  b.writeUInt16LE(56,20)
  b.writeUInt16LE(1,22)
  b.writeUInt32LE(224,24)
  b.writeUInt32LE(1024,28)
  for(const p of [48,510,1022])b.writeUInt16LE(0xa1b2,p)
  b.writeUInt32LE(0x10,56)
  b.writeUInt32LE(56,60)
  b.writeUInt32LE(32,72)
  b.writeUInt16LE(24,76)
  b.writeBigUInt64LE(stamp,80)
  const p=112
  b.writeUInt32LE(0x30,p)
  b.writeUInt32LE(104,p+4)
  b.writeUInt32LE(80,p+16)
  b.writeUInt16LE(24,p+20)
  b.writeUInt32LE(5,p+24)
  b[p+24+64]=7
  b.write('abc.txt',p+24+66,'utf16le')
  b.writeUInt32LE(0xffffffff,216)
  const r=await sample(t,'mft',b,{limit:1})
  assert.equal(r.nextOffset,1)
  assert.equal(r.records[0].names[0].name,'abc.txt')
  assert.equal(r.records[0].names[0].parentRecord,5)
  assert.equal(r.records[0].standardInformation.created,iso)
  assert.ok((await sample(t,'mft',b,{offset:1})).records[0].empty)
  await assert.rejects(sample(t,'mft',b,{limit:501}),/分页/)
  b[510]=0
  await assert.rejects(sample(t,'mft',b),/更新序列/)
})

test('truncation and cancellation fail closed',async t=>{
  for(const action of ['lnk','mft','prefetch','registry'])await assert.rejects(sample(t,action,Buffer.alloc(3)),/Windows/)
  await assert.rejects(sample(t,'lnk',Buffer.alloc(76),{},{signal:AbortSignal.abort()}),{name:'AbortError'})
})
