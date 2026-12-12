import {programs} from './programs.mjs'
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,realpath,writeFile,readFile,rm,copyFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {DatabaseSync} from 'node:sqlite'
import {zip,png} from './fixtures.mjs'
import {createRuntime} from '../lib/runtime.js'
import {validate,definitions} from '../lib/definitions.js'
import {hashFile} from '../lib/case-store.js'
test('fixed offline readers via registered DSH actions',{skip:process.env.DFIR_TEST_NATIVE!=='1'||process.env.DFIR_TEST_WSL!=='1'},async t=>{
  const root=await realpath(await mkdtemp(join(tmpdir(),'dsh-readers-')))
  t.after(()=>rm(root,{recursive:true,force:true,maxRetries:4}))
  const elf=Buffer.alloc(128)
  elf.write('7f454c46020101000000000000000000','hex')
  elf.writeUInt16LE(1,16);elf.writeUInt16LE(62,18);elf.writeUInt32LE(1,20)
  elf.writeUInt16LE(64,52);elf.writeUInt16LE(64,58)
  const fixtures={'lab.eml':Buffer.from('From: example@test.invalid\r\nSubject: Receipt 25112\r\nContent-Type: text/plain\r\n\r\nLocal sample\r\n'),
     'lab.png':png(),'lab.elf':elf,'lab.zip':zip('AndroidManifest.xml','<manifest/>'),'lab.txt':Buffer.from('safe marker\ncase.read[1]\nno more\n')}
  for(const [n,b] of Object.entries(fixtures))await writeFile(join(root,n),b)
  const db=new DatabaseSync(join(root,'lab.db'))
  try{db.exec('create table case_entries(id integer)')}finally{db.close()}
  const all=[...Object.keys(fixtures),'lab.db']
  if(process.env.DFIR_SAMPLE_QR){
    await copyFile(process.env.DFIR_SAMPLE_QR,join(root,'qr.png'));all.push('qr.png')
  }
  if(process.env.DFIR_SAMPLE_EXT){
    await copyFile(process.env.DFIR_SAMPLE_EXT,join(root,'ext.img'));all.push('ext.img')
  }
  const rt=createRuntime({dataDir:join(root,'ledger'),settings:programs})
  const scope={sessionId:'reader-test',workspace:root}
  const c=await rt.call('dfir_open',{caseName:'Reader tests',evidence:all.map(path=>({path}))},scope)
  const check=async(file,action,match,args={},tool='dfir_tools')=>t.test(action,async()=>{
    const e=c.evidence[all.indexOf(file)]
    const params={action,evidenceId:e.id,...args}
    validate(definitions.find(d=>d.name===tool).parameters,params)
    const r=await rt.call(tool,params,scope)
    assert.match(r.result.stdout,match)
    assert.equal(r.result.source.sha256,e.sha256)
    assert.equal(await hashFile(e.path),e.sha256)
    assert.equal(await hashFile(r.path),r.sha256)
  })
  await check('lab.eml','eml',/Receipt 25112/)
  await check('lab.txt','rg',/2:case\.read\[1\]/,{query:'case.read[1]'})
  await check('lab.txt','strings',/safe marker/)
  await check('lab.png','yara',/DSH_PNG/)
  await check('lab.db','sqlite_cli',/case_entries/)
  await check('lab.elf','readelf',/ELF64/)
  await check('lab.elf','rabin2',/elf|x86/i)
  await check('lab.png','binwalk',/PNG image/i)
  await check('lab.zip','apk_list',/AndroidManifest\.xml/)
  await check('lab.png','frame_hash',/[a-f0-9]{32}/,{},'dfir_media')
  if(process.env.DFIR_SAMPLE_QR)await check('qr.png','qr',/dsh-qr-test-072/,{},'dfir_media')
  if(process.env.DFIR_SAMPLE_EXT)await check('ext.img','istat',/inode:?\s+2/i,{inode:2,sector:0})
})