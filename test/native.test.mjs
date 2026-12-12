// Opt in with DFIR_TEST_NATIVE=1. No downloaded samples, existing cases or live network.
import {programs} from './programs.mjs'
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp, mkdir, readFile, rm, writeFile} from 'node:fs/promises'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {createHash} from 'node:crypto'
import {zip,pcap,png,pdf,disk} from './fixtures.mjs'
import {createRuntime} from '../lib/runtime.js'
import {volatilityEnvironment} from '../lib/analysis.js'
import {execFileSync} from 'node:child_process'

test('Volatility pipe has a single UTF-8 override without mutating the DSH environment',()=>{
  const base=Object.freeze({Path:'C:/example',pythonioencoding:'gbk',PYTHONIOENCODING:'ascii'})
  const child=volatilityEnvironment(base)
  assert.deepEqual(child,{Path:base.Path,PYTHONIOENCODING:'utf-8:backslashreplace'})
  assert.equal(base.pythonioencoding,'gbk')
  assert.equal(base.PYTHONIOENCODING,'ascii')
})

test('Windows Volatility output preserves non-GBK characters over a pipe',{skip:process.env.DFIR_TEST_NATIVE!=='1'||process.platform!=='win32'},()=>{
  const env=volatilityEnvironment({...process.env,PYTHONIOENCODING:'gbk'})
  const data=execFileSync('python',['-B','-S','-c','import sys; sys.stdout.write(chr(0x01eb)+chr(0x8bc1)+chr(0x1f50d))'],{env,windowsHide:true,timeout:10000})
  assert.equal(data.toString('utf8'),'\u01eb\u8bc1\u{1f50d}')
})

const sha=bytes=>createHash('sha256').update(bytes).digest('hex')
test('native offline tools via DSH runtime',{skip:process.env.DFIR_TEST_NATIVE!=='1'},async t=>{
  const root=await mkdtemp(join(tmpdir(),'dsh-native-'))
  t.after(()=>rm(root,{recursive:true,force:true,maxRetries:4}))
  const workspace=join(root,'sample files'),dataDir=join(root,'cases')
  await mkdir(workspace)
  const memory=Buffer.alloc(4*1024**2)
  memory.write('Linux version 5.15.0-dfir-fixture (builder@localhost) (gcc version 10.2.1) #1 SMP Thu Aug 31 10:00:00 UTC 2023\n',65536)
  const fixtures={
    'banner.raw':memory,
    'note.plist':Buffer.from('<?xml version="1.0"?><plist version="1.0"><dict><key>Case</key><string>DSH PLIST 17</string></dict></plist>'),
    'archive.zip':zip('receipt.txt','hello'),
    'container.apk':zip('AndroidManifest.xml','<manifest package="test.synthetic"/>'),
    'traffic.pcap':pcap(),'disk.img':disk(),'page.pdf':pdf(),'sample.png':png()
  }
  for(const [path,data] of Object.entries(fixtures))await writeFile(join(workspace,path),data)
  const runtime=createRuntime({dataDir,settings:programs})
  const scope={workspace,sessionId:'native-fixtures'}
  const call=(id,args)=>runtime.call('dfir_'+id,args,scope)
  const opened=await call('open',{caseName:'本地工具合成检材',evidence:Object.keys(fixtures).map(path=>({path}))})
  const {executables}=await call('tools',{action:'list'})
  async function check(bin,tool,file,args,validate) {
    const label=tool+' '+(args.action||'list')+' via '+bin
    const missing=executables[bin]?.state!=='located'
    await t.test(label,{skip:missing?'not installed: '+bin:false},async()=>{
      const ev=opened.evidence[Object.keys(fixtures).indexOf(file)]
      const r=await call(tool,{...args,evidenceId:ev.id})
      assert.equal(r.result.tool,bin)
      assert.equal(r.result.source.sha256,sha(fixtures[file]))
      assert.equal(r.result.source.evidenceId,ev.id)
      assert.equal(sha(await readFile(r.path)),r.sha256)
      assert.equal(sha(await readFile(join(workspace,file))),ev.sha256)
      validate(r.result.stdout,r.result)
    })
  }
  await check('vol','memory','banner.raw',{plugin:'banners.Banners'},s=>assert.match(s,/Linux version 5\.15\.0-dfir-fixture/))
  await check('wsl','tools','note.plist',{action:'plist'},s=>assert.equal(JSON.parse(s).Case,'DSH PLIST 17'))
  await check('archive','archive','archive.zip',{},s=>assert.match(s,/Path = receipt\.txt/))
  await check('archive','app','container.apk',{},s=>assert.match(s,/Path = AndroidManifest\.xml/))
  await check('capinfos','pcap','traffic.pcap',{action:'summary'},s=>assert.match(s,/Number of packets:\s*2\b/i))
  await check('tshark','pcap','traffic.pcap',{action:'frames',offset:1,limit:1},(s,r)=>{
    assert.deepEqual(r.frameRange,[2,2])
    assert.match(s,/^2\t1700000004[^\t]*\t192\.0\.2\.4\t198\.51\.100\.7/m)
    assert.doesNotMatch(s,/192\.0\.2\.3/)
  })
  await check('exiftool','media','sample.png',{action:'metadata'},s=>{
    const [tags]=JSON.parse(s)
    assert.equal(tags['PNG:ImageWidth'],400)
    assert.equal(tags['PNG:ImageHeight'],112)
  })
  await check('ffprobe','media','sample.png',{action:'probe'},s=>{
    const [stream]=JSON.parse(s).streams
    assert.equal(stream.codec_name,'png')
    assert.equal(stream.width,400)
  })
  await check('ocr','media','sample.png',{action:'ocr',language:'eng'},s=>assert.match(s,/TEST\s*123/i))
  await check('wsl','tools','page.pdf',{action:'file'},s=>assert.match(s,/PDF document.*1\.4/))
  await check('wsl','mount','disk.img',{action:'mmls'},s=>assert.match(s,/0*2048\s+0*6143\s+0*4096\s+Linux/i))
  await check('wsl','tools','page.pdf',{action:'pdfinfo'},s=>assert.match(s,/Pages:\s+1\b/))
  await check('wsl','tools','page.pdf',{action:'pdftotext'},s=>assert.match(s,/DSH TEST 123/))
})
