import {test} from 'node:test'
import assert from 'node:assert/strict'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {mkdtemp,writeFile,readFile,rm} from 'node:fs/promises'
import {isolate} from '../lib/analysis.js'
import {createRuntime} from '../lib/runtime.js'
test('WSL hidden host, no interop, read-only original and no network',{skip:!process.env.DFIR_TEST_WSL},async t=>{
 const dir=await mkdtemp(join(tmpdir(),'DFIR 证据-'))
 t.after(()=>rm(dir,{recursive:true,force:true}))
 const file=join(dir,'样本.txt')
 await writeFile(file,'evidence')
 const result=await isolate({path:file},{action:'python',script:
"from pathlib import Path\nimport os,socket\np=Path('/evidence/样本.txt')\nassert p.read_text()=='evidence'\nassert not Path('/mnt/c').exists() and not Path('/init').exists() and not os.getenv('WSL_INTEROP')\ntry:p.write_text('bad')\nexcept OSError:pass\nelse:raise ValueError('writable')\nassert len(socket.if_nameindex())<=1\nprint('ISOLATED')"}, {})
 assert.match(result.stdout,/ISOLATED/)
 assert.equal(await readFile(file,'utf8'),'evidence')
})
test('case-scoped stored Python and plist read, no reference laundering',{skip:!process.env.DFIR_TEST_WSL},async t=>{
 const dir=await mkdtemp(join(tmpdir(),'dfir-py-'))
 t.after(()=>rm(dir,{recursive:true,force:true}))
 await writeFile(join(dir,'sample.plist'),'<plist version="1.0"><dict><key>Name</key><string>TEST123</string></dict></plist>')
 const runtime=createRuntime({dataDir:join(dir,'cases')})
 const call=(id,args)=>runtime.call('dfir_'+id,args,{sessionId:'only',workspace:dir})
 await call('open',{caseName:'Python',evidence:[{path:'sample.plist'}],questions:[{id:'1',text:'Name?'}]})
 const script=await call('artifact',{action:'write',name:'read.py',text:'import sys,plistlib; print(plistlib.load(open(sys.argv[1],"rb"))["Name"])'})
 const data=await call('tools',{action:'python',scriptArtifactId:script.artifactId,evidenceId:'ev-1'})
 assert.match(data.result.stdout,/TEST123/)
 assert.equal(data.result.scriptSha256,script.sha256)
 await assert.rejects(call('answer',{questionId:'1',answer:'TEST123',basis:'script',references:[{artifactId:data.artifactId,quote:'TEST123'}]}))
 assert.match((await call('tools',{action:'plist',evidenceId:'ev-1'})).result.stdout,/TEST123/)
})
