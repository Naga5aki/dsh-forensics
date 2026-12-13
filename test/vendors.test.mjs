import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, writeFile, rm, mkdir, readFile, link } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { vendor, closeVendors, memoryReceipt } from '../lib/vendors.js';
import { httpChannel, connectMcp, lines } from '../lib/vendors/transport.js';
import { checkMem, bindMyos, validateArgs, checkTree, choose, withDatabase } from '../lib/vendors/binding.js';

test('block sensitive folders and copy database with WAL before vendor access', async t=>{
  const root=await mkdtemp(join(tmpdir(),'dsh-test-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const db=join(root,'sample.db');
  const ctx={workRoot:root,evidencePaths:[db]};
  await writeFile(db,'main');await writeFile(db+'-wal','wal');
  let temp;
  await withDatabase(ctx,db,async target=>{
    temp=target;
    assert.equal(await readFile(target+'-wal','utf8'),'wal');
    await writeFile(target,'changed');
  });
  assert.equal(await readFile(db,'utf8'),'main');
  await assert.rejects(readFile(temp),{code:'ENOENT'});
  await checkTree(root);
  await mkdir(join(root,'.git'));
  await assert.rejects(checkTree(root),/protected/);
});

test('block evidence with multiple hard links', async t=>{
  const root=await mkdtemp(join(tmpdir(),'dsh-link-test-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const db=join(root,'sample.db');
  const ctx={workRoot:root,evidencePaths:[db]};
  await writeFile(db,'test');
  try{await link(db,join(root,'link.db'))}catch(e){
    if(['EPERM','ENOTSUP'].includes(e.code))return t.skip('Hard links unavailable on this filesystem or sandbox');
    throw e;
  }
  await assert.rejects(choose(ctx),/single-link/);
  await assert.rejects(checkTree(root),/single-link/);
});

test('stdio initialize, tools/list, read-only call and cancellation release process', async()=>{
  const program=[
    "const rl=require('node:readline').createInterface({input:process.stdin});",
    "rl.on('line',line=>{const {method,id,params}=JSON.parse(line);if(!id)return;",
    "if(params?.arguments?.wait)return;",
    "const result=method==='initialize'?{protocolVersion:'2025-06-18',capabilities:{tools:{}}}:",
    "method==='tools/list'?{tools:[{name:'fixture',inputSchema:{type:'object'}}]}:{structuredContent:{ok:true}};",
    "console.log(JSON.stringify({jsonrpc:'2.0',id,result}))})"
  ].join('');
  const controller=new AbortController();
  const transport=lines(process.execPath,['-e',program]);
  const connection=await connectMcp(transport,controller.signal);
  try{
    assert.deepEqual(await connection.call('fixture',{}),{ok:true});
    const pending=connection.call('fixture',{wait:true});
    controller.abort();
    await assert.rejects(pending,{name:'AbortError'});
    assert.equal(transport.closed,true);
  } finally{await connection.close()}
});

test('five required integrations and inactive case guards', async () => {
  const {backends} = await vendor('list');
  assert.deepEqual(backends.map(x => x.id).sort(), ['honglian.cli','lovelycarve.cli','lovelymem.mcp','lovelyspark.mcp','myos.mcp']);
  for(const {id} of backends) {
    await assert.rejects(vendor('call',{backend:id,tool:'files list'},{}),/case/i);
  }
  await assert.rejects(vendor('schema',{backend:'http://example.org'}),/backend/i);
  await closeVendors();
});
test('case binding, false material and traversal', async t=>{
  const root = await mkdtemp(join(tmpdir(),'dfir-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const p=join(root,'a.img');
  await writeFile(p,'fake');
  const ctx={caseId:'C',workRoot:root,evidencePaths:[p], settings:{vendors:{bindings:{C:{myosCaseId:'A'}}}}};
  assert.throws(()=>validateArgs({source:{path:'C:/Windows'}}),/path/i);
  assert.throws(()=>validateArgs({__proto__:null,options:{output_path:'../b'}}),/path/i);
  assert.throws(()=>validateArgs({q:{raw:'https://other'}}),/path/i);
  assert.throws(()=>validateArgs({file:'../a'}),/path/i);
  await assert.rejects(checkMem({memory_image:join(root,'b.img')},ctx),/case|image|ENOENT/i);
  const m=[{materialId:'x',devPath:'abc'}];
  assert.throws(()=>bindMyos(ctx,{caseId:'foreign'},m,{}),/case/i);
  assert.throws(()=>bindMyos(ctx,{materialId:'y'},m,{}),/material/i);
  assert.equal(bindMyos(ctx,{materialId:'x'},m,{caseId:{}}).caseId,'A');
  await mkdir(join(root,'work'));
  await assert.rejects(vendor('call',{backend:'lovelycarve.cli',tool:'images open',arguments:{path:'C:/Bob'}},ctx),/path|index/i);
  await assert.rejects(vendor('call',{backend:'honglian.cli',tool:'sqlite.rows',arguments:{table:'abc',evidenceIndex:2}},ctx),/index/i);
});
test('real HTTP framing, negotiation, paging, event streaming, result handling, disposal',async t=>{
  const methods=[];
  const server=createServer(async(req,res)=>{
    if(req.method==='DELETE'){methods.push('DELETE');res.writeHead(204).end();return}
    let text='';for await(const chunk of req)text+=chunk;
    const {method,id,params}=JSON.parse(text);methods.push(method);
    if(method==='initialize') res.setHeader('Mcp-Session-Id','case-specific');
    else {
      assert.equal(req.headers['mcp-session-id'],'case-specific');
      assert.equal(req.headers['mcp-protocol-version'],'2025-03-26');
    }
    if(method==='notifications/initialized'){res.writeHead(202).end();return}
    let result;
    if(method==='initialize') result={protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'fixture',version:'1'}};
    if(method==='tools/list') result={tools:[{name:params.cursor?'second':'first',inputSchema:{type:'object'}}],...(!params.cursor&&{nextCursor:'next'})};
    if(method==='tools/call'){
      res.setHeader('content-type','text/event-stream');
      res.write('event: message\r\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\r\n\r\n');
      res.write('data: '+JSON.stringify({id,jsonrpc:'2.0',result:{content:[{type:'text',text:'{"answer":17}'}]}})+'\r\n\r\n');return;
    }
    res.setHeader('content-type','application/json');
    res.end(JSON.stringify({jsonrpc:'2.0',id,result}));
  });
  await new Promise(ready=>server.listen(0,'127.0.0.1',ready));
  t.after(()=>{server.closeAllConnections();server.close()});
  const conn=await connectMcp(httpChannel('http://127.0.0.1:'+server.address().port+'/mcp','fixture'));
  assert.equal(conn.tools.length,2);
  assert.deepEqual(await conn.call('second',{}),{answer:17});
  await conn.close();
  assert.deepEqual(methods,['initialize','notifications/initialized','tools/list','tools/list','tools/call','DELETE']);
});
test('reject changed catalog and never follow redirects with bearer auth',async()=>{
  assert.throws(()=>httpChannel('https://elsewhere.example/mcp','secret'),/loopback/i);
  let disposed=false;
  await assert.rejects(connectMcp({
    close(){ disposed=true }, async send(message){
      if(message.method==='initialize') return {protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{}};
      if(message.method==='tools/list') return {tools:[{name:'bad',inputSchema:{type:'object'}}],nextCursor:'repeat'};
    }
  }),/duplicat|repeat/i);
  assert.ok(disposed);
});

test('LovelyMem requires the v3 handshake before requesting any catalog or case data',async()=>{
  const id='lovelymem.mcp'
  const info={name:'lovelymem',version:'3.3.1'}
  const fake=serverInfo=>{
    const log=[]
    return {log,close(){log.push('close')},async send({method}){
      log.push(method)
      if(method==='initialize')return {protocolVersion:'2025-06-18',capabilities:{tools:{}},serverInfo}
      if(method==='tools/list')return {tools:[]}
    }}
  }
  for(const other of [undefined,{}, {...info,version:'2.5.0'}, {...info,version:'3.3.1 extra'},
    {...info,name:'lovelyspark'}, {...info,version:'4.0.0'}]){
    const channel=fake(other)
    await assert.rejects(connectMcp(channel,undefined,id),{code:'lovelymem_mismatch'})
    assert.deepEqual(channel.log,['initialize','close'])
  }
  const wrong=fake(info)
  await assert.rejects(connectMcp(wrong,undefined,id,'3.2.0'),{code:'lovelymem_mismatch'})
  assert.deepEqual(wrong.log,['initialize','close'])
  const good=fake(info),connection=await connectMcp(good,undefined,id,'3.3.1')
  assert.deepEqual(connection.info,info)
  await connection.close()
  assert.deepEqual(good.log,['initialize','notifications/initialized','tools/list','close'])
})

test('LovelyMem binding checks the full Windows executable path and version without exposing either path',async()=>{
  const {checkMemoryOwner}=await import('../lib/vendors/transport.js')
  const {pathsFor}=await import('../lib/vendors/cli.js')
  const path='C:/Programs/内存工具/lovelymem.v3.exe'
  const exe={image:path.replaceAll('/','\\').toUpperCase(),version:'3.3.1.0'}
  assert.equal(pathsFor({settings:{vendors:{paths:{lovelymem:path}}}}).lovelymem,path)
  assert.equal(checkMemoryOwner(path,exe),'3.3.1')
  for(const other of [{...exe,image:'C:/Programs/old/lovelymem.v3.exe'},{...exe,version:'2.5.0'},
    {...exe,image:'D:/Programs/内存工具/lovelymem.v3.exe'},{...exe,version:'3'},{}]){
    assert.throws(()=>checkMemoryOwner(path,other),e=>e.code==='lovelymem_mismatch'&&!e.message.includes('Programs'))
  }
  for(const invalid of ['lovelymem.v3.exe','',false,'//example.invalid/public/abc.exe','C:/test.cmd']){
    assert.throws(()=>checkMemoryOwner(invalid,{...exe,image:invalid}),{code:'lovelymem_mismatch'})
  }
})

test('LovelyMem 3.3 receipts preserve completeness, reject stale generations, foreign paths and job IDs',()=>{
 const image=join(tmpdir(),'sample.raw')
 const subject={image,generation:6}
 const r={image_path:image,generation:6,id:'abc-123',plugin:'linux.info',state:'completed',json_file:'starmem/output_starmem_linux_info.json',complete:false,output_root:tmpdir()}
 const x=memoryReceipt(r,subject,'linux.info')
 assert.equal(x.job_id,r.id)
 assert.equal(x.complete,false)
 assert.equal(x.image_path,undefined)
 assert.equal(x.output_root,undefined)
 assert.equal(memoryReceipt({...r,job_id:r.id,id:undefined},subject,'linux.info',r.id).job_id,r.id)
 for(const mutation of [{image_path:image+'2'},{generation:7},{id:'new'},{job_id:'another'},{plugin:'windows.info'},{json_file:'../foreign.json'},{extra_args:['different']}]){
   assert.throws(()=>memoryReceipt({...r,...mutation},subject,'linux.info',r.id),/StarMem/)
 }
})

test('LovelyCarve hash arguments use a bounded array and preserve CLI compatibility', async()=>{
  const {carveAlgos}=await import('../lib/vendors/cli.js')
  assert.deepEqual(carveAlgos('sha256'),['sha256'])
  assert.deepEqual(carveAlgos(['sm3','sha256']),['sm3','sha256'])
  for(const x of [null,[],[{}],['sha256','sha256'],['unexpected'],['md5','sha1','sha256','sm3','sm3']])assert.throws(()=>carveAlgos(x))
})

test('StarMem report pair is bound to one image, plugin, build and both file hashes',async()=>{
  const {validateSourceMarker,matchJobFile}=await import('../lib/vendors/memory-files.js')
  const {createHash}=await import('node:crypto')
  const digest=b=>createHash('sha256').update(b).digest('hex')
  const report=Buffer.from('{"result":1}'),csv=Buffer.from('one,two')
  const job={plugin:'linux.info',report:'starmem/output_starmem_linux_info.json',sha256:digest(report)}
  const image={size:1024n,mtimeNs:1234567890n},subject={image:join(tmpdir(),'memory.raw')}
  const build=digest('trusted-build')
  const marker={engine:'starmem',plugin:job.plugin,arguments:[],starmem_build_id:build,
    image:{path:subject.image,size:1024,modified_nanos:1234567890},related_json_size:report.length,artifact_size:csv.length,
    related_json_sha256:job.sha256,artifact_sha256:digest(csv)}
  const check=m=>validateSourceMarker(m,job,subject,image,report,csv,build)
  check(marker)
  for(const x of [{artifact_sha256:digest('changed')},{related_json_size:0},{plugin:'windows.info'},{arguments:['other']},
    {starmem_build_id:digest('other')},{image:{...marker.image,path:subject.image+'2'}}])assert.throws(()=>check({...marker,...x}))
  assert(matchJobFile(job,'read_file',{path:job.report}))
  assert(matchJobFile(job,'analyze_csv',{path:job.report.replace('.json','.csv')}))
  assert(!matchJobFile(job,'read_file',{path:'../starmem/output_starmem_linux_info.json'}))
  assert(!matchJobFile(job,'list_files',{path:'starmem'}))
  assert(!matchJobFile(job,'read_file',{path:job.report+'.starmemsource'}))
})

test('GES restricts a single material to the verified EID, exact file and regular mounted partition',async()=>{
 const {selectGesPath,validateGesPage}=await import('../lib/vendors/ges-path.js')
 const entry={name:'Windows',path:'image.E01/Windows',part_id:'36',have_file_system:true,type:'NTFS',state:'normal'}
 const partitions={cid:'example',eid:4,partitions:[entry]}
 const context={cid:'example',eid:4,file:'B:\\image.E01',partitions}
 const root='/evidence_mounts/eid-4/'
 const dir=root+'image.E01/Windows/'
 const path=dir+'Windows/win.ini'
 assert.equal(selectGesPath(context,root).eid,4)
 assert.equal(selectGesPath(context,dir).partition,'36')
 assert.equal(selectGesPath(context,path,true).partition,'36')
 for(const p of ['/case/other/a.ini',path.replace('eid-4','eid-40'),path.replace('eid-4','eid-04'),path.replace('image','Image'),path.replace('Windows','Other'),path.replace('image','foreign'),path+'/','//host/x.ini',dir+'x:y.ini',dir+'../a.ini',dir+'..\\a.ini',dir+'%2e%2e/a.ini',dir+'a//b.ini',dir+'.. /a.ini',dir+'file.ini:stream',dir+'x\uff0fy.ini',dir+'COM1.txt',dir+'x.url',dir+'password.txt',dir+'a\u202etxt.txt',dir+'x.ini\0'])
     assert.throws(()=>selectGesPath(context,p,true))
 for(const change of [{eid:44},{cid:'different'},{partitions:[entry,entry]},{partitions:[{...entry,state:'locked'}]},{partitions:[{...entry,type:'VC'}]}])
     assert.throws(()=>selectGesPath({...context,partitions:{...partitions,...change}},path,true))
 const scope=selectGesPath(context,dir)
 const rows={entries:[{path:dir+'a.txt',is_dir:false}],limit:10,offset:0,total:1,returned:1}
 assert.equal(validateGesPage(scope,rows,0,10).total,1)
 for(const p of [root+'else/',dir+'a/b.txt',dir+'..',dir+'x/',dir+'\\foo'])assert.throws(()=>validateGesPage(scope,{...rows,entries:[{path:p,is_dir:false}]},0,10))
 assert.throws(()=>validateGesPage(scope,rows,1,10))
})

test('GES reads the exact listed text file and keeps CLI pagination out of the evidence',async()=>{
 const {readGesMaterial}=await import('../lib/vendors/ges-path.js')
 const entry={name:'OS',path:'image.E01/OS',part_id:'4',have_file_system:true,type:'ntfs',state:'normal'}
 const ctx={cid:'test',eid:12,file:'C:\\image.E01'}
 const path='/evidence_mounts/eid-12/image.E01/OS/win.ini'
 let alias=false,reads=0
 const execute=async (verb,...args)=>{
   if(verb==='evidence')return JSON.stringify({cid:'test',eid:12,partitions:[entry]})
   if(verb==='ls')return JSON.stringify({entries:[{path,is_dir:false,size:80,is_symlink:alias}],returned:1,total:1,offset:0,limit:200})
   assert.equal(verb,'read');assert.equal(args[0],path);reads++
   return 'first line\r\r\n... (7 lines total, showing 1-1. Use offset=1 to read more)'
 }
 const res=await readGesMaterial(execute,ctx,'ges.read',{path,limit:1})
 assert.equal(res.text,'first line')
 assert.equal(res.nextOffset,1)
 assert.equal(res.byteExact,false)
 alias=true
 await assert.rejects(readGesMaterial(execute,ctx,'ges.read',{path,limit:1}))
 await assert.rejects(readGesMaterial(execute,ctx,'ges.read',{path:path.replace('win.ini','other.ini')}))
 assert.equal(reads,1)
})

test('MYOS single-material overview excludes the case tree and validates the exact partition report',async()=>{
 const {partitionStatistics,validateOverview}=await import('../lib/vendors/myos-overview.js')
 const temp=join(tmpdir(),'myos-test'),name='isolated',leaf='sample.E01',scope={temp,name,leaf}
 const dev=join(temp,name,'dev'),dir=join(dev,leaf)
 const source={datas:[
  {keys_en:['Name','Count','Percentage'],datas:[['Pictures',2,'50%']]},
  {keys_en:['name','size','filesystem','encrypt','entryid'],datas:[['C','64 GB','NTFS','','001']]}
 ]}
 const mat={hasFSDataMfs:true,materialDir:dir,materialDirName:leaf,'DiskPartitions.json':source,'ResultsStatistics.json':null,
   errors:['file not exists: '+join(dir,'data','ResultsStatistics.json')]}
 const response={caseDir:temp,caseName:name,caseRootPath:join(temp,name),materialsRootPath:dev,sanitizePasswords:true,materials:[mat]}
 const result=validateOverview(response,scope,source)
 assert.equal(result.partitions[0].fileSystem,'NTFS')
 assert.equal(result.fileTypes[0].count,2)
 assert.deepEqual(Object.keys(result),['fileTypes','partitions'])
 for(const changed of [{caseRootPath:dev},{materialsRootPath:dir},{sanitizePasswords:false},{materials:[]},{materials:[mat,mat]}])
   assert.throws(()=>validateOverview({...response,...changed},scope,source))
 for(const changed of [{materialDirName:'other'},{materialDir:temp},{'DiskPartitions.json':{}},{'ResultsStatistics.json':{}},{errors:['parse failed']},{hasFSDataMfs:false}])
   assert.throws(()=>validateOverview({...response,materials:[{...mat,...changed}]},scope,source))
 for(const extra of [{keys_en:['Other'],datas:[]},source.datas[1],{...source.datas[0],datas:[[3]]}])
   assert.throws(()=>partitionStatistics({datas:[source.datas[1],extra]}))
 const changed=structuredClone(source);changed.datas[1].datas[0][0]='other'
 assert.throws(()=>validateOverview(response,scope,changed))
})

test('GES refreshes a single verified open case by exact number and original absolute image, never by display name or stale port',async()=>{
 const {resolveGesUrl}=await import('../lib/vendors/ges-path.js')
 const file=join(tmpdir(),'case-001','disk.E01')
 const pin={file,gesCid:1,gesEid:4,gesCaseNumber:'LAB-100',gesUrl:'http://127.0.0.1:6250'}
 const entry={case_number:pin.gesCaseNumber,name:'same',availability:{state:'open',verified:true},
  evidences:[{image_path:file}],ges_url:'http://127.0.0.1:7628'}
 const response=(...cases)=>({cases,offset:0,limit:0,returned:cases.length,total:cases.length,source_complete:true,next_offset:null})
 let calls=0
 const read=async (...args)=>{
  calls++
  assert.deepEqual(args,['case','ls','--offset','0','--limit','0','--json'])
  return JSON.stringify(response({...entry,case_number:'LAB-101',ges_url:pin.gesUrl},entry))
 }
 assert.equal(await resolveGesUrl(pin,[file],read),entry.ges_url)
 entry.ges_url='http://127.0.0.1:6882/'
 assert.equal(await resolveGesUrl(pin,[file],read),entry.ges_url)
 assert.equal(await resolveGesUrl({gesUrl:pin.gesUrl},[file],read),pin.gesUrl)
 assert.equal(calls,2)
 for(const fields of [{gesCaseNumber:''},{gesCaseNumber:' LAB-100'},{gesCaseNumber:1},{gesEid:0},{file:join(tmpdir(),'disk.E01')}])
  await assert.rejects(resolveGesUrl({...pin,...fields},[file],read),/GoldenEyes/)
 assert.equal(calls,2)
 const match=(doc)=>resolveGesUrl(pin,[file],async()=>JSON.stringify(doc))
 for(const changed of [
  {case_number:'lab-100'},{availability:{state:'open',verified:false}},{availability:{state:'closed',verified:true}},
  {evidences:[{image_path:join(tmpdir(),'case-002','disk.E01')}]},{evidences:[{image_path:file},{image_path:file}]},
  {evidences:[]},{ges_url:'http://127.0.0.1:65536'},{ges_url:'http://localhost:8080'},
  {ges_url:'http://127.0.0.1:80/?q=x'},{ges_url:'http://127.0.0.1:80@192.0.2.1'},{ges_url:'http://192.0.2.1:8080'}
 ])await assert.rejects(match(response({...entry,...changed})),/GoldenEyes/)
 for(const doc of [response(entry,entry),response(),{...response(entry),source_complete:false},
  {...response(entry),next_offset:1},{...response(entry),discovery:{degraded:true}},{...response(entry),total:2},{...response(entry),offset:1}])
  await assert.rejects(match(doc),/GoldenEyes/)
 await assert.rejects(resolveGesUrl(pin,[file],async()=>{throw Error('offline')}),/offline/)
 await assert.rejects(resolveGesUrl({gesUrl:'http://127.0.0.1:65536'},[file],read),/GoldenEyes/)
})

test('only a separately pinned GES image can follow metadata-only VM verification, without promoting a historical hash',async()=>{
 const {gesBinding}=await import('../lib/vendors/ges-path.js')
 const file=join(tmpdir(),'case-001','disk.E01'),key='v1:1:2:3:4:5:6'
 const profile={file,sha256:'b'.repeat(64),fileIdentity:key,binding:{id:'isolated'}}
 const p={file,sha256:profile.sha256,gesCid:1,gesEid:4,gesCaseNumber:'LAB-100',gesFileIdentity:key,myosCaseId:'other'}
 const ctx={caseId:'test',evidencePaths:[file],evidenceHashes:[null],evidenceIdentities:[key],
  settings:{vm:{protectedSources:[profile]},vendors:{subjects:[p]}}}
 const pick=()=>gesBinding(ctx)
 assert.deepEqual(pick(),{file,gesCid:1,gesEid:4,gesCaseNumber:'LAB-100'})
 for(const fields of [{gesCaseNumber:null},{gesFileIdentity:null},{sha256:'x'.repeat(64)},
  {file:join(tmpdir(),'other','disk.E01')},{gesFileIdentity:'v1:1:2:3:4:5:7'}]){
  ctx.settings.vendors.subjects=[{...p,...fields}];assert.deepEqual(pick(),{})
 }
 ctx.settings.vendors.subjects=[p,p]
 assert.throws(pick,/Ambiguous/)
 ctx.settings.vendors.subjects=[p]
 assert.deepEqual(gesBinding({...ctx,evidenceHashes:['e'.repeat(64)]}),{})
 assert.throws(()=>gesBinding({...ctx,evidenceIdentities:['v1:1:2:3:4:5:7']}),/IDENTITY/)
 ctx.settings.vm.protectedSources=[]
 assert.deepEqual(pick(),{})
 ctx.settings.vm.protectedSources=[profile]
 assert.equal(gesBinding({...ctx,evidenceHashes:[p.sha256],evidenceIdentities:[null]}),p)
 ctx.settings.vendors.bindings={test:{}}
 assert.deepEqual(pick(),{})
})
