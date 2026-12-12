import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, mkdir, writeFile, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createVmApi, vm, guest } from '../lib/vm.js';

const hash = text => createHash('sha256').update(text).digest('hex');
async function fixture(t) {
  const base = await mkdtemp(join(tmpdir(), '虚拟机 test '));
  t.after(() => rm(base, { recursive: true, force: true }));
  const workRoot = join(base, 'work');
  await mkdir(workRoot);
  const evidencePaths = [join(base,'磁盘.E01'), join(base,'磁盘.E02')];
  await Promise.all(evidencePaths.map((p,i) => writeFile(p, 'segment'+i)));
  const context = { workRoot, caseId:'test-case', evidencePaths, settings:{vm:{
    verifiedKeep:[{cliSha256:hash('cli'),masterSha256:hash('master'),systemDisk:[hash('segment0'),hash('segment1')]}]
  }} };
  let vmx, running=false;
  const invoked=[];
  const handler = async (exe,argv,opts) => {
    invoked.push(argv);
    if (argv[0]==='create') {
      const get=flag=>argv[argv.indexOf(flag)+1];
      const dir=join(get('--save-path'),get('--name'));
      await mkdir(dir);
      vmx=join(dir,'vm.vmx');
      const nic=get('--nic')==='hostonly'?'ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\nethernet0.generatedAddress = "00:0c:29:00:01:02"\n':'';
      await writeFile(join(dir,'derived.vmdk'),'synthetic');
      await writeFile(vmx, 'displayName = "' + get('--name') + '"\nuuid.bios = "01 23 45 67 89 ab cd ef-01 23 45 67 89 ab cd ef"\nscsi0:0.fileName = "derived.vmdk"\n'+nic);
      opts.onLine(JSON.stringify({type:'info',accounts:[{password:'SECRET'}],message:'SECRET'}));
      opts.onLine(JSON.stringify({type:'result',started:false,vm:{location:dir,id:101}}));
      return {code:0,stdout:''};
    }
    const op=argv[2];
    if (op==='list') return {code:0,stdout:running?'Total running VMs: 1\n'+vmx+'\n':'Total running VMs: 0\n'};
    assert.equal(argv[3],vmx);
    if (op==='start') running=true;
    if (op==='stop') running=false;
    if (op==='getGuestIPAddress') return {code:0,stdout:'192.168.173.5'};
    if (op==='captureScreen') await writeFile(argv[4],Buffer.from('89504e470d0a1a0a','hex'));
    return {code:0,stdout:op==='checkToolsState'?'running':''};
  };
  const env = async()=>({cli:'bootmagix',vmrun:'vmrun',masterRunning:true,cliSha256:hash('cli'),masterSha256:hash('master'),available:true});
  return { base,context,handler,env,invoked,getVmx:()=>vmx,...createVmApi({invoke:handler,environment:env}) };
}
test('no foreign paths, guest programs or guessed sessions', async t=>{
  const f=await fixture(t);
  await assert.rejects(vm('start',{vmId:'../a',vmx:'C:/test.vmx'},f.context));
  await assert.rejects(guest('exec',{vmId:'x',command:'hostname'},f.context));
  await assert.rejects(f.vm('create',{disks:[[1,0]]},f.context));
  await assert.rejects(f.vm('create',{disks:[[0,1],[1]]},f.context));
  await assert.rejects(f.vm('create',{disks:[[0]]},f.context));
  assert.deepEqual(f.invoked,[]);
});
test('unverified account preservation is blocked before vendor call',async t=>{
  const f=await fixture(t);
  const ok=await f.vm('preflight',{disks:[[0,1]]},f.context);
  assert.equal(ok.ready,true);
  assert.equal(ok.diskCount,1);
  f.context.settings.vm.verifiedKeep[0].systemDisk[0]=hash('mismatched image');
  assert.equal((await f.vm('preflight',{disks:[[0,1]]},f.context)).ready,false);
  await assert.rejects(f.vm('create',{disks:[[0,1]]},f.context),/KEEP_UNVERIFIED/);
  f.context.settings.vm.verifiedKeep=[];
  await assert.rejects(f.vm('create',{disks:[[0,1]]},f.context),/KEEP_UNVERIFIED/);
  assert.equal(f.invoked.length,0);
});
test('unexpected bridge or external VMDK prevents boot before vmrun starts',async t=>{
  const f=await fixture(t);
  const {vmId}=await f.vm('create',{disks:[[0,1]]},f.context);
  const path=f.getVmx(),before=await readFile(path,'utf8');
  await writeFile(path,before+'ethernet0.present = "TRUE"\nethernet0.connectionType = "bridged"\n');
  await assert.rejects(f.vm('start',{vmId},f.context),/UNEXPECTED_NETWORK/);
  const outside=join(f.base,'foreign.vmdk');
  await writeFile(outside,'foreign');
  await writeFile(path,before.replace('derived.vmdk',outside));
  await assert.rejects(f.vm('start',{vmId},f.context),/OUTSIDE_CASE/);
  assert.equal(f.invoked.length,1);
});
test('derived image only, exact VM control, audited screenshot and restart, no secret leakage',async t=>{
  const f=await fixture(t);
  const created=await f.vm('create',{disks:[[0,1]]},f.context);
  const {vmId}=created;
  const a=f.invoked[0];
  assert.ok(a.includes('--openssh=false') && a.includes('--no-start'));
  assert.equal(a[a.indexOf('--account-action')+1],'keep');
  assert.ok(!a.some(p=>f.context.evidencePaths.includes(p)));
  assert.equal(await readFile(a[a.indexOf('--image')+1],'utf8'),'segment0');
  assert.equal((await f.vm('list',{},f.context)).machines.length,1);
  assert.equal((await f.vm('start',{vmId},f.context)).running,true);
  const fresh=createVmApi({invoke:f.handler,environment:f.env});
  assert.equal((await fresh.vm('resume',{vmId},f.context)).running,true);
  assert.equal(f.invoked.filter(a=>a[2]==='start').length,1);
  const shot=await f.guest('screenshot',{vmId},f.context);
  assert.equal(shot.artifact.sha256,hash(Buffer.from('89504e470d0a1a0a','hex')));
  await assert.rejects(f.guest('exec',{vmId,query:'hostname'},f.context),/GUEST_PROFILE/);
  await assert.rejects(f.guest('ui_action',{vmId,input:'click',frameId:shot.frameId,x:5,y:5},f.context),/FRAME/);
  await assert.rejects(f.vm('stop',{vmId},{...f.context,caseId:'another-case'}));
  assert.equal((await f.vm('stop',{vmId},f.context)).running,false);
  assert.equal(f.invoked.find(a=>a[2]==='stop')[4],'soft');
  for(const rel of await readdir(f.context.workRoot,{recursive:true})) {
    if (/\.jsonl?$/.test(rel)) assert.doesNotMatch(await readFile(join(f.context.workRoot,rel),'utf8'),/SECRET/);
  }
  await writeFile(f.getVmx(),'displayName = "rogue"\n');
  await assert.rejects(f.vm('start',{vmId},f.context),/IDENTITY/);
});
test('prompt and error can never become a registered VM',async t=>{
  const f=await fixture(t);
  const api=createVmApi({environment:f.env,invoke:async (exe,args,{onLine})=>{
    onLine(JSON.stringify({type:'prompt',accounts:[{password:'SECRET'}]}));
    return {code:10,stdout:''};
  }});
  await assert.rejects(api.vm('create',{disks:[[0,1]]},f.context),/ACCOUNT_DECISION/);
  assert.deepEqual((await api.vm('list',{},f.context)).machines,[]);
});
test('host-only trusted guest permits fixed queries and selected file transfer only',async t=>{
  const f=await fixture(t);
  f.context.settings.vm.network='hostonly';
  const {vmId}=await f.vm('create',{disks:[[0,1]]},f.context);
  await f.vm('start',{vmId},f.context);
  const {uuid,macs}=await f.guest('probe',{vmId},f.context);
  const profile={uuid,mac:macs[0],os:'linux',hostname:'synthetic',user:'fixture',address:'192.168.173.5',port:22,
    identityFile:join(f.base,'fixture-key'),knownHosts:join(f.base,'known-hosts'),files:{history:'/var/log/example.log'}};
  f.context.settings.vm.guests={[vmId]:profile};
  const captured=[];
  const api=createVmApi({environment:f.env,invoke:async(exe,argv,opts)=>{
    if(exe==='vmrun')return f.handler(exe,argv,opts);
    assert.ok(argv.includes('StrictHostKeyChecking=yes'));
    assert.ok(argv.includes('BatchMode=yes'));
    captured.push(argv.at(-1));
    if(opts.input){
      assert.equal(opts.input,'get "/var/log/example.log" evidence.bin\n');
      await writeFile(join(opts.cwd,'evidence.bin'),'fixture log');
      return {code:0,stdout:''};
    }
    return {code:0,stdout:argv.at(-1)==='/bin/hostname'?'synthetic':'fixture-result'};
  }});
  const run=await api.guest('exec',{vmId,query:'processes'},f.context);
  assert.equal(run.output,'fixture-result');
  assert.equal(run.artifact.origin,'simulation');
  assert.equal(run.artifact.parentEvidence.length,2);
  assert.equal((await api.guest('pull',{vmId,fileId:'history'},f.context)).artifact.sha256,hash('fixture log'));
  await assert.rejects(api.guest('exec',{vmId,query:'cat anything'},f.context),/DENIED/);
  await assert.rejects(api.guest('pull',{vmId,fileId:'../escape'},f.context),/DENIED/);
  const before=captured.length;
  profile.address='192.168.173.6';
  await assert.rejects(api.guest('exec',{vmId,query:'time'},f.context),/ADDRESS_CHANGED/);
  assert.equal(captured.length,before);
});
test('GUI restricted navigation requires a fresh bound screenshot, single use and in-bounds target',async t=>{
  const f=await fixture(t);
  const {vmId}=await f.vm('create',{disks:[[0,1]]},f.context);
  await f.vm('start',{vmId},f.context);
  f.context.settings.vm.console=true;
  const api=createVmApi({environment:f.env,invoke:async(exe,argv,opts)=>{
    if(exe==='vmrun')return f.handler(exe,argv,opts);
    assert.equal(argv[argv.indexOf('-VmName')+1],vmId);
    if(argv.includes('-InputName'))assert.equal(argv[argv.indexOf('-ExpectedWindow')+1],'998');
    await writeFile(argv[argv.indexOf('-OutputFile')+1],Buffer.from('89504e470d0a1a0a','hex'));
    return {code:0,stdout:JSON.stringify({window:'998',width:640,height:480})};
  }});
  const {frameId}=await api.guest('screenshot',{vmId},f.context);
  await assert.rejects(api.guest('ui_action',{vmId,frameId,input:'click',x:700,y:47},f.context),/BOUNDS/);
  const result=await api.guest('ui_action',{vmId,frameId,input:'pageup'},f.context);
  assert.notEqual(result.frameId,frameId);
  await assert.rejects(api.guest('ui_action',{vmId,frameId,input:'pageup'},f.context),/EEXIST/);
});
