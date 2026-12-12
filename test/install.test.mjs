import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, writeFile, rm, rmdir, symlink, readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { install } from '../tools/install.mjs';

async function setup(t) {
  const base=await mkdtemp(join(tmpdir(),'DSH 安装测试 '));
  t.after(()=>rm(base,{recursive:true,force:true}));
  const source=join(base,'source'),profile=join(base,'用户目录');
  for(const dir of [profile,...['test','lib','kb','resources','tools'].map(d=>join(source,d))])await mkdir(dir,{recursive:true});
  const pkg=join(profile,'package.json'),dest=join(profile,'node_modules','dsh-forensics');
  const original=JSON.stringify({name:'profile',dependencies:{other:'1'},dsh:{profile:{bundles:['other'],custom:true}}})+'\n';
  await writeFile(pkg,original);
  await writeFile(join(source,'package.json'),JSON.stringify({name:'dsh-forensics',version:'1.0.0',files:['lib','test','kb','resources','tools','cordis.patch.yml']}));
  for(const relative of ['lib/index.js','lib/preset-entry.js','lib/client.js','kb/source.json','resources/index.json','tools/install.mjs','test/case.test.mjs','tools/private.py','cordis.patch.yml'])await writeFile(join(source,relative),'first');
  return {base,profile,pkg,original,dest,source,read:async()=>JSON.parse(await readFile(pkg,'utf8')),run:(action='install',extra={})=>install(profile,{source,action,...extra})};
}
test('first install, upgrade, rollback, uninstall preserve unrelated profile edits and prevent duplicates',async t=>{
  const f=await setup(t);
  const first=await f.run();
  assert.equal((await f.read()).dependencies['dsh-forensics'],'file:./.dsh-forensics/releases/'+first.sha);
  assert.equal(await readFile(join(f.dest,'lib/index.js'),'utf8'),'first');
  assert.deepEqual(await readdir(join(f.dest,'tools')),['install.mjs']);
  await assert.rejects(readdir(join(f.dest,'test')),/ENOENT/);
  assert.equal((await f.run()).changed,false);
  const custom=await f.read();
  custom.dependencies.future='3';
  custom.dsh.profile.bundles.push('future');
  await writeFile(f.pkg,JSON.stringify(custom));
  await writeFile(join(f.source,'lib/index.js'),'second');
  const second=await f.run();
  assert.notEqual(first.sha,second.sha);
  assert.equal(await readFile(join(f.dest,'lib/index.js'),'utf8'),'second');
  assert.equal((await f.run('rollback')).sha,first.sha);
  assert.equal(await readFile(join(f.dest,'lib/index.js'),'utf8'),'first');
  await f.run('uninstall');
  const after=await f.read();
  assert.deepEqual(after.dsh.profile.bundles,['other','future']);
  assert.deepEqual(after.dependencies,{other:'1',future:'3'});
  assert.equal(after.dsh.profile.custom,true);
  await assert.rejects(readdir(f.dest),/ENOENT/);
  assert.equal((await f.run('uninstall')).changed,false);
});
test('rollback of only installation restores exact original bytes',async t=>{
  const f=await setup(t);
  await f.run();
  await f.run('rollback');
  assert.equal(await readFile(f.pkg,'utf8'),f.original);
});
test('rejects junctions without modifying their target',async t=>{
  const f=await setup(t);
  await mkdir(join(f.profile,'node_modules'),{recursive:true});
  try{await symlink(f.source,f.dest,'junction');}
  catch(e){
    if(!['EPERM','EACCES','ENOTSUP'].includes(e.code))throw e;
    return t.skip('OS refused junction creation ('+e.code+')');
  }
  await assert.rejects(f.run(),/link/i);
  assert.equal(await readFile(join(f.source,'lib/index.js'),'utf8'),'first');
  assert.equal(await readFile(f.pkg,'utf8'),f.original);
});
test('rejects foreign dependency and edits to installed plugin or release',async t=>{
  const f=await setup(t);
  await writeFile(f.pkg,JSON.stringify({dependencies:{'dsh-forensics':'unmanaged'}}));
  await assert.rejects(f.run(),/conflict/i);
  await writeFile(f.pkg,f.original);
  await mkdir(f.dest,{recursive:true});
  await assert.rejects(f.run(),/unmanaged plugin conflict/i);
  await rmdir(f.dest);
  const {sha}=await f.run();
  await writeFile(join(f.dest,'lib/index.js'),'foreign');
  await assert.rejects(f.run('uninstall'),/modified/i);
  assert.equal(await readFile(join(f.dest,'lib/index.js'),'utf8'),'foreign');
  await writeFile(join(f.dest,'lib/index.js'),'first');
  await writeFile(join(f.profile,'.dsh-forensics','releases',sha,'lib/index.js'),'tampered');
  await assert.rejects(f.run(),/modified/i);
});
test('exceptions during deployment restore files and package, then permit retry',async t=>{
  const f=await setup(t);
  const {sha}=await f.run();
  const before=await readFile(f.pkg,'utf8');
  await writeFile(join(f.source,'lib/index.js'),'second');
  await assert.rejects(f.run('install',{afterManifest(){throw Error('simulated failure')}}),/simulated/);
  assert.equal(await readFile(f.pkg,'utf8'),before);
  assert.equal(await readFile(join(f.dest,'lib/index.js'),'utf8'),'first');
  assert.notEqual((await f.run()).sha,sha);
});
test('abrupt process exit during first installation is recovered on the next invocation',async t=>{
  const f=await setup(t);
  const url=new URL('../tools/install.mjs',import.meta.url).href;
  const code='import { install } from '+JSON.stringify(url)+'; await install(process.argv[1],{source:process.argv[2],afterManifest(){process.exit(82)}})';
  const result=spawnSync(process.execPath,['--input-type=module','-e',code,f.profile,f.source],{encoding:'utf8'});
  assert.equal(result.status,82,result.error?.message||result.stderr);
  assert.ok((await f.read()).dependencies['dsh-forensics']);
  assert.equal((await f.run('uninstall')).changed,false);
  assert.equal(await readFile(f.pkg,'utf8'),f.original);
  await assert.rejects(readdir(f.dest),/ENOENT/);
  assert.equal((await f.run()).changed,true);
});
test('empty profile installation and uninstall leave package.json absent',async t=>{
  const f=await setup(t);
  await rm(f.pkg);
  await f.run();
  assert.deepEqual((await f.read()).dsh.profile.bundles,['dsh-forensics']);
  await f.run('uninstall');
  await assert.rejects(readFile(f.pkg),/ENOENT/);
});
