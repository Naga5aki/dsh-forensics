/** Offline, profile-scoped installation. Releases are immutable; cases live elsewhere. */
import { createHash,randomUUID } from 'node:crypto';
import { dirname,join,isAbsolute,resolve,relative,parse } from 'node:path';
import { fileURLToPath } from 'node:url';
import { lstatSync,readFileSync,writeFileSync,realpathSync,readdirSync,mkdirSync,renameSync,unlinkSync } from 'node:fs';

const plugin='dsh-forensics';
const ownRoot=dirname(dirname(fileURLToPath(import.meta.url)));
const hashPattern=/^[a-f0-9]{64}$/;
const idPattern=/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
function ensure(ok,message){if(!ok) throw Error(message);}
const stringify=obj=>JSON.stringify(obj,null,2)+'\n';
const dependency=sha=>'file:./.dsh-forensics/releases/'+sha;
const hash=value=>createHash('sha256').update(value).digest('hex');
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
function info(file){
  let s;
  try{s=lstatSync(file);}catch(e){if(e.code==='ENOENT')return null; throw e;}
  ensure(!s.isSymbolicLink()&&relative(realpathSync(file),resolve(file))==='','refusing link: '+file);
  ensure(s.isDirectory()||s.isFile()&&s.nlink===1,'unsafe file or hard link: '+file);
  return s;
}
function directory(dir){
  if(!info(dir))mkdirSync(dir,{mode:0o700});
  ensure(info(dir)?.isDirectory(),'invalid directory: '+dir);
  return dir;
}
function read(file){
  const s=info(file);
  if(!s)return null;
  ensure(s.isFile(),'not a regular file: '+file);
  return readFileSync(file,'utf8');
}
function parseJson(text){return JSON.parse(text.replace(/^\uFEFF/,''));}
function atomic(file,before,after){
  if(before===after)return;
  const temp=join(dirname(file),'.dfir-'+randomUUID()+'.tmp');
  if(after!==null)writeFileSync(temp,after,{flag:'wx',mode:0o600,flush:true});
  ensure(read(file)===before,'concurrent edit detected: '+file);
  if(after===null)unlinkSync(file);
  else renameSync(temp,file);
}
function collect(root,manifest){
  ensure(info(root)?.isDirectory(),'missing release directory: '+root);
  const files=new Map();
  function visit(rel){
    const p=join(root,rel),s=info(p);
    ensure(s,'missing packaged file: '+rel);
    if(s.isDirectory()){
      for(const item of readdirSync(p).sort())visit(rel+'/'+item);
    } else files.set(rel,readFileSync(p));
  }
  if(!manifest) {
    for(const item of readdirSync(root).sort())visit(item);
  } else {
    ensure(manifest.name===plugin&&Array.isArray(manifest.files),'unexpected DSH package');
    visit('package.json');
    for(const item of manifest.files){
      ensure(typeof item==='string'&&/^[a-zA-Z0-9_.-]+$/.test(item)&&!item.startsWith('.'),'unsupported package.files entry');
      if(item==='test'||item==='tests'||item==='eval')continue;
      if(item==='tools'){
        const tools=join(root,item);
        ensure(info(tools)?.isDirectory(),'tools must be a real directory');
        for(const name of ['install.mjs','doctor.mjs','vendor-doctor.mjs','build-verifier.py','configure-local.mjs']){
          const f='tools/'+name;
          if(info(join(root,f)))visit(f);
        }
      }else if(info(join(root,item)))visit(item);
      else ensure(!['lib','kb','resources','cordis.patch.yml','THIRD_PARTY_NOTICES.md'].includes(item),'missing packaged resource: '+item);
    }
    for(const f of ['lib/index.js','lib/preset-entry.js','lib/client.js','cordis.patch.yml','tools/install.mjs'])ensure(files.has(f),'missing plugin entry: '+f);
    for(const d of ['kb','resources'])ensure([...files.keys()].some(p=>p.startsWith(d+'/')),'empty resource directory: '+d);
  }
  const entries=[...files.keys()].sort().map(key=>[key,hash(files.get(key))]);
  return {sha:hash(JSON.stringify(entries)),files};
}
function verify(dir,sha){
  ensure(hashPattern.test(sha)&&collect(dir).sha===sha,'plugin content modified: '+dir);
}
function copyNew(files,dest,sha){
  ensure(!info(dest),'destination conflict: '+dest);
  mkdirSync(dest,{mode:0o700});
  for(const [name,data] of files){
    const parts=name.split('/');
    ensure(parts.every(n=>n&&n!=='.'&&n!=='..'&&!n.includes('\\')&&!n.includes(':')),'unsafe archive name');
    let parent=dest;
    for(const part of parts.slice(0,-1))parent=directory(join(parent,part));
    writeFileSync(join(dest,name),data,{flag:'wx'});
  }
  verify(dest,sha);
}
function validateProfile(text){
  const pkg=text===null?{name:'dsh-profile-local',private:true}:parseJson(text);
  ensure(object(pkg)&&[pkg.dependencies,pkg.dsh,pkg.dsh?.profile].every(x=>x===undefined||object(x)),'malformed profile package');
  ensure(pkg.dsh?.profile?.bundles===undefined||Array.isArray(pkg.dsh.profile.bundles),'invalid bundle array');
  return pkg;
}
function merge(text,active,next){
  const pkg=validateProfile(text);
  const deps=pkg.dependencies||{},bundles=pkg.dsh?.profile?.bundles||[];
  const count=bundles.filter(n=>n===plugin).length;
  const managed=active?count===1&&deps[plugin]===dependency(active):count===0&&!Object.hasOwn(deps,plugin);
  ensure(managed,'profile dependency or bundle conflict: '+plugin);
  if(next){
    pkg.dependencies??={};pkg.dsh??={};pkg.dsh.profile??={};pkg.dsh.profile.bundles??=[];
    pkg.dependencies[plugin]=dependency(next);
    if(!active)pkg.dsh.profile.bundles.push(plugin);
  }else if(active){
    delete pkg.dependencies[plugin];
    pkg.dsh.profile.bundles=pkg.dsh.profile.bundles.filter(n=>n!==plugin);
  }
  return stringify(pkg);
}
function recover(paths){
  const value=read(paths.journal);
  if(value===null)return;
  const {id,active,next}=parseJson(value);
  ensure(idPattern.test(id)&&[active,next].every(x=>x===null||hashPattern.test(x)),'invalid install journal');
  const backup=join(paths.archive,id);
  ensure(info(backup)?.isDirectory(),'transaction backup missing');
  const raw=read(join(backup,'transaction.json'));
  ensure(raw!==null,'missing transaction');
  const tx=parseJson(raw);
  ensure(tx.id===id&&tx.active===active&&tx.next===next,'inconsistent transaction');
  const pkg=read(paths.pkg),state=read(paths.state);
  ensure((pkg===tx.before||pkg===tx.after)&&(state===tx.oldState||state===tx.newState),'manual changes after interrupted install; retained transaction '+backup);
  const old=join(backup,'previous');
  if(info(old))verify(old,active);
  if(info(paths.dest)){
    const live=collect(paths.dest).sha;
    if(next&&live===next)renameSync(paths.dest,join(backup,'aborted-'+randomUUID()));
    else ensure(active&&live===active&&!info(old),'live plugin modified during install');
  }
  if(info(old))renameSync(old,paths.dest);
  if(active)verify(paths.dest,active);
  atomic(paths.pkg,pkg,tx.before);
  atomic(paths.state,state,tx.oldState);
  unlinkSync(paths.journal);
}
function lock(file){
  if(info(file)){
    const pid=Number(read(file));
    ensure(Number.isSafeInteger(pid)&&pid>0,'invalid installer lock');
    let gone=false;
    try{process.kill(pid,0);}catch(e){gone=e.code==='ESRCH';}
    ensure(gone,'another installation is in progress');
    unlinkSync(file);
  }
  writeFileSync(file,String(process.pid),{flag:'wx'});
}

export async function install(profile,{action='install',source=ownRoot,afterManifest}={}){
  ensure(typeof profile==='string'&&isAbsolute(profile)&&!profile.startsWith('\\\\')&&!profile.startsWith('//'),'absolute local --profile path required');
  ensure(['install','rollback','uninstall'].includes(action),'unexpected installer action');
  profile=resolve(profile);
  ensure(profile!==parse(profile).root&&info(profile)?.isDirectory(),'profile must be an existing local directory');
  ensure(relative(source,profile)!=='','profile directory cannot be the plugin source');
  const path=join(profile,'.dsh-forensics');
  const pkg=join(profile,'package.json');
  validateProfile(read(pkg));
  directory(path);
  const lockfile=join(path,'install.lock');
  lock(lockfile);
  try{
    const releases=directory(join(path,'releases'));
    const archive=directory(join(path,'backups'));
    const nodeModules=directory(join(profile,'node_modules'));
    const dest=join(nodeModules,plugin);
    const journal=join(path,'pending.json'),state=join(path,'state.json');
    const paths={archive,dest,pkg,state,journal};
    recover(paths);
    const before=read(pkg),oldState=read(state);
    const prev=oldState===null?{active:null,history:[]}:parseJson(oldState);
    const active=prev.active;
    ensure((active===null||hashPattern.test(active))&&Array.isArray(prev.history)&&prev.history.every(x=>hashPattern.test(x)),'invalid installed state');
    merge(before,active,active);
    if(active){
      verify(join(releases,active),active);
      verify(dest,active);
    }else ensure(!info(dest),'unmanaged plugin conflict: '+dest);
    const history=prev.history.slice();
    let next=null;
    if(action==='install'){
      const candidate=collect(source,parseJson(read(join(source,'package.json'))));
      next=candidate.sha;
      const release=join(releases,next);
      if(!info(release)){
        const temp=join(releases,'stage-'+randomUUID());
        copyNew(candidate.files,temp,next);
        renameSync(temp,release);
      }
      verify(release,next);
      if(active&&active!==next)history.push(active);
    }else if(action==='rollback'){
      next=history.pop()||null;
    }else history.length=0;
    if(active===next)return {changed:false,action,profile,sha:active};
    if(next)verify(join(releases,next),next);
    const id=randomUUID(),backup=directory(join(archive,id));
    const staged=join(backup,'staged');
    if(next)copyNew(collect(join(releases,next)).files,staged,next);
    const baseline=active?prev.baseline:before;
    let after=merge(before,active,next);
    if(!next&&active&&typeof prev.installedHash==='string'&&prev.installedHash===hash(before)&&prev.pristine){
      after=baseline;
    }
    const pristine=!active||(prev.pristine&&prev.installedHash===hash(before));
    const newState=stringify({active:next,history,pristine,baseline:next?baseline:null,installedHash:next?hash(after):null});
    const tx={id,active,next,before,after,oldState,newState};
    writeFileSync(join(backup,'transaction.json'),stringify(tx),{flag:'wx',mode:0o600,flush:true});
    if(before!==null)writeFileSync(join(backup,'package.json.bak'),before,{flag:'wx',mode:0o600,flush:true});
    atomic(journal,null,stringify({id,active,next}));
    try{
      if(active)renameSync(dest,join(backup,'previous'));
      if(next){
        ensure(!info(dest),'plugin conflict during replacement');
        renameSync(staged,dest);
        verify(dest,next);
      }
      atomic(pkg,before,after);
      afterManifest?.();
      atomic(state,oldState,newState);
      ensure(read(pkg)===after&&read(state)===newState,'profile changed during installation');
      unlinkSync(journal);
    }catch(error){
      try{recover(paths);}catch(recovery){throw Error(error.message+'; recovery stopped: '+recovery.message+'; backups: '+backup);}
      throw error;
    }
    return {changed:true,action,profile,sha:next,backup,previous:active,packageSha256:after===null?null:hash(after)};
  }finally{unlinkSync(lockfile);}
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    const [key,profile,mode,...extra]=process.argv.slice(2);
    ensure(key==='--profile'&&profile&&[undefined,'--rollback','--uninstall'].includes(mode)&&!extra.length,
      'Usage: node tools/install.mjs --profile <absolute profile directory> [--rollback|--uninstall]');
    const result=await install(profile,{action:mode?.slice(2)||'install'});
    console.log(stringify(result));
  }catch(e){console.error(e.message);process.exitCode=1;}
}
