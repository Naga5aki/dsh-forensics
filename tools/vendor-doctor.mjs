import {dataRoot,readJson} from '../lib/boundary.js'
import { vendor, closeVendors } from '../lib/vendors.js';
import { mkdtemp, mkdir, rm, writeFile, readFile, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const local=await readJson(join(dataRoot,'settings.json'),{})
const settings={vendors:{paths:local.vendors?.paths||{}}}

function pcap() {
  const global=Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000','hex');
  const packet=(source, tcp=false)=>{
    const eth=Buffer.from('0200000000010200000000020800','hex');
    const body=Buffer.from('DSH_FIXTURE_'+source,'ascii');
    const transport=Buffer.from(tcp?'d001000100000001000000015018f00000000000':'d001d00200080000','hex');
    if(!tcp)transport.writeUInt16BE(body.length+8,4);
    const ip=Buffer.from('4500001c0001000040110000c0000200c6336407','hex');
    ip[15]=source;
    ip[9]=tcp?6:17;
    ip.writeUInt16BE(body.length+transport.length+20,2);
    let sum=0;
    for(let i=0;i<20;i+=2)sum+=ip.readUInt16BE(i);
    while(sum>0xffff)sum=(sum>>>16)+(sum&0xffff);
    ip.writeUInt16BE(0xffff-sum,10);
    const frame=Buffer.concat([eth,ip,transport,body]);
    const record=Buffer.alloc(16);
    record.writeUInt32LE(1700000000+source);
    record.writeUInt32LE(frame.length,8);
    record.writeUInt32LE(frame.length,12);
    return Buffer.concat([record,frame]);
  };
  return Buffer.concat([global,packet(3),packet(4),packet(5,true)]);
}

async function verifySpark(){
  const root=await realpath(await mkdtemp(join(tmpdir(),'dsh-synthetic-pcap-')));
  const file=join(root,'synthetic.pcap');
  const ctx={settings,caseId:randomUUID(),workRoot:join(root,'work'),evidencePaths:[file]};
  const backend='lovelyspark.mcp';
  const sample=pcap(), ips=['192.0.2.3','192.0.2.4','192.0.2.5'];
  const result={backend,ok:false,completed:[],sourceUnchanged:false};
  await mkdir(ctx.workRoot);
  await writeFile(file,sample);
  try{
    const tshark=join(process.env.ProgramFiles||'C:/Program Files','Wireshark/tshark.exe');
    const {stdout}=await promisify(execFile)(tshark,['-n','-r',file,'-T','fields','-e','ip.src','-e','ip.proto'],{windowsHide:true});
    const lines=stdout.trim().split(/\r?\n/);
    if(!ips.every((ip,i)=>lines[i]===ip+'\t'+(i===2?'6':'17')))throw new Error('tshark failed the synthetic capture check');
    result.completed.push('tshark');
    for(const tool of ['packet_query','stream_query','tshark_protocol_hierarchy']){
      const reply=await vendor('call',{backend,tool,arguments:{evidenceIndex:0}},ctx);
      const data=JSON.stringify(reply.result.data);
      if(!reply.result.ok||!data)throw new Error(tool+' produced no data');
      if(tool==='packet_query'&&!ips.every(ip=>data.includes(ip)))throw new Error('LovelySpark packet addresses differ from tshark');
      if(tool==='stream_query'&&!/(192\.0\.2\.5|DSH_FIXTURE_5)/.test(data))throw new Error('LovelySpark stream did not contain the TCP marker');
      if(tool==='tshark_protocol_hierarchy'&&(!/udp/i.test(data)||!/tcp/i.test(data)))throw new Error('LovelySpark protocol hierarchy differs from tshark');
      result.completed.push(tool);
    }
    result.ok=true;
  }catch(e){result.error=e.message}
  finally{
    result.sourceUnchanged=(await readFile(file)).equals(sample);
    result.ok=result.ok&&result.sourceUnchanged;
    await vendor('close',{backend},ctx);
    await rm(file,{force:true});
    // The server may hold the generated WAL open. Keep its private analysis
    // directory intact in that case instead of partially deleting it.
    result.syntheticCache=root;
  }
  return result;
}


async function checks() {
  const {DatabaseSync}=await import('node:sqlite');
  const root=await realpath(await mkdtemp(join(tmpdir(),'dsh-vendor-test-')));
  const marker='DSH_'+randomUUID(), file=join(root,'evidence','sample.txt'), dbPath=join(root,'fixture.db');
  const ctx={settings,caseId:'probe',workRoot:join(root,'work'),evidencePaths:[join(root,'evidence'),dbPath]};
  const digest=async path=>createHash('sha256').update(await readFile(path)).digest('hex');
  const rows=[];
  try{
    await mkdir(ctx.workRoot);
    await mkdir(ctx.evidencePaths[0]);
    await writeFile(file,marker);
    const db=new DatabaseSync(dbPath);
    try{
      db.exec('CREATE TABLE records (note TEXT)');
      db.prepare('INSERT INTO records VALUES (?)').run(marker);
    }finally{db.close()}
    for(const [backend,input,steps] of [
      ['honglian.cli',dbPath,[['sqlite.rows',{evidenceIndex:1,table:'records',pageSize:2},marker]]],
      ['lovelycarve.cli',file,[['images open',{evidenceIndex:0}],['tasks wait',{}],
          ['files list',{path:'/evidence'},'sample.txt'],['files text get',{path:'/evidence/sample.txt'},marker],
          ['files export',{path:'/evidence/sample.txt'},await digest(file)]]]
    ]) {
      const before=await digest(input);
      const report={backend,ok:false,completed:[]};
      try{
        for(const [tool,args,expected] of steps) {
          const {result}=await vendor('call',{backend,tool,arguments:args},ctx);
          if(expected&&!JSON.stringify(result).includes(expected))throw new Error(tool+' produced an unexpected result');
          report.completed.push(tool);
        }
        await vendor('close',{backend},ctx);
        report.ok=true;
      }catch(e){report.error=e.message}
      report.sourceUnchanged=before===await digest(input);
      report.ok=report.ok&&report.sourceUnchanged;
      rows.push(report);
    }
  }finally{
    await closeVendors();
    await rm(root,{recursive:true,force:true,maxRetries:5});
  }
  return rows;
}
const output=await vendor('status',{},{settings});
if(process.argv.includes('--synthetic')){
  output.synthetic=await checks();
  if(!output.synthetic.every(item=>item.ok))process.exitCode=1;
}
if(process.argv.includes('--synthetic-pcap')){
  output.sparkSample=await verifySpark();
  if(!output.sparkSample.ok)process.exitCode=1;
}
console.log(JSON.stringify(output,null,2));
