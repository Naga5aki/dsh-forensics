import {readFileSync} from 'node:fs'
import {operations,paths} from './analysis.js'
import {vendor} from './vendors.js'
import {vm} from './vm.js'
import {listSkills,loadSkill} from './skill-catalog.js'
import {definitions} from './definitions.js'
const {capabilities,sources}=JSON.parse(readFileSync(new URL('../resources/dependency-inventory.json',import.meta.url),'utf8'))
const tools=new Set(definitions.map(t=>t.name))
// Advertise concrete plugin calls separately from the location of an executable.
// An inherited index entry alone never grants an execution route.
const routes={
 ...Object.fromEntries(['eml','yara','binwalk','rabin2','rg','plist','evtx','python'].map(x=>[x,'dfir_tools '+x])),
 'sqlite-cli':'dfir_tools sqlite_cli','archive':'dfir_archive','vol':'dfir_memory','memory-analysis':'dfir_memory banners.Banners',
 'tshark':'dfir_pcap frames','capinfos':'dfir_pcap summary','ocr':'dfir_media ocr','ffmpeg':'dfir_media frame_hash',
 'thunder.cli':'dfir_mcp honglian.cli thunder.health','bootmagix.cli':'dfir_vm preflight',
 'vmware.control':'dfir_vm solve','vm.guest':'dfir_guest last_screen',
 'node':'DSH runtime','wsl':'dfir_tools file'
}
export async function discover(a={},settings={},signal){
 const probe=a.action==='probe'
 const executables=paths(settings)
 const backends=(await vendor(probe?'status':'list',{}, {settings,signal})).backends
 const virtual=probe?await vm('preflight',{}, {settings,signal}):null
 const states=Object.fromEntries(backends.map(b=>[b.id,b.state||'adapter']))
 states['bootmagix.cli']=virtual?.cli?'located':virtual?'missing':'adapter'
 states['vmware.control']=virtual?.vmrun?'located':virtual?'missing':'adapter'
 states['vm.guest']='requires_bound_vm'
 states['thunder.cli']=backends.find(b=>b.id==='honglian.cli')?.thunderState??
   (executables.thunder.state==='located'?'located':'missing')
 const all=Object.entries(capabilities).map(([id,info])=>({
   id,required:!!info.releaseRequired,state:states[id]||executables[id]?.state||(tools.has(id)?'registered':routes[id]?'adapter':'catalog_only'),
   ...(routes[id]||backends.some(b=>b.id===id)?{entry:routes[id]||'dfir_mcp '+id}:{})
 }))
 const q=String(a.query||'').trim().toLowerCase()
 const found=all.filter(row=>!q||[row.id,...capabilities[row.id].aliases||[]].some(k=>k.toLowerCase().includes(q)))
 const start=a.offset??0,count=a.limit??20
 if(!Number.isInteger(start)||start<0||!Number.isInteger(count)||count<1||count>100)throw Error('offset 非负，limit 1–100')
 return {executables,operations,backends,virtual,skills:listSkills().length,inventory:{total:all.length,matched:found.length,
   page:found.slice(start,start+count),nextOffset:start+count<found.length?start+count:null,
   note:'目录索引只记来源。located 仅定位程序，协议可用和样本验证分别记录。'}}
}
export function checkResources(){
 const skills=listSkills()
 for(const s of skills)loadSkill(s.id)
 return {skills:skills.length,auto:skills.filter(s=>s.autoDiscover).length,verifiedHashes:skills.length,
   tools:tools.size,inventorySources:Object.fromEntries(Object.entries(sources).map(([k,v])=>[k,v.length]))}
}
