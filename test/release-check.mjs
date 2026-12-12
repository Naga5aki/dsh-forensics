// Offline preflight for a source checkout. Reject unexpected files instead of
// packaging the working directory. No install, network or product invocation.
import assert from 'node:assert/strict'
import {readdirSync,readFileSync,lstatSync,realpathSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import {join,relative,dirname} from 'node:path'
import {createHash} from 'node:crypto'
import {definitions} from '../lib/definitions.js'
import {listSkills,loadSkill} from '../lib/skill-catalog.js'
import {categories} from '../lib/route.js'
import {products} from '../lib/products.js'

const root=realpathSync(fileURLToPath(new URL('../',import.meta.url)))
const get=path=>readFileSync(join(root,path),'utf8')
const json=path=>JSON.parse(get(path))
const hash=data=>createHash('sha256').update(data).digest('hex')
const pkg=json('package.json')
assert.equal(pkg.name,'dsh-forensics')
assert.match(pkg.version,/^\d+\.\d+\.\d+(?:-[\w.-]+)?$/)
assert.equal(pkg.license,'MIT')
assert(!pkg.private&&pkg.engines.dsh&&pkg.engines.node)
assert(pkg.keywords.includes('dsh-plugin'))
assert.equal(pkg.repository.url,'git+'+pkg.homepage.split('#')[0]+'.git')
assert.equal(pkg.dsh.bundle.patch,'./cordis.patch.yml')
assert.equal(pkg.dsh.client.platform,'web')
assert.equal(pkg.main,pkg.exports['.'])
assert(!pkg.dependencies&&!pkg.bundledDependencies)
for(const hook of ['preinstall','install','postinstall','prepare','prepack','postpack','prepublishOnly'])assert(!(hook in pkg.scripts))
const patch=json('cordis.patch.yml')[0].insert
assert.equal(patch[0].name,pkg.name)
assert.deepEqual(patch.slice(1).map(x=>x.config.id),['forensics','forensics-review'])
assert(patch.slice(1).every(x=>x.config.name.startsWith(pkg.name)))
assert.equal(definitions.length,32)
const cards=listSkills(),ids=new Set(cards.map(x=>x.id)),tools=new Set(definitions.map(x=>x.name))
assert.equal(ids.size,129)
assert.equal(cards.length,ids.size)
const auto=cards.filter(c=>c.autoDiscover)
assert.equal(auto.length,79)
for(const c of cards){
  assert(loadSkill(c.id).length>90)
  assert(!('sourcePath' in c||'sourceHash' in c))
}
const kb=json('kb/index.json')
assert.deepEqual(kb.chunks.map(c=>c.id).sort(),auto.map(c=>c.id).sort())
for(const c of kb.chunks)assert(c.source==='offline-method'&&loadSkill(c.id).includes(c.text))
assert.equal(Object.keys(categories).length,7)
for(const category of Object.values(categories)){
  for(const id of category.skills)assert(ids.has(id),id)
  for(const id of category.tools)assert(tools.has(id),id)
}
const idsByCategory=new Set()
const total=new Map()
assert.equal(new Set(products.map(p=>p.id)).size,products.length)
for(const p of products){
  assert(p.name&&p.description&&p.categories.length&&p.actions.length)
  assert(!/dfir_|SKILL\.md|"(?:path|skills)":/.test(JSON.stringify(p)),p.id)
  assert.equal(new Set(p.actions.map(a=>a.id)).size,p.actions.length)
  for(const a of p.actions)assert(a.id&&a.title)
  for(const c of p.categories){assert(Object.hasOwn(categories,c));idsByCategory.add(c)}
  const backend=p.backend||p.id
  total.set(backend,(total.get(backend)||0)+p.actions.length)
}
assert.equal(idsByCategory.size,Object.keys(categories).length)
const vendorCount=['myos.mcp','honglian.cli','lovelymem.mcp','lovelyspark.mcp','lovelycarve.cli'].reduce((n,id)=>n+total.get(id),0)
assert.equal(vendorCount,65)
const images=json('screenshots.json')
assert(images.length>=1&&images.length<=8&&new Set(images).size===images.length)
const approved=new Set(['package.json','README.md','LICENSE','THIRD_PARTY_NOTICES.md','SECURITY.md',
  'CONTRIBUTING.md','cordis.patch.yml','.gitattributes','.gitignore','screenshots.json',
  'kb/index.json','resources/skills.lock.json','resources/dependency-inventory.json',
  'resources/skill-routing.json',...cards.map(x=>x.path)])
const allowed=/^(?:lib\/(?:[a-z0-9_-]+\/)*[\w-]+\.(?:js|py|ps1)|tools\/[\w-]+\.(?:mjs|py)|test\/[\w.-]+\.mjs|docs\/[\w-]+\.md|resources\/licenses\/[\w.-]+\.txt)$/
const restricted=[
  /\b[A-Z]:[\\/]+Users[\\/]+[^\\/<> ]+[\\/]/i,/\/(?:home|Users)\/[a-z0-9_-]+\/(?:Desktop|Downloads|Documents)\//i,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,/\b(?:sk-[a-z0-9_-]{36,}|gh[pousr]_[a-zA-Z0-9]{24,}|github_pat_[\w]{27,})\b/i,
  /https?:\/\/[^\s\/]{1,80}:[^\s\/]{3,80}@/,/\?token=[a-z0-9_.%-]{12,}/i
]
const files=[]
function inspect(dir){
  for(const entry of readdirSync(dir,{withFileTypes:true})){
    if(dir===root&&['.git','node_modules'].includes(entry.name))continue
    const file=join(dir,entry.name)
    const path=relative(root,file).replaceAll('\\','/')
    const st=lstatSync(file)
    assert(!st.isSymbolicLink()&&realpathSync(file)===file,'unexpected link '+path)
    if(st.isDirectory()){inspect(file);continue}
    assert(st.isFile()&&st.nlink===1&&st.size<=2*1024*1024,'unexpected file '+path)
    const bytes=readFileSync(file)
    if(images.includes(path)){
      assert(/^docs\/preview-[a-z]+\.png$/.test(path))
      assert.equal(bytes.subarray(0,8).toString('hex'),'89504e470d0a1a0a')
      let pos=8,chunk=''
      while(pos<bytes.length){
        chunk=bytes.toString('ascii',pos+4,pos+8)
        assert(['IHDR','IDAT','IEND','sRGB','pHYs','PLTE','gAMA','tRNS'].includes(chunk),'image metadata '+path)
        pos+=12+bytes.readUInt32BE(pos)
      }
      assert.equal(chunk,'IEND')
      assert.equal(pos,bytes.length)
    }else{
      assert(approved.has(path)||allowed.test(path),'unexpected source '+path)
      const text=new TextDecoder('utf8',{fatal:true}).decode(bytes)
      assert(!text.includes('\0')&&!restricted.some(re=>re.test(text)),'check private content of '+path)
      if(path.endsWith('.md')&&!path.startsWith('resources/')){
        for(const [,url] of text.matchAll(/\]\(([^() ]+)\)/g)){
          if(!/^(?:https?:\/\/|#)/.test(url))assert(lstatSync(join(dirname(file),url.split('#')[0])).isFile(),url)
        }
      }
    }
    files.push([path,hash(bytes)])
  }
}
inspect(root)
const paths=new Set(files.map(([p])=>p))
for(const file of [...images,...approved,...Object.values(pkg.exports).map(x=>x.slice(2))])assert(paths.has(file),file)
assert(get('LICENSE').includes('MIT License')&&get('THIRD_PARTY_NOTICES.md').includes('dsh-forensics-pro'))
for(const item of pkg.files)assert(paths.has(item)||files.some(([p])=>p.startsWith(item+'/')),item)
const deliver=files.filter(([path])=>pkg.files.includes(path.split('/')[0])||path==='package.json')
assert(deliver.every(([p])=>!p.startsWith('test/')&&!p.endsWith('.png')))
const report={name:pkg.name,version:pkg.version,profiles:Object.keys(categories).length,
  tools:tools.size,builtins:ids.size,auto:auto.length,products:products.length,vendorOperations:vendorCount,sourceFiles:files.length,packageFiles:deliver.length,
  sourceSha256:hash(JSON.stringify(files.sort())),packageSha256:hash(JSON.stringify(deliver.sort()))}
if(process.argv.includes('--manifest'))Object.assign(report,{source:files,distribution:deliver})
console.log(JSON.stringify(report,null,2))