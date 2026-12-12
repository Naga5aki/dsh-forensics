import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { listSkills, loadSkill, searchSkills, searchKb, registerSkillProvider } from '../lib/skill-catalog.js'

test('offline entries resolve by ID and original namespace without path access', () => {
  const all = listSkills()
  assert.equal(new Set(all.map(x => x.id)).size, 129)
  assert(all.every(x=>x.title && !('sourcePath' in x) && !('sourceHash' in x)))
  for (const skill of all) {
    const file = readFileSync(new URL('../' + skill.path, import.meta.url))
    assert.equal(createHash('sha256').update(file).digest('hex'), skill.sha256)
    assert.equal(loadSkill(skill.id), loadSkill(skill.namespace + ':' + skill.id))
    assert.ok(loadSkill(skill.id).length > 95, skill.id)
    assert.doesNotMatch(loadSkill(skill.id),/[a-z]:[\\/]/i)
  }
  for (const key of ['../../secrets', '__proto__', 'constructor', 'dfir:../', 'unknown:dfir-case-intake']) {
    assert.throws(() => loadSkill(key), /unknown skill/i)
  }
})

test('routing distinguishes simulation, device result review, packet and memory inputs', () => {
  for (const [term,id] of [
    ['BootMagix 火眼仿真', 'dfir-vm-simulation'],
    ['VMware 来宾截图', 'dfir-vm-solving'],
    ['超级取证大师 MYOS', 'dfir-parsed-result-review'],
    ['LovelySpark 离线 PCAP', 'dfir-pcap-tshark'],
    ['LovelyMem 内存镜像', 'dfir-memory-volatility3'],
  ]) assert.ok(searchSkills(term,3).some(x => x.id === id), term)
  assert.deepEqual(searchSkills('zz_unseen_nohit'), [])
  assert.ok(searchKb('SQLite WAL').items.some(x => x.file.includes('database') || x.file.includes('parsed-result')))
  assert.ok(searchKb('SQLite WAL').items.every(x => !x.source.startsWith('http')))
})

test('provider resolves by registered name, ignores supplied file URL and has a release handle', async () => {
  let provider
  const release = registerSkillProvider({skills: {registerProvider: get => {
    provider = get()
    return () => {provider = undefined}
  }}})
  const candidates = await provider.list()
  assert.ok(candidates.some(x => x.name === 'dfir-case-intake'))
  const entry = candidates.find(x => x.name === 'dfir-vm-solving')
  assert.equal((await provider.get({...entry, locator:new URL('file:///outside.txt')})).content, loadSkill(entry.name))
  assert.ok(!candidates.some(x => x.name === 'edr-bypass-re'))
  release()
  assert.equal(provider, undefined)
})

test('all external declarations retain provenance without inheriting old activation state', () => {
  const json = path => JSON.parse(readFileSync(new URL('../' + path, import.meta.url)))
  const inventory = json('resources/dependency-inventory.json')
  assert.deepEqual(Object.values(inventory.sources).map(x => x.length), [56,26,42,34])
  for (const [source, rows] of Object.entries(inventory.sources)) for (const item of rows) {
    assert.ok(inventory.capabilities[item.id].sources.includes(source))
    assert.ok(!('present' in item || 'command' in item || 'path' in item))
  }
  for (const skill of listSkills()) for (const id of [...skill.requiredCapabilities, ...skill.optionalCapabilities]) {
    assert.ok(inventory.capabilities[id], id)
  }
  assert.equal(json('kb/index.json').chunks.length,79)
  assert.ok(json('kb/index.json').chunks.every(x => x.source === 'offline-method' && x.file.startsWith('resources/skills/')))
})

test('inventory distinguishes fixed offline routes, health checks and catalog entries', async()=>{
  const {discover}=await import('../lib/capabilities.js')
  const all=(await Promise.all([0,100].map(offset=>discover({action:'list',offset,limit:100})))).flatMap(t=>t.inventory.page)
  assert.equal(all.length,146)
  const row=id=>all.find(x=>x.id===id)
  assert.equal(row('sqlite-cli').entry,'dfir_tools sqlite_cli')
  assert.equal(row('rabin2').state,'adapter')
  assert.equal(row('hashcat').state,'catalog_only')
  assert.equal(row('hashcat').entry,undefined)
  assert.equal(row('vm.guest').entry,'dfir_guest last_screen')
  assert.equal(all.filter(x=>x.required).length,8)
})
