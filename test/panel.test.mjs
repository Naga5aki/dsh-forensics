import {test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {runInNewContext} from 'node:vm'
import {apply, makeStateRoute} from '../lib/index.js'
import {createRuntime} from '../lib/runtime.js'

function host() {
  const session = {id:'s1', header:{agentPreset:'forensics'}}
  const state = {preset:'forensics', workspace:tmpdir(), mounted:[], reads:0}
  const services = {
    connection:{
      requestRejection:() => state.denied,
      fetch:{register:route => state.mounted.push(route)}
    },
    sessions:{get(id) { state.reads++; return id === session.id ? session : undefined }},
    agentPresets:{presetForSession:() => state.preset},
    workingDirectory:{get(s) { assert.equal(s,session); return state.workspace }}
  }
  return {state,services,ctx:{get:key=>services[key]}}
}

const get = (route,params='sessionId=s1',method='GET') =>
  route.fetch(new Request('http://localhost/api/dsh-forensics/state?'+params,{method}))

test('the panel keeps its authenticated GET separate from the center POST, without scope overrides',async () => {
  const {ctx,state,services} = host()
  await apply(ctx)
  assert.equal(state.mounted.length,3)
  assert.equal(state.mounted[2].path,'/api/dsh-forensics/skills')
  assert.deepEqual(state.mounted[2].methods,['POST'])
  assert.equal(state.mounted[1].path,'/api/dsh-forensics/center')
  assert.deepEqual(state.mounted[1].methods,['POST'])
  const [route] = state.mounted
  assert.equal(route.path,'/api/dsh-forensics/state')
  assert.deepEqual(route.methods,['GET'])
  for (const denied of [401,403]) {
    state.denied = denied
    assert.equal((await get(route)).status,denied)
  }
  state.denied = undefined
  for (const params of ['','sessionId=','sessionId=s1&dir=a','sessionId=s1&sessionId=s2','sessionId=s1&workspace=a']) {
    assert.equal((await get(route,params)).status,400)
  }
  assert.equal((await get(route,undefined,'POST')).status,405)
  assert.equal(state.reads,0)
  assert.equal((await get(route,'sessionId=s2')).status,403)
  for (const value of ['other','forensics-old',null,undefined]) {
    state.preset = value
    assert.equal((await get(route)).status,403)
  }
  state.preset = 'forensics'
  delete services.connection.requestRejection
  assert.equal((await get(route)).status,403)
})

test('panel binds the trusted workspace, strips private fields, and never returns an old session after a switch',async () => {
  const {ctx,state} = host()
  const calls = []
  const runtime = {async panel(scope) {
    calls.push(scope)
    return {caseId:'abc',caseName:'练习',total:1,answered:0,verified:0,skillCount:129,caseDir:'private',
      rows:[{id:'Q1',text:'系统版本？',status:'pending',revision:'private',references:[{quote:'ok',artifactId:'a',other:'private'}]}],
      jobs:[{tool:'dfir_vm',jobId:'1',status:'running',at:'now',error:'private'}],
      evidence:[{id:'ev1',kind:'text',size:32,path:'private'}]}
  }}
  const route = makeStateRoute(ctx,runtime)
  state.preset = 'forensics-review'
  const r = await get(route)
  assert.equal(r.status,200)
  assert.match(r.headers.get('cache-control'),/no-store/)
  const body = await r.json()
  assert.equal(body.rows[0].references[0].quote,'ok')
  assert.doesNotMatch(JSON.stringify(body),/private/)
  assert.deepEqual(calls,[{sessionId:'s1',workspace:state.workspace}])
  runtime.panel = async () => { state.workspace = join(tmpdir(),'other'); return body }
  assert.equal((await get(route)).status,409)
  runtime.panel = async () => { throw Error('private') }
  const failure = await get(route)
  assert.equal(failure.ok,false)
  assert.doesNotMatch(await failure.text(),/private/)
})

test('a real local case appears only after opening it in the same session and directory',async t => {
  const root = await mkdtemp(join(tmpdir(),'DSH-panel-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  const runtime = createRuntime({dataDir:join(root,'cases')})
  const {ctx,state} = host()
  const route = makeStateRoute(ctx,runtime)
  const workspace = state.workspace = join(root,'workspace')
  await mkdir(workspace)
  await writeFile(join(workspace,'sample.txt'),'sample')
  assert.equal((await (await get(route)).json()).error,'no_case')
  await runtime.call('dfir_open',{caseName:'只读测试',evidence:[{path:'sample.txt'}],
    questions:[{id:'1',text:'内容？'}]},{workspace,sessionId:'s1'})
  const data = await (await get(route)).json()
  assert.equal(data.caseName,'只读测试')
  assert.equal(data.rows[0].status,'pending')
  assert.equal(data.evidence[0].sha256.length,64)
  assert.equal(data.skillCount,129)
  state.workspace = root
  assert.equal((await (await get(route)).json()).error,'no_case')
})

test('the DSH conversation tab follows live presets and discards late responses across sessions',async () => {
  let plugin,snapshot,subscriber,view,cleanup,disconnect,request,complete
  let writes = 0, renderStatic = false, injectedState, injectedTab
  const react = {
    createElement:(type,props,...children)=>({type,props,children}),
    useState:value=>[renderStatic && value?.busy ? injectedState : value==='rows' ? injectedTab : value,()=>{writes++}],
    useEffect:fn=>{if (!renderStatic) cleanup=fn()}
  }
  const code = await readFile(new URL('../lib/client.js',import.meta.url),'utf8')
  runInNewContext(code,{
    window:{__ModuleLoader__:{load({id,factory}) {
      assert.equal(id,'dsh-forensics')
      plugin = factory(name=>{assert.equal(name,'react');return react})
    }}},
    AbortController,setTimeout,clearTimeout,
    fetch:(url,options)=>new Promise(resolve=>{request={url,options};complete=resolve})
  })
  const choose = (current,preset,directory='A') => {
    snapshot = {current,byId:{[current]:{projectionValues:{agentPreset:preset,workingDirectory:directory}}}}
    subscriber?.()
  }
  choose('s0','general')
  plugin.apply({
    effect:f=>f(),
    locale:{register:()=>()=>{},bind:()=>key=>key},
    sessions:{list:{getSnapshot:()=>snapshot,subscribe(fn){subscriber=fn;return ()=>{subscriber=null}}}},
    slots:{
      inject(slot,fn){
        if (slot==='conversation.view') disconnect=fn()
        else assert.ok(['sidebar.panellist','main','plugins.bundle.config'].includes(slot))
      },
      register(options,render){assert.equal(options.id,'dsh-forensics');view=render;return ()=>{view=null}}
    }
  })
  assert.ok(!view)
  choose('活跃&1','forensics')
  const previous = view
  assert.equal(view({sessionId:'other'}),null)
  const el = view({sessionId:'活跃&1'})
  const loading = el.type(el.props)
  assert.match(JSON.stringify(loading),/正在读取案件/)
  assert.equal(request.url,'/api/dsh-forensics/state?sessionId='+encodeURIComponent('活跃&1'))
  assert.equal(request.options.cache,'no-store')
  choose('s2','forensics-review')
  assert.equal(previous({sessionId:'活跃&1'}),null)
  assert.equal(view({sessionId:'s2'}).props.preset,'forensics-review')
  cleanup()
  assert.equal(request.options.signal.aborted,true)
  complete(Response.json({error:'no_case'},{status:404}))
  await new Promise(resolve=>setImmediate(resolve))
  assert.equal(writes,1)
  const review = view({sessionId:'s2'})
  const renderState = state => {
    renderStatic = true
    injectedState = state
    return review.type(review.props)
  }
  assert.match(JSON.stringify(renderState({error:'no_case'})),/复核编号/)
  assert.match(JSON.stringify(renderState({error:'unavailable'})),/无法读取案件/)
  const data = {caseId:'abc',caseName:'测试题单',skillCount:129,total:1,verified:1,answered:1,
    rows:[{id:'42',text:'题目',status:'verified',answer:'答案',references:[{artifactId:'a',quote:'原文'}]}],
    evidence:[{id:'ev-1',kind:'text',size:2,sha256:'hash'}],
    jobs:[{tool:'dfir_search',jobId:'j1',status:'completed',at:'2026-01-02'}]}
  const card = renderState({data}).children[1]
  for (const [tab,pattern] of [['rows',/原文/],['evidence',/SHA-256/],['jobs',/dfir_search/]]) {
    injectedTab = tab
    const tree = JSON.stringify(card.type(card.props))
    assert.match(tree,pattern)
    assert.match(tree,/已核实 1 \/ 1/)
    assert.doesNotMatch(tree,/dangerouslySetInnerHTML/)
  }
  const beforeDirectoryChange = view
  choose('s2','forensics-review','B')
  assert.equal(beforeDirectoryChange({sessionId:'s2'}),null)
  choose('s2','forensics-old')
  assert.equal(view,null)
  choose('s3','forensics')
  disconnect()
  assert.equal(subscriber,null)
  assert.equal(view,null)
})

test('the sidebar center stays available, scopes case views and lists only concrete products and actions',async () => {
  const {definitions} = await import('../lib/definitions.js')
  const slots = new Map(), subscribers = new Set(), disposers = []
  let plugin, snapshot={}, writes=0, page='studio', query='', filter='', category='', unmount, inputs=[]
  const react = {
    createElement:(type,props,...children)=>({type,props,children}),
    useState:value=>[inputs.length ? inputs.shift() : value==='studio' ? page : value,()=>{writes++}],
    useEffect:fn=>{unmount=fn()}
  }
  const code = await readFile(new URL('../lib/client.js',import.meta.url),'utf8')
  const requests=[]
  runInNewContext(code,{fetch:async(url,opts)=>{
    assert.equal(url,'/api/dsh-forensics/center')
    requests.push(JSON.parse(opts.body))
    return Response.json({products})
  },window:{__ModuleLoader__:{load({factory}){plugin=factory(()=>react)}}}})
  const list = {getSnapshot:()=>snapshot,subscribe(fn){subscribers.add(fn);return ()=>subscribers.delete(fn)}}
  plugin.apply({
    effect:f=>f(), locale:{register:()=>()=>{},bind:()=>key=>key}, sessions:{list},
    slots:{
      inject(name,fn){disposers.push(fn())},
      register(options,render){slots.set(options.name,{options,render});return ()=>slots.delete(options.name)}
    }
  })
  const sidebar=slots.get('sidebar.panellist')
  assert.equal(sidebar.options.id,'dsh-forensics')
  assert.equal(sidebar.render({size:22}).type,'svg')
  const main=slots.get('main')
  assert.equal(main.options.key,sidebar.options.id)
  assert.equal(slots.get('plugins.bundle.config').options.key,sidebar.options.id)
  const center=main.render({})
  const render=()=>{
    unmount?.()
    const wrap=center.type(center.props).children.at(-1)
    return page==='tools'?wrap.children.at(-1):wrap.children.at(-2).children[0]
  }
  const choose=(id,preset,directory='A')=>{
    snapshot={current:id,byId:{[id]:{projectionValues:{agentPreset:preset,workingDirectory:directory}}}}
    for (const fn of subscribers) fn()
  }
  assert.equal(render().props.selected,null)
  choose('s1','forensics')
  assert.equal(writes,1)
  const panel=render()
  assert.equal(panel.props.selected.id,'s1')
  choose('s1','forensics','B')
  assert.notEqual(render().props.key,panel.props.key)
  choose('s2','forensics-review')
  assert.equal(render().props.selected.id,'s2')
  choose('s3','general')
  assert.equal(render().props.selected,null)
  assert.equal(slots.has('conversation.view'),false)
  page='tools'
  const directory=render()
  const closeCenter=unmount
  const products=[
    ['LovelySpark','pcap','packet_query','按协议查看数据包'],
    ['火眼取证分析','computer','ges.list','列出目录'],
    ['雷电手机分析','mobile','health','检查本机状态'],
    ['MYOS','mobile','query_device_info','设备信息'],
    ['LovelyCarve','linux-server','files list','查看文件'],
    ['LovelyMem','memory','processes','检查进程'],
    ['ExifTool','reverse','metadata','静态元数据'],
    ['7-Zip','auto','list','归档条目']
  ].map(([name,category,id,title])=>({id:name,name,categories:[category],description:name+' 本机工具',
    actions:[{id,title}],state:name==='LovelySpark'?'schema_verified':'unknown'}))
  function results() {
    inputs=[query,filter,category,products]
    return JSON.stringify(directory.type())
  }
  const all=results()
  assert.doesNotMatch(all,/dfir_|dfir-vm-solving|技能卡|技能与任务|案件与答题/)
  const manifest=JSON.parse(await readFile(new URL('../resources/skills.lock.json',import.meta.url),'utf8'))
  const skills=new Set(manifest.map(x=>x.id))
  const {categories}=await import('../lib/route.js')
  for(const [id,group] of Object.entries(categories)){
    for(const skill of group.skills){assert.ok(skills.has(skill));assert.ok(code.includes("'"+skill+"'"))}
    for(const name of group.tools)assert(definitions.some(d=>d.name===name))
    category=id
    const hit=results()
    for(const p of products){
      assert.ok(all.includes(p.name))
      assert.equal(hit.includes(p.name),p.categories.includes(id))
    }
  }
  category=''
  query='DEVICE_INFO'
  assert.match(results(),/MYOS/)
  assert.doesNotMatch(results(),/LovelyMem/)
  query='协议查看'
  assert.match(results(),/LovelySpark/)
  filter='check'
  assert.match(results(),/没有匹配的工具/)
  await new Promise(r=>setImmediate(r))
  assert.equal(requests[0].action,'catalog')
  assert.deepEqual(Object.keys(requests[0]),['action'])
  closeCenter()
  unmount()
  for (const dispose of disposers) dispose()
  assert.equal(subscribers.size,0)
  assert.equal(slots.size,0)
})

test('the studio, tools and Skills are separate and ambiguous retained sessions do not restore a result',async () => {
  let plugin, snapshot={}, touches=0
  const slots = new Map(), disposers = [], effects = []
  const react={
    createElement:(type,props,...children)=>({type,props:props||{},children}),
    useState:value=>[value,()=>{}],
    useEffect:fn=>effects.push(fn())
  }
  const code=await readFile(new URL('../lib/client.js',import.meta.url),'utf8')
  runInNewContext(code,{
    window:{__ModuleLoader__:{load({factory}){plugin=factory(()=>react)}}},
    fetch:()=>{touches++;throw Error('a guide must not submit anything')}
  })
  const list={getSnapshot:()=>snapshot,subscribe:()=>()=>{}}
  plugin.apply({
    sessions:{list},effect:f=>f(),locale:{register:()=>()=>{},bind:()=>key=>key},
    slots:{
      inject(name,fn){disposers.push(fn())},
      register(options,render){slots.set(options.name,render);return ()=>slots.delete(options.name)}
    }
  })
  const render=el=>el.type(el.props)
  const wrap=()=>render(slots.get('plugins.bundle.config')({})).children.at(-1)
  const center=()=>wrap().children.at(-2).children[0]
  const tabs=wrap().children.find(n=>n?.type==='nav')
  assert.deepEqual(tabs.children.flat().map(btn=>btn.children[0]),['自动做题','工具','Skills'])
  assert.doesNotMatch(code,/查看案卷|当前案卷|仿真说明|只读静态分析|复制完整做题指令/)
  const row=preset=>({projectionValues:{agentPreset:preset,workingDirectory:'work'},retainedBy:{mainView:1}})
  snapshot={byId:{first:row('forensics')}}
  assert.equal(center().props.selected?.id,'first')
  snapshot.byId.second=row('forensics-review')
  assert.equal(center().props.selected?.id,undefined)
  snapshot.current='second'
  assert.equal(center().props.selected?.id,'second')
  snapshot.byId.second=row('general')
  assert.equal(center().props.selected?.id,undefined)
  assert.equal(touches,0)
  for(const cleanup of effects.concat(disposers))cleanup?.()
  assert.equal(slots.size,0)
})

test('studio picks local files, posts one typed run, polls and never auto-prompts a model',async () => {
  const code=await readFile(new URL('../lib/client.js',import.meta.url),'utf8')
  const slots=new Map(),calls=[],timers=new Map(),stops=[]
  let plugin, state, index, released=0, prompts=0, tid=0, fail=false
  const react={
    createElement:(type,props,...children)=>({type,props:props||{},children}),
    useState:value=>{
      const store=state,i=index++
      if(!(i in store))store[i]=value
      return [store[i],v=>{store[i]=typeof v==='function'?v(store[i]):v}]
    },
    useEffect:(fn,deps)=>{
      const i=index++
      if(state[i]&&deps.every((v,n)=>state[i].deps[n]===v))return
      state[i]?.stop?.()
      state[i]={deps,stop:fn()}
      if(state[i].stop)stops.push(state[i].stop)
    }
  }
  const fakeRun={runId:'test-run',status:'running',message:'正在预检',events:[],warnings:[],totalSteps:7,completedSteps:1}
  runInNewContext(code,{
    window:{__ModuleLoader__:{load({factory}){plugin=factory(()=>react)}}},AbortController,
    crypto:{randomUUID:()=> 'ab6c2ca7-94dd-49f5-b723-6413cff337b9'},
    setTimeout:(fn,ms)=>{timers.set(++tid,{fn,ms});return tid},clearTimeout:id=>timers.delete(id),
    fetch:async(url,options)=>{
      assert.equal(url,'/api/dsh-forensics/center')
      assert.equal(options.credentials,'same-origin')
      assert.equal(options.headers['X-DSH-Forensics'],'1')
      const body=JSON.parse(options.body)
      calls.push(body)
      assert.equal(body.sessionId,'fresh')
      if(body.action==='pick')return Response.json({files:[{name:'disk.E01',path:'D:/sample/disk.E01',size:1024}]})
      if(body.action==='import')return Response.json({name:'题单.docx',questions:[{id:'Q04',text:'主机名？',action:'ignore'},{id:'Q05',text:'系统时区？'}]})
      if(body.action==='poll')return Response.json({run:{...fakeRun,status:'completed',caseId:'case-id',completedSteps:7,mode:'vm',sourceMatched:true,screenChecks:{matched:2,total:3},readers:[{tool:'dfir_vm',artifactId:'ar1',evidenceId:'ev1'}]}})
      assert.equal(body.action,'start')
      if(fail)return Response.json({message:'请选择正确检材。'},{status:400})
      return Response.json({run:fakeRun})
    }
  })
  const snapshot={byId:{}}
  const list={getSnapshot:()=>snapshot,subscribe:()=>()=>{}}
  const session={getSnapshot:()=>({openState:'open'}),prompt:()=>{prompts++;return {ok:true}}}
  const sessions={list,binding:()=>({session}),retain:()=>({ready:Promise.resolve(),release:()=>released++}),
    refreshProjections:()=>{},async create({agentPreset}){
      assert.equal(agentPreset,'forensics')
      snapshot.byId.fresh={projectionValues:{workingDirectory:'D:/sample',agentPreset}}
      return 'fresh'
    }}
  plugin.apply({sessions,effect:fn=>stops.push(fn()),locale:{register:()=>()=>{},bind:()=>k=>k},
    slots:{inject:(name,fn)=>fn(),register:(opts,fn)=>{slots.set(opts.name,fn);return ()=>slots.delete(opts.name)}}})
  const render=(node,store)=>{state=store;index=0;return node.type(node.props)}
  function flat(node){
    if(Array.isArray(node))return node.flatMap(flat)
    if(!node||typeof node!=='object')return []
    return [node,...flat(node.children)]
  }
  const center=render(slots.get('main')({}),[])
  const studio=flat(center).find(n=>n.type?.name==='Studio')
  const form=[],show=()=>render(studio,form)
  const find=(tree,label)=>flat(tree).find(n=>n.props['aria-label']===label)||flat(tree).find(n=>n.type==='button'&&n.children.flat().includes(label))
  const click=async label=>{
    const button=find(show(),label)
    assert.ok(button,label)
    assert.ok(!button.props.disabled,label)
    return button.props.onClick()
  }
  assert.equal(calls.length,0)
  assert.ok(find(show(),'开始做题').props.disabled)
  const grid=find(show(),'题型')
  assert.deepEqual(grid.children.flat().map(btn=>btn.children.flat().at(-1)),
    ['计算机','手机','服务器','内存','流量分析','程序逆向分析','综合取证'])
  assert.equal(find(show(),'综合取证').props['aria-pressed'],true)
  assert.equal(find(show(),'检材类型').props.value,'auto')
  await click('内存')
  find(show(),'来源系统').props.onChange({target:{value:'linux'}})
  await click('选择内存检材')
  await click('选择题单文件')
  const filterState=[]
  const picker=()=>render(flat(show()).find(n=>n.type?.name==='QuestionPicker'),filterState)
  find(picker(),'筛选题号或题干').props.onChange({target:{value:'主机名'}})
  find(picker(),'仅选匹配项').props.onClick()
  assert.match(JSON.stringify(show()),/已选 1 \/ 2 题/)
  find(picker(),'全选').props.onClick()
  assert.match(JSON.stringify(show()),/已选 2 \/ 2 题/)
  find(picker(),'仅选匹配项').props.onClick()
  fail=true
  await click('开始做题')
  assert.match(JSON.stringify(show()),/请选择正确检材/)
  assert.equal(calls.at(-1).platform,'linux')
  assert.equal(calls.at(-1).mode,'analyze')
  const routes=[['手机','mobile'],['服务器','linux-server'],['流量分析','pcap'],['程序逆向分析','reverse'],['综合取证','auto']]
  for(const [label,type] of routes){
    await click(label)
    await click(type==='auto'?'识别并做题':'开始做题')
    assert.equal(calls.at(-1).type,type)
    assert.equal(calls.at(-1).mode,'analyze')
  }
  const generic=find(show(),'检材类型')
  const available=generic.children.flat().map(item=>item.props.value)
  for(const key of ['database','media','document','mail','archive','timeline','registry','cloud','iot','drone','misc'])
    assert.ok(available.includes(key),key)
  generic.props.onChange({target:{value:'database'}})
  await click('开始做题')
  assert.equal(calls.at(-1).type,'database')
  await click('计算机')
  assert.equal(find(show(),'分析方式'),undefined)
  assert.equal(find(show(),'开始做题'),undefined)
  assert.match(JSON.stringify(show()),/火眼仿真/)
  await click('仿真并做题')
  assert.equal(calls.at(-1).mode,'vm')
  assert.equal(calls.at(-1).type,'computer')
  fail=false
  const submit=find(show(),'仿真并做题').props.onClick
  await Promise.all([submit(),submit()])
  const body=calls.at(-1)
  assert.equal(body.mode,'vm')
  assert.equal(body.type,'computer')
  assert.equal(body.platform,'auto')
  assert.deepEqual(body.questions,[{id:'Q04',text:'主机名？'}])
  assert.deepEqual(body.evidence,[{path:'D:/sample/disk.E01'}])
  assert.deepEqual(calls.map(c=>c.action),['pick','import',...Array(routes.length+4).fill('start')])
  const live=show(),liveState=[]
  const running=render(live,liveState)
  assert.match(JSON.stringify(running),/正在预检/)
  const timer=Array.from(timers.values()).find(t=>t.ms===1500)
  assert.equal(timers.size,1)
  render({...live,props:{...live.props,visible:false}},liveState)
  assert.equal(timers.size,0,'no hidden progress timer')
  render(live,liveState)
  const resumed=Array.from(timers.values()).find(t=>t.ms===0)
  await resumed.fn()
  const completed=render(live,liveState)
  assert.match(JSON.stringify(completed),/流程已结束/)
  assert.match(JSON.stringify(completed),/画面字段匹配 2 \/ 3/)
  assert.match(JSON.stringify(completed),/原件摘要一致/)
  assert.match(JSON.stringify(completed),/产物 ar1/)
  assert.equal(flat(completed).find(n=>n.type?.name==='Panel').props.sessionId,'fresh')
  assert.equal(prompts,0)
  for(const stop of stops)stop?.()
  assert.equal(released,1)
})

test('dsh-forensics keeps user skills separate, previews Markdown, preserves drafts and protects built-ins',async()=>{
  const code=await readFile(new URL('../lib/client.js',import.meta.url),'utf8')
  const slots=new Map(),calls=[],stops=[]
  let plugin,state,index,conflict=false
  const react={
    createElement:(type,props,...children)=>({type,props:props||{},children}),
    useState(value){
      const store=state,i=index++
      if(!(i in store))store[i]=value
      return [store[i],v=>{store[i]=typeof v==='function'?v(store[i]):v}]
    },
    useEffect(fn,deps){
      const i=index++
      if(state[i]&&deps.every((d,n)=>state[i].deps[n]===d))return
      state[i]?.stop?.()
      state[i]={deps,stop:fn()}
      if(state[i].stop)stops.push(state[i].stop)
    }
  }
  const base={id:'dfir-vm-solving',title:'虚拟机取证',category:'computer',source:'builtin',description:'本机证据复核',enabled:true}
  const skills=new Map([[base.id,{...base,body:'只读内置方法'}]])
  runInNewContext(code,{
    window:{__ModuleLoader__:{load({factory}){plugin=factory(()=>react)}}},TextEncoder,btoa,
    async fetch(url,options){
      assert.equal(url,'/api/dsh-forensics/skills')
      assert.equal(options.headers['X-DSH-Forensics'],'1')
      assert.equal(options.credentials,'same-origin')
      const {action,...args}=JSON.parse(options.body)
      calls.push({action,...args})
      if(action==='list')return Response.json({skills:[base]})
      if(action==='unpack')return Response.json({files:[{path:'demo/SKILL.md',text:raw.replace('time-check','time-zip')}],skipped:1})
      if(action==='read')return Response.json({skill:skills.get(args.id)})
      assert.notEqual(args.id,base.id)
      if(conflict===true||args.id===conflict)return Response.json({error:'revision'},{status:409})
      if(action==='delete'){skills.delete(args.id);return Response.json({deleted:args.id})}
      const prev=skills.get(args.id)
      if(prev)assert.equal(args.revision,prev.revision)
      const skill={...prev,...args,source:'user',revision:'v'+calls.length}
      skills.set(args.id,skill)
      return Response.json({skill})
    }
  })
  const list={getSnapshot:()=>({}),subscribe:()=>()=>{}}
  plugin.apply({sessions:{list},effect:fn=>stops.push(fn()),locale:{register:()=>()=>{},bind:()=>k=>k},
    slots:{inject:(name,fn)=>fn(),register:(opts,fn)=>{slots.set(opts.name,fn);return ()=>slots.delete(opts.name)}}})
  function flat(node){
    if(Array.isArray(node))return node.flatMap(flat)
    if(!node||typeof node!=='object')return []
    return [node,...flat(node.children)]
  }
  const render=(node,store)=>{state=store;index=0;return node.type(node.props)}
  const form=[],host=[]
  const center=()=>render(slots.get('main')({}),host)
  const page=()=>render(flat(center()).find(x=>x.type?.name==='SkillPage'),form)
  const find=(tree,label)=>flat(tree).find(n=>n.props['aria-label']===label||n.type==='button'&&n.children.flat().includes(label))
  const flush=()=>new Promise(r=>setImmediate(r))
  const click=async name=>{
    const el=find(page(),name)
    assert.ok(el,name);assert.ok(!el.props.disabled)
    await el.props.onClick()
    await flush()
  }
  assert.equal(calls.length,0)
  assert.match(JSON.stringify(center()),/dsh-forensics/)
  assert.doesNotMatch(code,/取证中心|工具与技能/)
  find(center(),'Skills').props.onClick()
  page();await flush()
  await click('dfir-vm-solving')
  assert.equal(find(page(),'删除'),undefined)
  assert.equal(find(page(),'编辑'),undefined)
  await click('另存为新技能')
  assert.equal(find(page(),'标识符').props.value,'')
  await click('取消编辑');await click('确认放弃修改')
  const raw='---\nname: time-check\ntitle: 时间检查\ndescription: >\n  校对时间\ncategory: pcap\ncommand: ignored\n---\n# 核对\n<em>正文</em>'
  find(page(),'导入 SKILL.md').props.onChange({target:{files:[{name:'SKILL.md',size:150,text:async()=>raw}]}})
  await flush()
  assert.equal(calls.length,2,'import waits for Save')
  assert.equal(find(page(),'标识符').props.value,'time-check')
  assert.equal(find(page(),'所属题型').props.value,'pcap')
  assert.equal(find(page(),'用途').props.value,'校对时间')
  await click('保存 Skill')
  assert.equal(calls.at(-1).command,undefined)
  assert.equal(calls.at(-1).body,'# 核对\n<em>正文</em>')
  assert.ok(!flat(page()).some(node=>node.type==='em'))
  await click('停用')
  assert.equal(skills.get('time-check').enabled,false)
  await click('启用')
  assert.equal(skills.get('time-check').enabled,true)
  await click('编辑')
  assert.ok(find(page(),'标识符').props.readOnly)
  find(page(),'Markdown 正文').props.onChange({target:{value:'更新后的草稿'}})
  conflict=true
  await click('保存 Skill')
  assert.equal(find(page(),'Markdown 正文').props.value,'更新后的草稿')
  assert.match(JSON.stringify(page()),/草稿/)
  conflict=false
  await click('保存 Skill')
  assert.equal(skills.get('time-check').body,'更新后的草稿')
  await click('删除');assert.ok(skills.has('time-check'))
  await click('确认删除');assert.ok(!skills.has('time-check'))
  const folder=find(page(),'导入文件夹')
  assert.equal(folder.props.webkitdirectory,'')
  const selectFolder=files=>folder.props.onChange({target:{files}})
  const mk=(path,text)=>({name:path.split('/').at(-1),webkitRelativePath:path,size:176,text:async()=>text})
  let readOther=0
  const before=calls.length
  selectFolder([mk('bundle/one/SKILL.md',raw),mk('bundle/two/SKILL.md',raw),
    mk('bundle/three/SKILL.md',raw.replace('time-check','dfir-vm-solving')),
    mk('bundle/broken/SKILL.md','---\ninvalid'),mk('bundle/empty/SKILL.md',''),
    {...mk('bundle/run.exe','never'),text:async()=>{readOther++}},
    {...mk('bundle/../SKILL.md','never'),text:async()=>{readOther++}}])
  await flush()
  assert.equal(calls.length,before)
  assert.equal(readOther,0)
  assert.match(JSON.stringify(page()),/忽略 2 个其他文件/)
  assert.ok(find(page(),'选择 bundle/two/SKILL.md').props.disabled)
  assert.ok(find(page(),'选择 bundle/three/SKILL.md').props.disabled)
  assert.ok(find(page(),'选择 bundle/broken/SKILL.md').props.disabled)
  assert.ok(!flat(page()).some(x=>x.type==='em'))
  find(page(),'bundle/two/SKILL.md 标识符').props.onChange({target:{value:'time-second'}})
  await click('全选可用项')
  assert.ok(find(page(),'确认导入并启用 2 项'))
  conflict='time-second'
  await click('确认导入并启用 2 项')
  assert.equal(skills.get('time-check').enabled,true)
  assert.equal(skills.has('time-second'),false)
  assert.ok(find(page(),'选择 bundle/two/SKILL.md'))
  assert.ok(!find(page(),'选择 bundle/one/SKILL.md'))
  conflict=false
  await click('确认导入并启用 1 项')
  assert.equal(skills.get('time-second').category,'pcap')
  assert.equal(skills.get('dfir-vm-solving').body,'只读内置方法')
  const chooseZip=()=>find(page(),'导入 ZIP').props.onChange({target:{files:[{
    name:'offline.zip',size:4,arrayBuffer:async()=>new Uint8Array([80,75,3,4]).buffer}]}})
  await chooseZip();await flush()
  assert.equal(calls.at(-1).action,'unpack')
  assert.equal(calls.at(-1).archive,'UEsDBA==')
  await click('取消导入')
  assert.equal(skills.has('time-zip'),false)
  await chooseZip();await flush()
  await click('确认导入并启用 1 项')
  assert.equal(skills.get('time-zip').description,'校对时间')
  assert.ok(!skills.get('time-zip').command)
  await click('新建 Skill')
  assert.equal(find(page(),'标识符').props.value,'')
  for(const stop of stops)stop?.()
})
