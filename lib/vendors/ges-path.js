import {win32} from 'node:path'

function check(value,message='GoldenEyes virtual path or partition mismatch'){
  if(!value)throw new Error(message)
}
const component=s=>typeof s==='string'&&s.length>0&&s.length<=255&&s===s.trim()&&s.normalize('NFKC')===s&&
  !/[\x00-\x1f\x7f\\/%:<>?*"|\u202a-\u202e\u2066-\u2069\u2215\u2044]|\.$/.test(s)&&
  !/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(s)
// GES exposes these paths within its own evidence namespace. Never translate
// them into host paths or allow one material to fall back to a case-wide query.
export function selectGesPath({cid,eid,file,partitions},path,read=false){
  check(typeof path==='string'&&path.length<=1200&&/^[1-9]\d*$/.test(String(eid)))
  const prefix='/evidence_mounts/eid-'+eid+'/'
  const name=win32.basename(file)
  check(component(name)&&path.startsWith(prefix)&&path.endsWith('/')!==read)
  const items=path.slice(prefix.length).split('/')
  if(!read)items.pop()
  check(items.every(component)&&items.length<=36&&(!items.length||items[0]===name))
  check(String(partitions?.cid)===String(cid)&&String(partitions.eid)===String(eid)&&Array.isArray(partitions.partitions))
  const result={cid,eid,path}
  if(items.length<2){check(!read);return result}
  const match=partitions.partitions.filter(p=>p.path===items.slice(0,2).join('/'))
  check(match.length===1&&match[0].name===items[1])
  const part=match[0]
  check(part.have_file_system===true&&part.state==='normal'&&part.part_id!=null&&
    /^(?:ntfs|fat(?:12|16|32)?|exfat|ext[234]|xfs|btrfs|hfs\+?|apfs)$/i.test(part.type))
  if(read){
    check(items.length>=3&&/\.(?:txt|ini|log|csv|xml|json|md|inf|lst)$/i.test(items.at(-1)),'Select a text file in this partition')
    check(!items.slice(2).some(x=>/(?:^(?:\.ssh|\.aws|\.git|\.env|\.codex|\.dsh|sam|security|credentials|secrets)(?:$|\.)|password|passwd|keychain|private.key|token|口令|密码|私钥|助记词)/i.test(x)),'Protected file')
  }
  return {...result,partition:String(part.part_id)}
}
export function validateGesPage(scope,list,offset,limit){
  check(Array.isArray(list?.entries)&&list.returned===list.entries.length&&list.offset===offset&&
    list.limit===limit&&list.returned<=limit&&Number.isSafeInteger(list.total)&&list.total>=list.returned,
    'GoldenEyes returned an invalid page')
  const names=new Set()
  for(const row of list.entries){
    check(typeof row.path==='string'&&row.path.startsWith(scope.path)&&typeof row.is_dir==='boolean')
    const suffix=row.path.slice(scope.path.length)
    const name=row.is_dir?suffix.slice(0,-1):suffix
    check(row.is_dir===suffix.endsWith('/')&&name&&!/[\\/\x00-\x1f]/.test(name)&&!['.','..'].includes(name)&&!names.has(name))
    names.add(name)
  }
  return {...list,...scope}
}

export async function readGesMaterial(execute,context,tool,{path,offset=0,limit}){
  const {cid,eid,file}=context
  const read=tool==='ges.read'
  limit??=read?20:50
  check(Number.isSafeInteger(offset)&&offset>=0&&Number.isSafeInteger(limit)&&limit>=1&&limit<=200)
  const partitions=JSON.parse(await execute('evidence','partitions','--eid',String(eid),'--json'))
  const scope=selectGesPath({cid,eid,file,partitions},path,read)
  const list=async (s,n,count)=>validateGesPage(s,JSON.parse(await execute('ls',s.path,'--offset',String(n),'--limit',String(count),'--json')),n,count)
  if(!read)return list(scope,offset,limit)
  const dir={...scope,path:path.slice(0,path.lastIndexOf('/')+1)}
  let row,next=0
  for(let i=0;i<12;i++){
    const page=await list(dir,next,200)
    row=page.entries.find(x=>x.path===path)
    if(row||page.next_offset==null)break
    check(Number.isSafeInteger(page.next_offset)&&page.next_offset>next)
    next=page.next_offset
  }
  check(row&&!row.is_dir&&!row.is_link&&!row.is_symlink&&!row.link_target&&!row.reparse_point&&
        Number.isSafeInteger(row.size)&&row.size>=0,'Select a listed regular GES text file')
  const rendered=await execute('read',path,'--offset',String(offset),'--limit',String(limit))
  // ges read is line oriented and can append a CLI pagination message. Preserve
  // the distinction between quoted lines and the renderer's continuation hint.
  const match=rendered.match(/[\r\n]+\.\.\. \((\d+) lines total, showing (\d+)-(\d+)\. Use offset[= ](\d+) to (?:read more|continue\.?)\)$/)
  if(match)check(Number(match[2])===offset+1&&Number(match[3])<=offset+limit&&Number(match[4])===Number(match[3])&&Number(match[1])>=Number(match[3]))
  const text=match?rendered.slice(0,match.index):rendered
  return {...scope,offset,limit,size:row.size,text,mode:'ges-line-preview',byteExact:false,
    ...(match?{reportedLines:Number(match[1]),nextOffset:Number(match[3])<Number(match[1])?Number(match[3]):null}:{})}
}
