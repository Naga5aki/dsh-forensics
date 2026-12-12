import { isIPv4 } from 'node:net'
// Match a small, unambiguous set of question types. No case names, addresses,
// question numbers or expected answers are embedded in these rules.
const clean=s=>String(s).normalize('NFKC').replace(/\s+/g,'').toLowerCase()
const typeHash=text=>/sha-?256/.test(text)&&/系统分区|系统盘分区|systempartition/.test(text)
function knownWindows(rows){
  return (rows||[]).filter(r=>r.system?.computerName&&r.system?.sha256&&!r.error)
}
export function chooseHashPartition(questions,systems){
  const hosts=knownWindows(systems)
  const selected=[]
  for(const q of questions||[]){
    const text=clean(q.text)
    if(!typeHash(text))continue
    const matches=hosts.filter(r=>text.includes(clean(r.system.computerName)))
    if(matches.length===1)selected.push(matches[0].partition)
  }
  return new Set(selected).size===1?selected[0]:0
}
function agreedWindows(host,output){
  const live=knownWindows(output.systems)
  return knownWindows(host.systems).flatMap(row=>{
    const peer=live.find(s=>s.partition===row.partition)
    if(peer?.system?.sha256!==row.system.sha256||peer.system.key!==row.system.key||
       peer.system.computerName!==row.system.computerName||peer.offsetBytes!==row.offsetBytes)return []
    return [{row,peer}]
  })
}
function sourceAddress(row,peer){
  const a=row.remoteDesktop,b=peer.remoteDesktop
  if(!a?.complete||!b?.complete||a.correlatedSources?.length!==1||b.correlatedSources?.length!==1||
      a.correlatedSources[0]!==b.correlatedSources[0]||a.channels?.length!==2||b.channels?.length!==2)return null
  const ip=a.correlatedSources[0]
  const logs=a.channels.map((c,i)=>{
    const n=b.channels[i]
    if(!n?.sha256||c.sha256!==n.sha256||n.error||c.error||n.truncated||c.truncated)return null
    return c.records.filter(r=>r.address===ip&&n.records.some(t=>t.address===ip&&t.recordId===r.recordId&&
      t.eventId===r.eventId&&t.field===r.field&&t.timeUtc===r.timeUtc))
  })
  if(!logs.every(Boolean))return null
  for(const first of logs[0].filter(r=>r.eventId===1149)){
    const second=logs[1].find(r=>[21,25].includes(r.eventId)&&Date.parse(r.timeUtc)-Date.parse(first.timeUtc)>=-2000&&Date.parse(r.timeUtc)-Date.parse(first.timeUtc)<=90000)
    if(second)return {ip,first,second}
  }
  return null
}
function activeLease(system,session){
  if(system.interfaceReadError||system.unboundedLease||system.staticAddressPresent)return null
  const times=[session.first,session.second].map(e=>Date.parse(e.timeUtc))
  const active=(system.interfaceLeases||[]).filter(l=>l.field==='DhcpIPAddress'&&
    isIPv4(l.address)&&Number.isSafeInteger(l.start)&&Number.isSafeInteger(l.end)&&
    times.every(t=>l.start*1000<=t&&t<l.end*1000))
  return active.length===1&&active[0].address!==session.ip?active[0]:null
}
export function findings(questions,output,host) {
  const records=[]
  const windows=agreedWindows(host,output)
  const probes=output.linuxBlkid||[]
  const common=field=>field&&String(field).replaceAll('-','').toLowerCase()
  const hash=output.digest
  const collect=(question,answer,basis,kind,other=answer)=>records.push({questionId:question.id,answer,basis,kind,guestQuote:answer,hostQuote:other})
  const hibernated=host.partitions.filter(p=>p.swap?.state==='Hibernate (S4)'&&output.layout.partitions.some(v=>v.index===p.index&&
    v.swap?.pageSha256===p.swap.pageSha256&&v.swap?.state===p.swap.state)&&probes.some(t=>t.index===p.index&&
    t.kernelReadOnly&&t.TYPE==='swsuspend'&&t.VERSION===p.swap.signature.toLowerCase()))
  const arrays=(host.arrays||[]).filter(a=>a.complete&&a.type&&output.layout.arrays.some(g=>g.complete&&a.arrayUUID===g.arrayUUID&&
    a.type===g.type&&a.chunkBytes===g.chunkBytes&&a.partitions.join(',')===g.partitions.join(','))&&
    a.partitions.every(idx=>probes.some(t=>t.index===idx&&t.kernelReadOnly&&t.TYPE==='linux_raid_member'&&common(t.UUID)===common(a.arrayUUID)&&
      common(t.UUID_SUB)===common(host.partitions.find(p=>p.index===idx)?.md?.memberUUID))))
  for(const q of questions||[]){
    const text=clean(q.text)
    if(typeHash(text)&&hash){
      const selected=windows.filter(w=>text.includes(clean(w.row.system.computerName)))
      const p=host.partitions.find(x=>x.index===hash.index)
      if(selected.length===1&&selected[0].row.partition===hash.index&&p?.offsetBytes===hash.offsetBytes&&
          p.lengthBytes===hash.lengthBytes&&/^[a-f0-9]{64}$/.test(hash.sha256)){
        const w=selected[0].row
        collect(q,hash.sha256,'SYSTEM 的 '+w.system.key+' 指向 '+w.system.computerName+'。来宾只读计算第 '+hash.index+' 分区完整 '+hash.lengthBytes+' 字节，起始偏移 '+hash.offsetBytes+'。需与独立分区摘要复核。','partition_sha256',w.system.computerName)
      }
    }else if(/(?:远程(?:桌面|控制)|rdp)/.test(text)&&/(?:ip|地址)/.test(text)&&!/次数|时间|端口|发起到/.test(text)){
      const matches=windows.filter(w=>windows.length===1||text.includes(clean(w.row.system.computerName)))
      if(matches.length!==1)continue
      const {row,peer}=matches[0],r=sourceAddress(row,peer)
      if(!r)continue
      const desc=row.system.computerName+' 的 RDP 事件 1149（记录 '+r.first.recordId+'，'+r.first.timeUtc+'）与本地会话事件 '+r.second.eventId+'（记录 '+r.second.recordId+'，'+r.second.timeUtc+'）来源均为 '+r.ip+'。'
      const source=/来源|源ip|发起端|客户端|控制方|主控端|从哪/.test(text)
      const target=/被控端|被控主机|本机ip|本地ip|受控端|被远程控制的(?:ip|地址)|被远程桌面连接的(?:ip|地址)/.test(text)
      if(source&&target||/目的|目标|连接到|远程控制了/.test(text))continue
      if(target){
        const lease=activeLease(row.system,r)
        if(!lease)continue
        if(peer.system.interfaceLeases){
          const guest=activeLease(peer.system,r)
          if(!guest||guest.address!==lease.address||guest.start!==lease.start||guest.end!==lease.end||guest.key!==lease.key)continue
        }
        records.push({questionId:q.id,answer:lease.address,kind:'rdp_target',guestQuote:r.ip,hostQuote:lease.address,
          basis:desc+'相同 SYSTEM 的 '+lease.key+' 中 DhcpIPAddress 为 '+lease.address+'，租期从 '+new Date(lease.start*1000).toISOString()+' 到 '+new Date(lease.end*1000).toISOString()+'。这是会话期间唯一匹配的本机租约，不能单独证明网络连接的目标地址。'})
      }else if(source)collect(q,r.ip,desc,'rdp_source')
    }else if(/linux/.test(text)&&/状态|电源|休眠|powerstate/.test(text)&&hibernated.length===1){
      const s=hibernated[0]
      collect(q,s.swap.state,'第 '+s.index+' 分区的交换区在字节偏移 '+s.swap.offsetBytes+' 含 '+s.swap.signature+'，来宾 blkid 独立识别为 swsuspend。该标记支持采集时存在休眠映像。','suspend')
    }else if(/(?:磁盘阵列|raid)/.test(text)&&/类型|级别|哪种|哪一|raidlevel/.test(text)&&arrays.length===1){
      const a=arrays[0]
      collect(q,a.type,'分区 '+a.partitions.join('、')+' 的 MD 超级块校验通过，阵列 UUID 一致且成员角色互补。来宾 blkid 核对了每个成员 UUID，条带块大小 '+a.chunkBytes+' 字节。','raid')
    }
  }
  return records
}