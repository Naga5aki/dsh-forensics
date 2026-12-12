// Adapted from dsh-forensics-pro 0.15.0 (MIT). See THIRD_PARTY_NOTICES.md.
// Advisory classification is separate from the verified VM launch policy.
export const categories = {
  computer: {label:'计算机', skills:['dfir-vm-solving','dfir-vm-simulation','dfir-emulation-boot','dfir-image-intake','dfir-windows-host'], tools:['dfir_vm','dfir_guest','dfir_job','dfir_mount','dfir_mcp','dfir_tools','dfir_timeline']},
  mobile: {label:'手机', skills:['dfir-mobile','dfir-app-analysis','dfir-database-app','dfir-parsed-result-review'], tools:['dfir_app','dfir_mcp','dfir_sqlite','dfir_archive','dfir_search']},
  'linux-server': {label:'服务器', skills:['dfir-linux-server','dfir-wsl-mount','dfir-timeline'], tools:['dfir_mount','dfir_tools','dfir_search','dfir_source','dfir_timeline','dfir_mcp']},
  memory: {label:'内存', skills:['dfir-memory-volatility3','dfir-parsed-result-review','dfir-timeline'], tools:['dfir_memory','dfir_mcp','dfir_search','dfir_timeline']},
  pcap: {label:'流量分析', skills:['dfir-pcap-tshark','ctf-trace-analysis','competition-pcap-protocol'], tools:['dfir_pcap','dfir_tools','dfir_search','dfir_mcp','dfir_timeline']},
  reverse: {label:'程序逆向分析', skills:['ctf-static-analysis','thunder-app-static-analysis','dfir-app-analysis'], tools:['dfir_tools','dfir_app','dfir_source','dfir_search']},
  auto: {label:'综合取证', skills:['dfir-triage','dfir-question-answering','dfir-database-app','dfir-encryption-stego','dfir-timeline','dfir-report'], tools:['dfir_triage','dfir_archive','dfir_media','dfir_sqlite','dfir_tools','dfir_timeline','dfir_mcp','dfir_search']}
}
const roles = {
  computer:['computer','windows','win-host','vm','emulation','pc'],
  mobile:['mobile','phone','mobile-app','app'],
  'linux-server':['linux-server','linux','server','logs'],
  memory:['memory'],pcap:['pcap','network'],reverse:['reverse']
}
export function categoryOf(input) {
  const type=input.type||input.caseType||'auto'
  const ev=input.evidence||[]
  const text=[input.caseName,...(input.questions||[]).map(q=>q.text)].join('\n')
  const image=ev.some(e=>e.kind==='disk'||/\.(?:e01|ex01|dd|img|001|vhdx?|vmdk|qcow2)$/i.test(e.path))
  const named=/计算机取证|计算机镜像|电脑取证|电脑镜像|火眼仿真|BootMagix/i.test(input.caseName||'')
  if(input.mode==='vm'||roles.computer.includes(type)||input.category==='computer')return 'computer'
  if(input.category&&input.category!=='auto'&&Object.hasOwn(categories,input.category))return input.category
  for(const [key,types] of Object.entries(roles))if(types.includes(type))return key
  if(type==='auto'||type==='disk'){
    if(named||ev.some(e=>roles.computer.includes(e.kind)))return 'computer'
    if(image&&/(?:服务器取证|服务器镜像|Linux 服务器|Web 服务器|服务端镜像|服务器日志)/i.test(text))return 'linux-server'
    if(image&&/手机镜像|手机取证|安卓手机|iPhone/i.test(text))return 'mobile'
    if(image&&ev.length===1&&input.questions?.length)return 'computer'
    if(ev.length===1&&/\.(pcap|pcapng|cap)$/i.test(ev[0].path))return 'pcap'
    if(ev.length===1&&/\.(ipa|apk)$/i.test(ev[0].path))return 'mobile'
    if(ev.length===1&&/\.(mem|dmp|vmem|core)$/i.test(ev[0].path))return 'memory'
    if(ev.length===1&&/\.(exe|elf|so|dll|mach-o)$/i.test(ev[0].path))return 'reverse'
  }
  return 'auto'
}

const TYPES = [
  {
    id: 'memory',
    label: '内存',
    techSkill: 'dfir-memory-volatility3',
    match: /内存|进程|线程|注入|malfind|pslist|netscan|cmdline|dumpfiles|volatility|vol\b|\.raw\b|\.mem\b|\.dmp\b|\.vmem\b/i,
    kinds: ['memory'],
    tools: ['dfir_memory', 'dfir_search', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'pcap',
    label: '流量',
    techSkill: 'dfir-pcap-tshark',
    match: /流量|抓包|pcap|pcapng|tshark|wireshark|http|dns|tcp|udp|会话|外传|c2|beacon/i,
    kinds: ['pcap'],
    tools: ['dfir_pcap', 'dfir_search', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'mobile-app',
    label: '手机/APP',
    techSkill: 'dfir-mobile',
    match: /手机|移动|微信|qq|ios|android|安卓|苹果|备份|\.bak\b|\.ab\b|manifest\.db|apk|ipa|小程序|frida|脱壳/i,
    kinds: ['mobile', 'app', 'archive', 'database'],
    tools: ['dfir_sqlite', 'dfir_app', 'dfir_search', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'linux-server',
    label: 'Linux 服务器',
    techSkill: 'dfir-linux-server',
    match: /linux|ubuntu|centos|debian|服务器|ext4|lvm|ssh|auth\.log|journal|systemd|cron|docker|容器|webshell|网站/i,
    kinds: ['disk'],
    tools: ['dfir_mount', 'dfir_search', 'dfir_sqlite', 'dfir_timeline', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'database-app',
    label: '数据库/应用数据',
    techSkill: 'dfir-database-app',
    match: /数据库|sqlite|sqlcipher|mysql|mariadb|表结构|rowid|wal|binlog|聊天记录|交易|订单|业务库/i,
    kinds: ['database'],
    tools: ['dfir_sqlite', 'dfir_search', 'dfir_timeline', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'emulation',
    label: '仿真/运行时',
    techSkill: 'dfir-emulation-boot',
    match: /仿真|启动|虚拟机|vmware|bootmagix|运行时|服务重建|容器|授权|lease|密钥|db_key|内存镜像.*仿真/i,
    kinds: ['disk', 'memory'],
    tools: ['dfir_emulate', 'dfir_search', 'dfir_mount', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'stego-encoding',
    label: '隐写/编码/加密容器',
    techSkill: 'dfir-encryption-stego',
    match: /隐写|编码|解码|图片|音频|视频|二维码|压缩包|密码|加密容器|veracrypt|bitlocker|truecrypt|lsb|steghide|binwalk|zip|rar|7z/i,
    kinds: ['image', 'archive', 'file'],
    tools: ['dfir_search', 'dfir_mount', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'timeline',
    label: '时间线/综合',
    techSkill: 'dfir-timeline',
    match: /时间线|先后|首次|最后|时间顺序|横向|跨检材|时钟|漂移|timeline/i,
    kinds: ['disk', 'evtx', 'file'],
    tools: ['dfir_timeline', 'dfir_search', 'dfir_check', 'dfir_kb'],
  },
  {
    id: 'win-host',
    label: 'Windows 主机',
    techSkill: 'dfir-windows-host',
    match: /windows|注册表|registry|evtx|事件日志|prefetch|amcache|shimcache|lnk|usn|mft|浏览器|chrome|edge|bitlocker|域控|active directory|ntuser/i,
    kinds: ['disk', 'registry', 'evtx'],
    tools: ['dfir_search', 'dfir_sqlite', 'dfir_timeline', 'dfir_check', 'dfir_kb'],
  },
];

const MISC = {
  id: 'misc',
  label: '通用/待分类',
  techSkill: 'dfir-question-answering',
  tools: ['dfir_search', 'dfir_check', 'dfir_kb'],
};

const BOOSTS = {
  memory: /lsass|注入|malfind|进程|内存|volatility/i,
  pcap: /http|dns|tcp|udp|流量|抓包|pcap/i,
  'mobile-app': /微信|qq|手机|ios|android|apk|备份/i,
  'linux-server': /auth\.log|systemd|docker|webshell|ubuntu|centos|linux/i,
  'database-app': /sqlcipher|sqlite|mysql|表结构|rowid|wal|binlog|业务库/i,
  emulation: /bootmagix|仿真|启动|虚拟机/i,
  'stego-encoding': /lsb|隐写|图片|二维码|加密容器/i,
  timeline: /时间线|跨检材|首次|最后|先后/i,
  'win-host': /windows|注册表|usb|evtx|prefetch|amcache|shimcache|lnk|usn|mft/i,
};
const PRIORITY = { 'win-host': 1 };

function scoreType(t, question, evidenceKinds) {
  let score = 0;
  if (t.match && t.match.test(question)) score += 2;
  if (BOOSTS[t.id] && BOOSTS[t.id].test(question)) score += 2;
  for (const k of evidenceKinds) {
    // "disk"/"file" are too generic to identify a worker type on their own.
    if (k === 'disk' || k === 'file') continue;
    if (t.kinds && t.kinds.includes(k)) score += 2;
  }
  return score;
}

export function classifyQuestion(question, { evidenceKinds = [] } = {}) {
  const text = String(question ?? '');
  const kinds = (Array.isArray(evidenceKinds) ? evidenceKinds : []).map((k) => String(k).toLowerCase());
  let best = MISC;
  let bestScore = 0;
  for (const t of TYPES) {
    const s = scoreType(t, text, kinds);
    if (
      s > bestScore ||
      (s === bestScore && s > 0 && (PRIORITY[t.id] ?? 0) > (PRIORITY[best.id] ?? 0))
    ) {
      best = t;
      bestScore = s;
    }
  }
  return bestScore > 0 ? best : MISC;
}
