// Descriptive labels for operations with a local implementation. Never dispatch
// a command from this catalog. Real availability comes from an explicit probe.
function software(id,name,categories,description,labels,backend) {
  return {id,name,categories,description,
    actions:Object.entries(labels).map(([id,title])=>({id,title})),...(backend?{backend}:{})}
}
const hl='honglian.cli'
export const products=[
  software('lovelyspark.mcp','LovelySpark',['pcap'],'在当前抓包中定位数据包、会话与 HTTP 对象。',{
    get_session_overview:'会话概览',pcap_context:'抓包上下文',module_list:'分析模块',
    packet_query:'筛选数据包',stream_query:'筛选会话流',packet_preview:'数据包预览',
    stream_preview:'会话流预览',http_object_list:'HTTP 对象列表',
    tshark_protocol_hierarchy:'协议分布',tshark_conversations:'通信双方统计',tshark_packet_detail:'数据包详情'
  }),
  software('ges.cli','火眼取证分析',['computer','linux-server','mobile','auto'],'通过弘连 GoldenEyes 查询当前绑定案件中的检材、分区和文件。',{
    'ges.evidences':'列出检材','ges.partitions':'列出分区','ges.tasks':'查询解析任务',
    'ges.list':'浏览目录','ges.read':'分页读取文件'
  },hl),
  software('thunder.cli','雷电手机分析',['mobile','reverse'],'核对已绑定 APK 的雷电静态结果。SDK 清单缺失时另查版本声明和 DEX 类。',{
    'thunder.health':'检测服务和 API 版本','thunder.detail':'应用名称、包名和版本',
    'thunder.permissions':'权限清单与数量','thunder.third-party':'第三方 SDK 及组件线索'
  },hl),
  software('myos.mcp','超级取证大师 MYOS',['mobile','computer','linux-server','auto'],'按绑定查询检材、设备与文件，核对手机子任务和应用索引统计。',{
    health_check_dbus:'检查本地连接',query_case_types:'查看案件类型',query_materials:'查询检材',
    query_device_info:'查看设备信息',query_phone_forensics_results_overview:'手机取证结果概览',
    query_computer_forensics_results_overview:'计算机取证结果概览',
    query_current_node_data:'分页查看节点数据',quick_search_files:'检索文件'
  }),
  software('bootmagix.cli','火眼仿真取证',['computer'],'核对镜像与只读保护，创建或复用绑定的隔离虚拟机。',{
    preflight:'核验本机环境和镜像',create:'创建仿真虚拟机',status:'检查仿真状态'
  }),
  software('vmware.control','VMware Workstation',['computer'],'在隔离虚拟机中采集证据，通过控制台检查点留存画面。',{
    solve:'启动并执行来宾取证',screenshot:'采集当前画面',last_screen:'查看最近截图',status:'核对运行状态'
  }),
  software('lovelymem.mcp','LovelyMem v3',['memory'],'在 lovelymem.v3.exe 中开启本机 MCP，加载同一镜像后可查询系统信息和进程表。',{
    get_case_context:'当前镜像概览',get_process_evidence:'进程证据',list_files:'结果文件列表',
    read_file:'分页读取结果',search_files:'全文检索',analyze_csv:'CSV 分析',
    list_starmem_artifacts:'StarMem 产物',list_starmem_plugins:'StarMem 插件',
    query_starmem_report:'核对报告和分页进程记录',submit_starmem_job:'系统信息或 Linux 进程表',get_starmem_job:'查询任务状态'
  }),
  software('lovelycarve.cli','LovelyCarve',['computer','mobile','linux-server','auto'],'读取镜像和文件，检索索引、数据库与分析记录。导出仅写入当前案件。',{
    'images open':'打开已登记检材','images list':'镜像列表','images get':'镜像信息','images os detect':'识别操作系统',
    'tasks wait':'等待任务','tasks get':'查看任务','tasks list':'任务列表','indexes list':'查看索引',
    'files list':'列目录','files get':'文件属性','files text get':'读取文本','files read':'读取字节',
    'files hash':'计算文件摘要','files search':'检索文件','files sqlite get':'SQLite 结构',
    'files sqlite rows list':'分页读表','files export':'导出文件',
    'analysis records list':'查询解析记录','analysis runs get':'查看运行详情','analysis tree get':'分析结果树',
    'plugins functions list':'查看分析功能','plugins systems list':'支持的文件系统',
    'plugins tasks create':'解析虚拟 E01 文件头'
  }),
  software('sqlite.cli','弘连数据库取证',['computer','mobile','linux-server','auto'],'在当前案件的明文 SQLite 副本上检查结构并分页读表。',{
    'sqlite.inspect':'数据库信息','sqlite.tables':'列出表','sqlite.rows':'读取记录'
  },hl),
  software('vol','Volatility 3',['memory'],'离线读取内存镜像，需要匹配的操作系统符号。',{
    'banners.Banners':'识别系统横幅','windows.info':'Windows 系统信息','windows.pslist':'Windows 进程',
    'windows.pstree':'Windows 进程树','windows.netscan':'Windows 网络记录',
    'linux.pslist':'Linux 进程','linux.pstree':'Linux 进程树','mac.pslist':'macOS 进程'
  }),
  software('tshark','Wireshark · TShark',['pcap'],'离线筛选抓包字段，保留原始帧号。',{
    dns:'DNS 查询',http:'HTTP 请求',flows:'TCP 与 UDP 会话',frames:'帧字段',tls:'TLS 客户端握手'
  }),
  software('capinfos','Wireshark · Capinfos',['pcap'],'统计捕获时段、包数和文件大小。',{summary:'抓包摘要'}),
  software('archive','7-Zip',['mobile','reverse','auto'],'查看压缩包、APK 或 IPA 的文件清单。',{list:'列出归档内容',versionEntry:'核对单条 APK 版本声明'}),
  software('ocr','Tesseract OCR',['computer','mobile','auto'],'识别图片中的文字。',{ocr:'中文和英文识别'}),
  software('exiftool','ExifTool',['computer','mobile','auto'],'读取照片、文档与多媒体的元数据。',{metadata:'查看元数据'}),
  software('zbar','ZBar',['mobile','auto'],'从本地图片解读二维码和条形码。',{qr:'识别条码'}),
  software('ffprobe','FFprobe',['mobile','auto'],'读取音视频容器和媒体流信息。',{probe:'查看格式和媒体流'}),
  software('ffmpeg','FFmpeg',['mobile','auto'],'对视频首帧计算可复核的摘要。',{frame_hash:'首帧 MD5'}),
  software('evtx','python-evtx',['computer','linux-server'],'用本机 Python 分页解析 Windows 事件日志。',{evtx:'读取 EVTX 事件'}),
  software('wsl','WSL · Linux 离线工具',['computer','linux-server','mobile','reverse','auto'],
    '在断网的只读沙箱中运行。环境检查仅定位 WSL，命令还需在所选发行版安装。',{
      mmls:'Sleuth Kit 分区表',fls:'Sleuth Kit 目录条目',fsstat:'Sleuth Kit 文件系统信息',
      istat:'Sleuth Kit inode 信息',ewfinfo:'EWF 元数据',file:'文件类型',pdfinfo:'Poppler 文档属性',
      pdftotext:'Poppler 文本提取',readelf:'ELF 文件头',rabin2:'二进制文件基本信息',strings:'可打印字符串',
      binwalk:'文件签名',apk_list:'AAPT 包内文件',components:'APK 版本声明与 DEX 类定义',verifyDex:'baksmali 独立核对类名清单',sqlite_cli:'SQLite 表与视图',rg:'ripgrep 文本检索',yara:'YARA 固定文件签名'
    })
]

export function productStates({executables,backends,virtual}) {
  const services=new Map(backends.map(row=>[row.id,row]))
  const host=services.get(hl)
  return products.map(({id,backend})=>{
    let state=services.get(id)?.state??executables[id]?.state??'unknown'
    if(backend===hl){
      const component=id.split('.')[0]
      state=host?.components?.includes(component)?'located':'missing'
      if(component==='thunder'&&state==='located')state=host.thunderState??state
    }
    if(id==='bootmagix.cli')state=!virtual?.cli?'missing':virtual.masterRunning?'located':'service_offline'
    if(id==='vmware.control')state=virtual?.vmrun?'located':'missing'
    if(id==='myos.mcp'&&services.get(id)?.dbus==='unavailable')state='service_offline'
    if(id==='lovelymem.mcp'){
      const {serviceVersion,reason}=services.get(id)??{}
      if(state==='schema_verified'&&typeof serviceVersion==='string'&&/^3\.\d{1,5}\.\d{1,5}$/.test(serviceVersion))
        return {id,state,version:serviceVersion}
      if(reason==='lovelymem_mismatch'||reason==='service_offline')state=reason
    }
    return {id,state}
  })
}
