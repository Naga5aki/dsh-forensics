# dsh-forensics 本地工具接入

## 检查本机环境

使用与取证软件相同的 Windows 用户登录。在插件的 **工具** 页点 **检查本机环境**，或在插件目录执行 `node tools/doctor.mjs`。需要某个产品时，按该产品说明完成本机授权和案件解析，再运行 `node tools/vendor-doctor.mjs`。

| 后端 | 开放操作数 | 使用前准备 |
|---|---:|---|
| `myos.mcp` | 8 | 打开超级取证大师客户端，核对本地服务、产品案件和目标检材。插件按需启动其 stdio 服务。 |
| `honglian.cli` | 12 | 指定弘连安装根目录。GoldenEyesV4 提供 GES，DatabaseRecovery 提供 SQLite 命令行，APPAnalysis 提供本机服务检查与已解析 APK 的静态结果。 |
| `lovelycarve.cli` | 23 | 指向受信任的 LovelyCarve CLI。先选本案材料，再建立独立会话。所需的运行库由操作者安装。 |
| `lovelyspark.mcp` | 11 | 在 LovelySpark 启用本机 MCP，默认端口 8765。仅登记离线抓包。 |
| `lovelymem.mcp` | 11 | 在 LovelyMem v3 启用本机 MCP，使用端口 17621。核对已加载镜像，按需要准备独立输出目录。 |

表中数量为插件支持的动作。产品版本、安装路径、许可、当前所选案件和数据格式都会影响可用性。协议探测不会证明某个动作能在具体材料上运行。遇到服务离线或超时时请保留错误状态。

可选的自检只使用合成材料。`node tools/vendor-doctor.mjs --synthetic` 检查 SQLite 和 LovelyCarve 的读取、导出及来源一致性。`node tools/vendor-doctor.mjs --synthetic-pcap` 通过本机 tshark 与 LovelySpark 对照三帧合成数据。LovelySpark 可能在断开后仍占用分析缓存，自检会保留回执中的缓存目录。应在产品退出并核对路径后再清理。

本机 MCP 仅连接 `http://127.0.0.1:8765/mcp` 和 `http://127.0.0.1:17621/mcp`，不跟随重定向。使用当前用户已授权的产品配置。无需在模型消息、插件设置或调试报告中填写令牌。可以用以下命令确认监听地址。

```powershell
Get-NetTCPConnection -State Listen -LocalPort 8765,17621 -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort,OwningProcess
```

### LovelyMem v3 版本核对

在 `lovelymem.v3.exe` 中开启 MCP Server，再到 **工具 → 检查本机环境** 查看实际版本。插件在获取工具目录前核对 MCP 标识和 3.x 版本。2.x 服务、未知服务或版本不符时停止该适配器的调用。工具页中的“协议可用”只说明该服务已连接，镜像和报告仍需单独核对。

同一台 Windows 电脑有多个版本时，在下方的 `vendors.paths` 中添加 `"lovelymem": "C:/Tools/LovelyMem/lovelymem.v3.exe"`，将示例改为实际绝对路径。配置后，连接前先核对本机回环端口的监听程序路径和文件版本，再核对 MCP 版本。该路径仅用于比对。插件不会按路径运行程序、停止旧版、切换镜像或修改服务授权。未填写路径时仍检查 MCP 标识和版本。

### 分别检查弘连组件

工具页将火眼取证分析、雷电手机分析和弘连数据库取证分开显示。火眼仿真取证和 VMware 还有独立的环境及来源预检。雷电通过官方 `hlapp` 在回环地址做健康检查，默认检查 9112，无法连接时检查 9113，查询期间保持同一端口。若要固定实际端口，可配置 `vendors.thunderPort`，取值为 1024 至 65535 的整数。检查只使用本机地址，模型不能传入服务器 URL。应用服务离线时不会因为找到可执行文件而显示可用。

## DSH 设置和调用

配置文件位于 `%USERPROFILE%\.dsh-forensics\settings.json`。先备份当前文件，按需合并字段，不要覆盖已有的 `vm`、`evidenceFiles` 或产品绑定。下例路径均为占位示例。程序应来自本机受信任的安装目录，使用绝对路径。`executables.evtx` 指向装有相应 Python 依赖的解释器。

```json
{
  "executables": {
    "ocr": "C:/Program Files/Tesseract-OCR/tesseract.exe",
    "ffmpeg": "C:/Program Files/ffmpeg/bin/ffmpeg.exe",
    "ffprobe": "C:/Program Files/ffmpeg/bin/ffprobe.exe",
    "zbar": "C:/Program Files/ZBar/bin/zbarimg.exe",
    "exiftool": "C:/Program Files/ExifTool/exiftool.exe",
    "evtx": "C:/Tools/Python/python.exe"
  },
  "vendors": {
    "paths": {
      "myos": "C:/Program Files/MYOS/Client/tools/mcp/myos_mcp_server.exe",
      "lovelycarve": "C:/Program Files/LovelyCarve/lovelycarve-cli.exe",
      "honglianRoot": "C:/Program Files/Honglian"
    }
  }
}
```

使用 `dfir_open` 登记检材，`dfir_scope` 读取当前案件 UUID。在 `vendors.bindings` 下以该 UUID 为键登记对应的产品范围。MYOS 的限定单材料模式需要 `file`、`myosCaseId`、`myosMaterialId` 和 `myosDbFile`。火眼取证分析（GES）的动态地址绑定见下文。若使用 `vendors.subjects`，必须同时匹配检材路径与已登记摘要。跳过整盘哈希时不要把另一轮的摘要填入当前结果。

### 火眼取证分析的动态端口

在火眼客户端打开已解析案件，使用案件列表所示的完整案件编号。以下为合成示例，仅展示一条本机绑定的内容。将它放在 `vendors.bindings` 的 DSH 案件 UUID 下，或补充完整 `sha256` 后登记为 `vendors.subjects` 中的一项。

```json
{
  "file": "D:/lab/disk.E01",
  "gesCaseNumber": "LAB-100",
  "gesCid": 1,
  "gesEid": 4
}
```

- `gesCaseNumber` 是完整案件编号，`gesCid` 是引擎内部的案件 ID，`gesEid` 是引擎中的检材 ID。请填写本机的实际值。
- 每次调用先用随软件安装的 `ges case ls` 核对案件已打开、服务已验证、原件绝对路径唯一且地址属于本机回环，再核对检材 ID 和路径。发现同名异路径、重复匹配或列表不完整时停止。此过程不启动第二个案件，不扫描端口，不向助手返回其他案件列表。
- 配置了完整案件编号时，历史 `gesUrl` 不参与寻址。旧配置没有案件编号时可继续使用该案件实际公布的 `http://127.0.0.1` 回环地址和端口。地址变化后，建议核对案件号并改成动态绑定。
- 已登记的单盘仿真可在该条 `vendors.subjects` 中另行设置 `gesFileIdentity`，其值取自已核对的仿真来源登记 `fileIdentity`。仅在明确选择跳过整盘哈希、两个登记的路径与历史摘要相符、当前文件身份与两边登记均相同且存在仿真绑定时，才允许复用这一 GES 匹配。读取前后检查文件身份并保持只读保护。该轮整盘摘要仍为空，其他工具继续遵循各自的原有绑定。此选项不替代仿真预检与实际启动。


`dfir_mcp` 接收单个对象。`list` 列出后端，`status` 探测全部或指定后端，`schema` 分页列出受支持名称，传 `tool` 获取其本机参数定义。`call` 和 `close` 在绑定案件内执行。`evidenceIndex` 从 0 开始，对应 `dfir_scope.evidence` 中的登记顺序。以下为逐次调用示例，每行分别提交。

```jsonl
{"action":"list"}
{"action":"status","backend":"myos.mcp"}
{"action":"schema","backend":"lovelycarve.cli","offset":0,"limit":40}
{"action":"schema","backend":"lovelycarve.cli","tool":"files text get"}
{"action":"call","backend":"lovelycarve.cli","tool":"images open","arguments":{"evidenceIndex":0}}
{"action":"call","backend":"lovelycarve.cli","tool":"tasks wait","arguments":{}}
{"action":"call","backend":"lovelycarve.cli","tool":"files list","arguments":{"path":"/"}}
{"action":"call","backend":"lovelycarve.cli","tool":"files text get","arguments":{"path":"/evidence/sample.txt"}}
{"action":"call","backend":"lovelycarve.cli","tool":"files export","arguments":{"path":"/evidence/sample.txt"}}
{"action":"close","backend":"lovelycarve.cli"}
```

路径示例适用于合成目录。实际案件先逐层浏览，再采用返回的虚拟路径。持久连接按案件、工作区和登记清单区分。每次切换镜像重新建会话，连接丢失后重新执行 `images open`。导出仅接受单个普通文件，写入本案新建的 `lc-export-*` 目录，返回相对路径、长度和 SHA-256。会话和导出不会改写原件路径。目录检材含敏感配置、链接、硬链接或非常规文件时拒绝整目录导入，请登记必要的单个证据文件。

### 雷电静态结果复核

1. 在本机雷电打开目标案件，确认 APK 静态解析成功。使用该案件内的应用编号和案件编号。操作员在 `vendors.subjects` 数组中为该 APK 设置一条记录，包含 `file`（原件绝对路径）、`sha256`（小写十六进制）、`thunderCid`（案件正整数 ID）和 `thunderAid`（应用正整数 ID）。也可以放在对应的 `vendors.bindings` 项中。插件不会自动添加应用、切换案件、连接设备或运行应用。
2. 选择 **手机** 或 **程序逆向分析**，单独选择这份 APK，导入包名、版本名称或权限数量问题，再开始做题。插件用 AAPT 读取清单。对于已绑定的 APK，它还会核对雷电的文件大小、摘要、应用编号和案件号，再比较相应字段。权限总数需要完整名称列表一致。缺少第二来源时只给候选，冲突会保留。
3. 查阅更多结果时可使用 `dfir_mcp` 的 `honglian.cli` 接口。支持 `thunder.health`、`thunder.detail`、`thunder.permissions`、`thunder.third-party`。后三项只接受已登记的 `evidenceIndex`。如果返回的 SDK 或线索字段为 null，列表不完整，此结果不得用于推断不存在组件。

当 WSL 未挂载可移动盘时，部分只读解析器可从标准输入接收不超过 64 MiB 的已登记单文件。传入前和隔离环境内分别复查 SHA-256。此途径不适用于磁盘镜像和内存转储，且不会更改 Windows 或 WSL 的挂载配置。

### 按产品选择业务动作

- 弘连数据库支持 `sqlite.inspect`、`sqlite.tables` 和 `sqlite.rows`。例如 `{"action":"call","backend":"honglian.cli","tool":"sqlite.rows","arguments":{"evidenceIndex":0,"table":"records","page":1,"pageSize":20}}`。使用已登记 SQLite 库及附属文件的临时副本。只支持明文数据库，限制表名和页长。
- 火眼分析支持 `ges.evidences`、`ges.partitions`、`ges.tasks`、`ges.list`、`ges.read`。需先在 GES 内打开已授权案件并设置绑定。所有返回的检材路径都须属于 DSH 本案。分区与任务使用 `ges.evidences` 返回的 eid，绑定单个 gesEid 后只允许 `/evidence_mounts/eid-N/`，N 必须是本案的原始编号。按 ges.list 返回的实际名称进入检材和分区，目录保留末尾斜杠。只在已确认的普通文件系统中预览文本。ges.read 复核上级目录中的文件条目，返回按行截取的 text 和可用的 nextOffset，不能替代原始字节。仅全案绑定时可浏览 /case/。仿真与来宾取证见 [虚拟机说明](vm.md)。
- MYOS 单检材绑定时，query_computer_forensics_results_overview 只返回目标分区与文件类型统计。先用 `query_materials` 检索绑定案件的材料状态。已授权整案可用 `query_computer_forensics_results_overview` 或 `query_phone_forensics_results_overview` 获取概览。节点查询另需登记对应 `FSData.mfs`，用其 `evidenceIndex` 和 `materialId` 调用 `query_device_info`。`query_current_node_data` 与 `quick_search_files` 还会核实设备 GUID。节点 ID 按原始字符串传递。
- LovelySpark 支持直接登记 PCAP、PCAPNG 或 CAP。首次调用例如 `{"action":"call","backend":"lovelyspark.mcp","tool":"packet_query","arguments":{"evidenceIndex":0,"page":0,"page_size":20}}`。插件在本案 `spark-*` 目录新建副本，调用 `analyze_pcap`，核对回传数据库位置，并为 `stream_query`、`tshark_protocol_hierarchy` 等自动填入本次会话 ID。大文件需预留原件副本和解析库空间，首次解析超时为 180 秒。`close` 清除插件保留的会话关联，产品的本地分析缓存保留。也支持登记现有的 LovelySpark 数据库，通过 `attach_capture` 绑定副本。已在离线合成抓包中核对 HTTP 对象，数据库重附加及大型 PCAPNG 仍待专门验证。原始 PCAP 可另用 `dfir_pcap` 复核。
- LovelyMem 需要在软件中加载本案内存镜像。系统信息查询仅需登记与已加载文件相同的镜像。已核验的信息报告允许下文所列的三个文件动作。其他文件查询须将镜像和对应的独立输出目录同时登记，插件对照 `get_case_context` 校验镜像和输出目录，在调用前后核对绑定。`get_process_evidence`、`list_files`、`read_file`、`analyze_csv` 等仅按本机提供的 schema 开放。只接受输出目录内相对路径，禁止任意挂载访问。加载必要符号后用 `dfir_memory` 交叉复核。

每次调用根据当前后端目录和受限动作集重新校验。插件不提供通用 Shell、账户凭据操作、任意目标路径或远端服务选择。目录、任务、注册状态和软件健康信息不能作为答案原文。实际检材结果可能含隐私字段，向云端模型提供前仍须按案件要求复核和脱敏。


### APK 组件与类定义

当雷电返回缺项时，插件保留原始 sdks、clues 和 complete，在 components 中单列可回查的声明与命名空间。也可直接用下列 dfir_app 参数。每行是一次独立调用，路径取自第一次调用的 versions 记录。

~~~jsonl
{"evidenceId":"<登记编号>","components":true}
{"evidenceId":"<登记编号>","versionEntry":"META-INF/com.google.android.material_material.version"}
{"evidenceId":"<登记编号>","verifyDex":true}
~~~

声明读取使用 WSL 内的 Python 3.11 或更高版本。版本复读使用 Windows 版 7-Zip。类名复核使用同一隔离发行版内的 baksmali、dexlib2 及 Debian 系 OpenJDK 17、21 或 25。没有复核依赖时保留候选。只比较 APK 根目录的常规 classes*.dex，类计数包含指定命名空间的子包。部分 DEX 未读完、名称摘要不符或有歧义时不自动核实。没有执行 APK，也不会将未发现的库判成不存在。

## 手机取证统计

对已完成解析的单个手机检材，可将如下对象加入本机 settings.json 的 vendors.subjects 数组。将占位值换成实际路径、完整摘要和编号。myosMaterialId 填案件中该材料的编号，即手机报告的 caseMaterialId。若使用独立设备查询，请另行确认设备标识。仅在该条记录上启用 myosPhone。自动匹配要求文件路径和完整摘要同时一致。

~~~json
{
  "file": "E:/evidence/mobile.tar",
  "sha256": "<完整的小写 SHA-256>",
  "myosCaseId": "<案件编号>",
  "myosMaterialId": "<手机检材编号>",
  "myosDbFile": "E:/example/mobile.tar/data/FSData.mfs",
  "myosPhone": true
}
~~~

自动做题选 **手机 → 备份与提取包**。也可通过 dfir_mcp 调用下列操作。未限定单件材料时须明确传入 caseMaterialId。

~~~json
{"action":"call","backend":"myos.mcp","tool":"query_phone_forensics_results_overview","arguments":{}}
~~~

- 即使 ResultsStatistics.json 缺失，插件仍可核对本材料已完成的子任务、简要统计和 MFS 应用索引。原生警告保留，不补写文件。统计口径见 statistics.counts，未核对的字段列入 unavailable。
- 重启后，如果 MYOS 明确报告同一任务的明细缓存缺失，插件会核对已完成检材的标识、大小、两端时间和耗时，再逐项比对概览、简报、字段别名与合计。仅当同一轮取证的非零计数全部一致时，才引用这两份产品汇总，标注为 `finished-summary`。这条路径不核实子任务明细或分类分布。进度未完成、只有部分子任务、来源冲突或出现其他错误时停用该路径。
- evidenceFileCount 为证据文件数，forensicResultCount 为文件取证结果数。totalCount 只对这两项求和。appCount 为索引中不同应用的条目数，totalAppDataCount 独立汇总索引内应用数据条数，两项均不再加入 totalCount。
- 应用索引不能证明安装总数。传入 includeMfsStats 为 false 时跳过索引。若子任务未完成、来源冲突或材料不匹配，不能将缺失值填为零。

## 单台计算机的概览

在管理员登记的镜像和对应 FSData.mfs 路径匹配后，发起以下调用。

~~~json
{"action":"call","backend":"myos.mcp","tool":"query_computer_forensics_results_overview","arguments":{}}
~~~

原生接口默认枚举案件的全部检材。单检材模式先校验产品案件、当前检材与索引，再为本次调用临时复制该材料的文件索引及配套文件、分区表。索引总大小上限为 2 GiB，预留 512 MiB，检查副本与源文件摘要。若有写入或绑定改变，操作终止。插件仅返回和原分区表一致的内容与来源证明。partial 为 true，表示省略 ResultsStatistics.json 及 IntegrateForensics，临时目录用后清除。不可使用此返回值推断其他类别的检材内容。无手机材料时不尝试手机概览。

## LovelyCarve 的 E01 文件头和字节核验

登记合成文件夹时，先 images open 与 tasks wait，再使用 files list 返回的虚拟路径。下例中的 evidence 是目录名。直接把 E01 当作镜像挂接时，所见的是解包的卷内容。需要核对原始容器头时，可在已登记目录内选中该 E01 文件。

~~~jsonl
{"action":"call","backend":"lovelycarve.cli","tool":"plugins tasks create","arguments":{"function":"org.ljnljn.ewf-header/ewf_header","path":"/evidence/sample.E01"}}
{"action":"call","backend":"lovelycarve.cli","tool":"tasks wait","arguments":{}}
{"action":"call","backend":"lovelycarve.cli","tool":"analysis tree get","arguments":{}}
{"action":"call","backend":"lovelycarve.cli","tool":"analysis runs get","arguments":{"runId":"树中本镜像的编号"}}
{"action":"call","backend":"lovelycarve.cli","tool":"analysis records list","arguments":{"runId":"树中本镜像的编号","recordType":"ewf.segment","limit":3}}
~~~

解析器只读 E01 头，任务按节点复用。插件核对来源、镜像、插件身份和任务，拒绝外部指定节点、任意函数与附加选项。卷头校验通过无法证明整个镜像完整。files read 对同一会话的虚拟条目前后核对，最多读取 65,536 字节，返回十六进制与该段 SHA-256。files hash 的 algos 建议用数组，例如 ["sha256"]。

## LovelyMem v3 系统信息和进程表

以下均为 dfir_mcp 的参数。先核对镜像、代次及操作系统。若镜像不同，请先在产品内切换，插件不会自动卸载。可提交 linux.info、windows.info 或限定为进程表的 linux.ir。不能传入其他模块或附加参数。旧报告不完整时可显式设 retry_incomplete 为 true，默认关闭。任务响应统一返回 job_id。轮询完成后，使用回执中的 json_file 和报告首页的 sha256。系统输出目录不能作为任意文件入口。关闭适配器后不能跨会话复用任务编号。

~~~jsonl
{"action":"call","backend":"lovelymem.mcp","tool":"get_case_context","arguments":{}}
{"action":"call","backend":"lovelymem.mcp","tool":"list_starmem_plugins","arguments":{"os":"linux","plugin":"linux.info"}}
{"action":"call","backend":"lovelymem.mcp","tool":"submit_starmem_job","arguments":{"plugin":"linux.info"}}
{"action":"call","backend":"lovelymem.mcp","tool":"get_starmem_job","arguments":{"job_id":"任务编号","wait_ms":6000}}
{"action":"call","backend":"lovelymem.mcp","tool":"list_starmem_artifacts","arguments":{"plugin":"linux.info","limit":1}}
{"action":"call","backend":"lovelymem.mcp","tool":"query_starmem_report","arguments":{"path":"starmem/output_starmem_linux_info.json","limit":2}}
~~~

查询系统信息报告后，在同一会话可用以下动作。插件按代次、镜像、构建号、来源标记及 JSON 与 CSV 摘要校验，拒绝其他报告和来源标记本身。若使用共享输出目录，不能将其登记为整个案件证据来扩大访问范围。

~~~jsonl
{"action":"call","backend":"lovelymem.mcp","tool":"list_files","arguments":{"path":"starmem","name_contains":"output_starmem_linux_info"}}
{"action":"call","backend":"lovelymem.mcp","tool":"read_file","arguments":{"path":"starmem/output_starmem_linux_info.json","format":"json","limit":1}}
{"action":"call","backend":"lovelymem.mcp","tool":"analyze_csv","arguments":{"path":"starmem/output_starmem_linux_info.csv","operation":"preview","limit":1}}
~~~

对于 Linux 进程表，可直接使用下列 dfir_mcp 调用。进程查询只返回 PID、父进程号和名称。以 next_offset 为准逐页读取，不能通过请求的 limit 推断读取了多少条。

~~~jsonl
{"action":"call","backend":"lovelymem.mcp","tool":"submit_starmem_job","arguments":{"plugin":"linux.ir"}}
{"action":"call","backend":"lovelymem.mcp","tool":"get_starmem_job","arguments":{"job_id":"<本次回执编号>"}}
{"action":"call","backend":"lovelymem.mcp","tool":"query_starmem_report","arguments":{"path":"<完成回执的 json_file>","pointer":"/processes","offset":0,"limit":200}}
~~~

插件固定传入 --module pslist，核对任务、代次、必要参数、路径、来源标记、伴随 CSV 及 JSON 摘要。只在 processListComplete 成立且完整遍历后使用总数。自动做题与 Volatility 的 linux.pslist 按 PID 比对，进程总数还须逐条核对父进程号和进程名。linux.info 返回不完整时，reportedFields 只保留实际返回的字段。不能通过进程表推断登录用户。

任务完成与字段完整性分开判读。保留 from_cache、warnings 和 complete。若本机厂商服务暂停，先核对进程和软件授权，再重新检查目录。

### 补查超长的单行报告

仅在已绑定同一内存镜像和独立输出目录时，使用 `search_files` 检索。对于 `text` 或 `literal` 搜索，如果 v3 报告 `line_too_long` 而跳过单行 StarMem JSON，插件会通过原生 `read_file` 接口按字节续读。单页最多 64 KiB。补查前核对文件、代次与来源标记，结束时比对整份报告的 SHA-256。整个过程保留原生 `status`、`matches` 和 `read_errors`。

- `supplement.complete` 仅适用于本次列出的超长报告。`reports` 记录摘要、大小和读取页数，`matches` 给出相对路径与首个命中的起止字节，结束位置不计入。每行只计一次，`matchCount` 是补查新增的命中行数。返回条目沿用原请求的条数上限，超出时标注 `truncated`。
- 每次最多补查 16 份报告，原扫描量与补查量合计不超过 64 MiB。正则、普通文件、混合错误、未绑定来源或校验失败均不作完整性推断。即使补查完成，原生部分结果也不能证明整个目录不存在该关键词。
