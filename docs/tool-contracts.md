# 取证工具与证据规则

调用由 DSH 的当前会话和工作区决定。模型不能提供案件存储目录、命令解释器、产品服务地址、账户密钥或任意宿主输出路径。案件记录在用户主目录下的 .dsh-forensics，按 UUID 区分。插件只在选中两个取证预设之一时提供工具。dsh-forensics 主助手注册 32 个 dfir 工具，dsh-forensics · 复核注册其中 29 个，另有宿主自带的 skill 和 ask_user_question。

| 用途 | 工具名（均加 dfir_ 前缀） | 用法 |
|---|---|---|
| 开案与导航 | open、scope、route、triage | 登记题单和检材，按题型返回技能与建议工具。scope 追加题目或显式授权同项目复核 |
| 方法与环境 | skill、kb、wiki、tools、mcp | 检索方法，检查程序和服务，再按后端查询 schema。kb 与 wiki 使用同一方法库 |
| 文件处理 | source、search、archive、app、mount | 读文件、字节搜索、容器列表、分区或文件系统只读检查。mount 不产生宿主可写挂载点 |
| 专项处理 | sqlite、pcap、memory、media | SQLite 只读副本、离线抓包、Volatility 指定插件、元数据和 OCR |
| 仿真 | vm、emulate、guest | vm 与 emulate 复用同一适配器。guest 绑定对应的 VM 和证据来源 |
| 记录与恢复 | note、timeline、artifact、job、checkpoint | 带时间的笔记进入时间线。查看后台任务、读取完整产物、保存或恢复下一步 |
| 作答与交付 | answer、verify、check、report、writeup、submission | 记录候选，校验引用，生成本地报告或导出已核实项 |

## 使用约定

- 每份检材有本案编号 ev-1、ev-2 等。目录下的文件另给 relativePath。目录本身仅作清单和有限统计，不声称整个目录有一个内容哈希。目录子文件按需单独哈希。单个文件开案默认计算 SHA-256。已授权的计算机仿真单次勾选跳过整盘哈希后，来源改用已登记文件身份，SHA-256 为 null，不表示内容一致。SQLite 同时登记 WAL、SHM 和回滚日志。原始目录及活动数据库应以静态快照提供。
- 系统只允许项目内文件和本机 settings.json 里 evidenceFiles 指定的单个文件或 evidenceRoots 明确列出的绝对目录。盘根、用户根、网络路径、配置和凭据路径、联接越界、硬链接均被拒绝。以当前工作区为边界时应只包含允许分析的内容。
- 长任务可使用 background 和唯一 requestId。相同请求编号只可用于同一调用。读操作缓存绑定输入版本和参数。程序意外退出时，未收尾任务会显示 interrupted，外部资源先对账再重试。取消表示向本地任务发出请求，不能证明厂商服务中的任务已终止。
- job output 读取保存的 JSON 结果。artifact read 用字符 offset 分页。source read 使用字节 offset，search 以字节偏移返回命中，pcap 的 offset、limit 是帧窗口，MFT 的 offset 是记录序号，其余列表通常从第 0 项开始。长结果按 nextOffset 取后续内容。
- 原始工具输出存为带摘要的产物。候选答案需要 artifactId 和原文 quote。笔记、报告、任意脚本打印的文本及产品健康检查不能充当原文。复核会重查原件和引用，改答后旧结论失效。SQL 查询可能包含常量或推导结果，因此需要另一条直接来源。原文命中不能自动证明事实正确、计算正确或证据独立。
- 普通副本的截图和身份记录在案件的 .dfir-vm 子目录。经登记的只读原件使用操作者固定的现有输出目录和回执，结果索引回到同一案件。固定来宾查询的输出片段可作运行态引用。last_screen 通过 DSH 附件服务返回图像，read_screen 用本机 OCR 比对指定任务的画面和先前回传的数据，不授予输入权限。手工阅读截图仍需另行核实，不能把仿真新增的行为当作采集前事实。

## 调用示例

以下 JSON 每行是一个工具的参数。第一行给 dfir_open，第二行给 dfir_search，第三行给 dfir_answer，第四行给 dfir_verify。用实际返回的产物 ID 替换占位符。

~~~jsonl
{"caseName":"日志练习","evidence":[{"path":"log.txt"}],"questions":[{"id":"1","text":"记录中的设备编号是什么？"}]}
{"evidenceId":"ev-1","query":"设备编号","limit":10}
{"questionId":"1","answer":"A167","basis":"日志记录中设备编号字段","references":[{"artifactId":"本案产物ID","quote":"设备编号 A167"}]}
{"questionId":"1","verdict":"verified","method":"对照日志字段及相邻事件","quote":"设备编号 A167"}
~~~

## 边界与依赖

- dfir_tools 支持离线分析 LNK、MFT、未压缩 SCCA Prefetch、REGF 主文件基础块及根键。它不解释损坏记录，不跟随快捷方式，也不重放注册表日志。evtx 以独立 Python 解释器调用已安装的 Evtx 模块，限制事件数与输出。
- 对 Linux 工具和分析脚本，默认使用 kali-linux 中的 bubblewrap。只挂入指定证据文件和只读系统程序，隔离网络与宿主文件，限制时间与进程资源。使用 dfir_artifact write 另存本案 .py，随后 dfir_tools 的 python 动作传 scriptArtifactId。首个命令行参数是容器内文件路径，stdout 保存为产物。原生商业 CLI 和 Windows 解析器运行在当前用户权限下，不具备这一隔离边界。
- dfir_memory 支持离线内核横幅、Windows 系统信息、进程和网络、Linux 与 macOS 进程查询。缺符号时应保留错误及版本信息。dfir_app 默认查看封装目录，metadata 可只读提取 Android 应用包名、版本和 iOS 主应用 Info.plist 标识。dfir_archive 的 metadata 统计 ZIP 中央目录普通文件，不释放内容。雷电 APPAnalysis 可查询绑定 APK 的静态详情、清单权限和第三方组件。包名、版本名称和声明权限数可与 AAPT 交叉核对。未开通动态设备操作。
- dfir_app 单次选择一个读取方式。components 读取 APK 中的明确版本声明和常规 DEX 类定义。versionEntry 只接受单条 META-INF/*.version，7-Zip 将字节写入管道。verifyDex 在同一只读隔离环境中使用 baksmali 独立枚举类。两者返回的类名摘要按文件比较。版本声明数量不代表 SDK 数量。
- MYOS 手机引用使用 statistics.counts 中的已核对计数。LovelyMem 的 linux.ir 仅可读取本会话固定 pslist 任务返回的 /processes。分页结束前不能将已读条数视为总数。复核助手不能提交 StarMem 任务。
- 旧插件案件不自动迁移。跨进程并发写同一案件、账本断尾自动修复、快照回滚及通用扩展 MCP 均不属于当前已验收能力。保持单一 DSH 宿主写入。已有账本损坏会停止读取，不静默跳过。


## 固定只读动作

dfir_mount 的 inspect、systems、remote_sessions、partition_sha256 依次检查分区、系统身份、远程会话和指定分区全文。iso_kernel 在未加密的连续 Ubuntu 光盘映像中检查 PVD、casper 目录和 Linux 启动头。分片、压缩或不可读时不得把未检出解释为不存在。E01 的 fls 和 fsstat 使用本机 libewf 和 Dissect，裸盘可用 WSL 解析。dfir_media 的 qr、probe、frame_hash、ocr 分别读取二维码、媒体信息、帧摘要和文字。dfir_tools 提供 eml、plist、yara、sqlite_cli、binwalk、rabin2、readelf、strings、rg、istat、apk_list 等受限动作。rg 只接受文字条件。含 WAL 的数据库交给 dfir_sqlite。

dfir_tools 的 list 和 find 显示目录与路由。catalog_only 表示无可执行接口，adapter 表示有固定调用方式，located 仅代表定位到程序，service_offline 表示本机服务没有通过健康检查。已注册工具、每次探测的结果和实测凭据分别记录。
