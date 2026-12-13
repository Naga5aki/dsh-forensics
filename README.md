# dsh-forensics

[中文快速开始](#快速开始) · [English](#english) · [工具接入](docs/vendors.md) · [仿真配置](docs/vm.md) · [数据与权限](SECURITY.md)

**dsh-forensics** 在 DeepSeek Harness 的同一页面中选择本机检材、导入题单、查看分析进度和逐题证据。计算机镜像通过火眼仿真和 VMware 只读取证，其他题型可以直接调用本地分析工具。结果分为已核实、待复核、受阻和冲突。答案文件只收录已核实项。

![dsh-forensics 自动做题界面](docs/preview-studio.png)

## 快速开始

已测试 Windows 桌面版 DSH 0.2.2-rc.5 和 Node.js 24。仓库提供可直接加载的 JavaScript，无需编译前端或启动额外服务。插件不含模型、商业软件、虚拟机镜像、符号文件和许可证密钥。

**使用 DSH 安装**　可从插件页按仓库链接添加 `https://github.com/Naga5aki/dsh-forensics`，或用 DSH CLI 将已下载的本地 TGZ 安装到目标 profile。先核对压缩包的 SHA-256。

```powershell
dsh plugin --profile desktop add ./dsh-forensics-0.1.7.tgz
```

**离线安装**　也可以在完整源码目录或已解开的 TGZ 的 `package` 目录执行以下命令。脚本检查现有插件文件，备份 profile 配置并写入本地版本。已有 DSH 管理的同名副本时请沿用 DSH 的升级途径。不要混用两种安装器。

```powershell
$profilePath = Join-Path $HOME '.dsh/profiles/desktop'
node tools/install.mjs --profile $profilePath
node tools/doctor.mjs --offline
```

1. 重新加载 DSH，在侧边栏、“更多”或插件详情打开 **dsh-forensics**。
2. 在 **工具** 页单击 **检查本机环境**。用原生选择器时需要本机 Python 3.12 与 Tk，导入 PDF 还需带文字层的原文和 pdftotext。文档中的路径均为示例，只添加本人信任的本地程序。
3. 打开 **自动做题**，选择题型和本机检材。题单支持 DOCX、XLSX、可读文本 PDF、TXT、Markdown、CSV、TSV 和 JSON。也可直接输入题目，每题用题号起行。表格建议使用“题号”“题目”“A”“B”等列。导入上限 16 MiB，解析后上限 3 MiB。
4. 核对题目数量，用题号或关键词筛选并勾选要处理的题目。点击开始按钮。计算机题使用 **仿真并做题**。在任务期间保持 DSH 打开，切换到工具或技能页可以继续后台分析。
5. 查看每题结果、引用和工具产物。用 **仅看未核实** 定位需要复查的题目。可导出报告、题解和已核实答案，也可以返回本次会话的 **答题结果** 页签。插件不向竞赛平台交卷。

无需调用模型即可完成本地读取和受支持的自动判读。遇到证据不足、格式不支持或授权缺失的题目，结果会保留待复核或受阻状态。无需为这类题目重复启动同一仿真。

## 支持的题型

| 入口 | 适用材料 | 主要工作 |
|---|---|---|
| 计算机 | 已登记的单个计算机磁盘镜像 | 火眼预检与隔离仿真、VMware 控制台、分区独立复算 |
| 手机 | 备份、应用包和已有解析结果 | 应用标识、版本、文件、业务记录和 MYOS 单机统计 |
| 服务器 | 磁盘、日志或导出的文件 | 分区边界、系统和时间记录 |
| 内存 | 与操作系统和符号相匹配的内存镜像 | Volatility 进程、系统信息、LovelyMem v3 报告 |
| 流量分析 | PCAP、PCAPNG 等离线捕获 | 数据包、协议、会话、对象与帧号 |
| 程序逆向分析 | 二进制、APK 和 IPA | 静态文件头、应用清单、组件声明和 DEX 类计数，保持样本不执行 |
| 综合取证 | 其余材料 | 文档、数据库、压缩包、图像、音视频、邮件及混合题 |

### 计算机镜像

计算机任务需要火眼仿真、VMware Workstation、经核对的取证启动盘及受信任的镜像登记。请先阅读 [仿真指南](docs/vm.md)。预检会核验已登记虚拟机的配置、挂载和差分盘。原挂载离线、配置变动或虚拟机正被使用时会停止并说明原因。首次授权创建和复用已有虚拟机都检查来源、差分盘与网络隔离。预启动或登录画面可以作为状态记录。隔离取证盘的分析结果不表示已经登录检材中的原系统。

火眼取证分析和仿真是两套独立服务。使用分析结果时，请先在火眼中打开对应案件。按[工具接入指南](docs/vendors.md)登记完整案件号后，插件每次从官方案件列表核对地址、检材路径和编号。火眼重启导致本地端口变化时，无需手改端口。

默认在任务前后计算完整镜像 SHA-256。只有文件身份和已登记的火眼绑定同时符合时，才可在本次任务勾选 **跳过整盘哈希**。此时核对拒写句柄、文件标识、长度和时间，原件摘要为空，不能据此证明整盘字节一致。题目要求的分区摘要、控制台画面、串口记录与产物仍须校验。

### 自动复核

- 选择 **手机** 或 **程序逆向分析**，导入单个 APK。组件版本可用 7-Zip 复读，类定义可用 baksmali 独立核对。静态清单不足以判断 SDK 的实际使用情况。
- 选择 **手机** 时，若已绑定 MYOS 手机检材，可分别核对文件、取证结果和应用索引的数量。索引条数不能代替手机已安装应用数。
- 在 **LovelyMem v3** 中加载同一镜像并开启本机 MCP，在 **工具 → 检查本机环境** 核对服务版本。选择 **内存** 后可自动识别已加载的 Linux 镜像。插件分页读取进程表，使用 Volatility 复核进程和内核版本。缺少证据的字段保留待查。并装多个版本时可通过 `vendors.paths.lovelymem` 指定 v3 程序。
- 在已绑定的内存报告目录做文字检索时，如果 v3 跳过了超长的单行 StarMem JSON，插件会尝试按字节续读并校验来源。原生检索和补查结果分开记录，避免把部分检索误判为没有命中。

所需的本机绑定、依赖和查询示例见[工具接入](docs/vendors.md)。原报告、检材和第三方软件的完整性标记均保持不变。

### 工具与模型

![按题型查找软件和具体操作](docs/preview-tools.png)

**工具** 页按实际软件列出操作。可按题型、产品名、操作或用途搜索，例如查「手机取证结果概览」定位 MYOS，或查「会话流」定位 LovelySpark。展开软件卡片可查看操作标识。目录本身无需先开案，不会读取检材。点击 **检查本机环境** 后再按状态筛选。已定位程序、能读协议或命令目录、在具体案件取得结果是三个不同层次。

主助手 `dsh-forensics` 提供 32 个工具，`dsh-forensics · 复核` 开放其中 29 个并限制修改。5 个产品适配器分别对应超级取证大师 MCP、弘连 CLI、LovelyCarve CLI、LovelySpark MCP 和 LovelyMem MCP。实际使用须有适用的本机程序、许可和对应检材。详见 [接入步骤](docs/vendors.md) 与 [调用约定](docs/tool-contracts.md)。

在会话或 **模型补充研判** 中可使用 DSH 已配置的本地或云端模型。模型需支持工具调用。向云端发送前先确认外发范围，题目、文件名、日志原文和工具输出都可能包含敏感内容。未经授权应留在本机。

### Skills

![查看技能和按题型筛选](docs/preview-skills.png)

**Skills** 页提供 129 张只读内置卡，其中 79 张默认加入 DSH 技能目录。其余卡片通过页面和 `dfir_skill` 按需查阅。可新建个人技能、另存一份内置技能，或从本机文件、文件夹、ZIP 导入。

1. 单个文件可选择 UTF-8 Markdown。批量导入只认 `SKILL.md` 和 `*.SKILL.md`，自动忽略隐藏目录、依赖目录、脚本与普通附件。ZIP 使用本机 Python 3.12 标准库在内存中读取，解释器沿用 `disk.python`，文件夹导入无需 Python。
2. 在预览中逐条核对正文、标题、标识、用途和分类。已有同名标识不会被覆盖，改名后可以重新勾选。确认导入后仅保存和启用选中项。如果操作中断，已保存的技能继续保留，未完成项留在预览中。
3. ZIP 最大 8 MiB，支持不加密的存储或 Deflate 格式。文件夹最多 8,192 个文件，ZIP 最多 8,192 个条目。每批最多 256 份技能、原文合计 4 MiB，跳过非技能文件。含越界路径、链接、重复路径或损坏技能的 ZIP 会被拒绝。

- 个人技能保存后默认启用。可以编辑、停用、再次启用、导出或确认删除。并发编辑会校验版本。冲突时请保留草稿，核对最新内容后再保存。
- 标识符使用小写字母或数字，以单个短横线分隔各段，总长 1–64。正文最多 64 KiB，导入文件最多 80 KiB。当前用户最多保存 256 张个人技能。
- 已启用的个人技能会出现在原生技能目录、`dfir_skill` 检索和相应题型推荐中。保存技能不会执行脚本、加载链接内容或修改允许读取的检材。
- 个人库位于 `%USERPROFILE%\.dsh-forensics\user-skills.sqlite`，与插件版本目录分开。导出 Markdown 可在他处导入，勿填入个人密钥或案件原文。

## 诊断与回滚

```powershell
node tools/doctor.mjs
node tools/vendor-doctor.mjs
```

诊断把程序定位、协议探测和实际案件结果分开。安装器不会安装第三方依赖。使用本仓库的离线安装器时，可按需要执行下面的一条命令。历史包与证据记录会保留。

```powershell
node tools/install.mjs --profile $profilePath --rollback
node tools/install.mjs --profile $profilePath --uninstall
```

若通过 DSH 的插件页或 CLI 安装，请使用同一渠道升级或移除。参与开发请阅读 [验证指南](CONTRIBUTING.md)。代码授权见 [MIT](LICENSE) 与 [第三方声明](THIRD_PARTY_NOTICES.md)。

## English

**dsh-forensics** is a local evidence review plugin for DeepSeek Harness on Windows. Import a question sheet, select evidence, and inspect individual results and references. Computer tasks require an authorized BootMagix and VMware setup. The other six categories use local readers. The plugin includes a separate reviewer preset, an editable personal skill library with ZIP and folder import, and verified-only answer export.

Use the DSH plugin manager or run the offline installer above. The user interface and built-in method cards are in Chinese. Commercial applications, licenses, model weights, guest media, and case data are not included. Keep sensitive evidence local unless you have permission to share it with the selected model provider.
