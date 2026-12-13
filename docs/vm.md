# 火眼仿真与 VMware 来宾取证

## 计算机题的必经步骤

dsh-forensics 页面与主助手均要求本案先通过只读预检，再执行一次真实的断网仿真。当前只读入口接受一个已登记的镜像。已有火眼绑定时复用同一差分虚拟机，核对 VMX、磁盘链和来源，保留原账户。一次真实开机产生新的任务编号和随机标识。旧截图或重放不能满足本轮要求。启动失败时停止，不自动转为静态做题。预检通过和仿真成功是不同状态。

工具页检出火眼主服务，仅说明本机环境可用。计算机题还要按当前检材预检。已绑定的虚拟机必须通过任务记录、断网配置、只读父盘、差分盘、挂载长度、首扇区和占用检查。预检只读，不开机，正式执行时重新核验。

如果 Workstation 显示已关机，但插件仍提示占用，请先核实没有运行任务，再关闭该虚拟机的标签页。保留火眼挂载和其他虚拟机，等待 VMware 自行释放锁后重试。不要手动删除锁文件。

核对休眠状态时，插件会尝试按取证启动盘的固定字符网格读取分区号、交换区签名和状态。只有唯一且完整的记录与来宾报告吻合时才确认该字段。识别冲突会保留，截图只辅助核对。

如果火眼重启后提示原挂载离线，请从火眼仿真客户端定位**同一台**虚拟机，核对镜像后恢复原挂载。待虚拟机关机且磁盘不再占用后，重新执行预检。若提示配置变动，先确认原 VMX 与原差分盘链，勿手动改写父盘路径或用其他镜像替代。此时插件不会重复创建仿真机或自动改用静态答题。

页面上的「跳过整盘哈希」默认关闭，仅在本次明确勾选后生效。只有现有火眼绑定及文件元数据同时匹配才能跳过。登记命令会在本机受信配置保存文件身份，迁移旧绑定时须先核对历史检材记录。勾选后本次整盘 SHA-256 为 null，界面和报告注明未计算。依赖整盘摘要的第三方接口可能无法用于这次任务。核验整盘内容时请恢复默认选项。分区摘要、虚拟机画面、串口事件和证据产物仍按原规则校验。只读锁覆盖整个 dsh-forensics 任务，不能以元数据比对替代完整性证明。


先以当前会话登记题单和检材，再调用 dfir_vm 的 preflight。插件有两条路径。普通多盘与分段镜像按顺序制作工作副本。对于经操作者单独登记的原件，插件可以使用 Windows 拒写句柄和经核验的 VMware 写时复制链。完整校验路径要求完整路径和 SHA-256 同时匹配，不会把整块盘加入允许列表。

## 首次准备

需要本机已授权的火眼仿真和 VMware Workstation、可执行的 `vmrun`、火眼 Master 及 Python 3.12。先按 [工具接入](vendors.md) 配置程序位置。可在 `settings.json` 的 `disk` 下指定 `python`、`library` 和 `parserRoot`。`library` 是本机受信任的 libewf 动态库，`parserRoot` 存放已安装的 Python 解析模块。

取证启动盘由操作者单独准备。`tools/build-verifier.py` 支持固定版本的 Debian 12 amd64 测试介质。它验证两份输入的固定摘要，核对分区布局，使用 WSL 中的 debugfs 在专用的派生镜像中安装只读采集程序。仅可在专用于构建的介质位置执行，不能把案件原件用作输入。

- 在已有的 `media` 目录放置匹配脚本中 `ARCHIVE` 的 `debian-12-generic-amd64.tar.xz`，以及解出的、符合 `SOURCE` 的 `disk.raw`。请核对 [Debian 镜像存档](https://cloud.debian.org/images/cloud/bookworm/) 的来源和版本。目录中的 latest 可能已经改变。不要跳过脚本的版本与布局校验。
- 同级 `py` 目录包含 `dissect` 下的 `util`、`ntfs`、`regf`、`cstruct`、`eventlog`，以及 `defusedxml`。使用与本机 Python 兼容且已确认许可的依赖，不将构建后的镜像放入插件包。
- 运行 `python -I -B tools/build-verifier.py C:\Lab\media kali-linux`，将示例路径和 WSL 发行版替换为实际值。检查 `verifier-build.json` 及 `verify-debian.img` 的 SHA-256。在正式使用前，以已知结构的合成镜像验证启动、只读保护、关机与配置恢复。

### 单镜像登记清单

在已有的用户配置目录 `%USERPROFILE%\.dsh-forensics` 存放本机设置。可将下列结构另存为私有的 `operator.json`。替换所有示例值。摘要均采用小写十六进制。`allowCreate` 仅授权在指定输出位置生成该检材的仿真。`allowBoot` 控制原系统启动观察，默认应按授权范围设置。

```json
{
  "file": "C:/Lab/source/computer.E01",
  "sha256": "已经核对的容器文件摘要",
  "outputRoot": "C:/Lab/results",
  "parserRoot": "C:/Lab/py",
  "verifier": {
    "file": "C:/Lab/media/verify-debian.img",
    "sha256": "独立取证启动盘摘要"
  },
  "cliSha256": "本机火眼命令行程序摘要",
  "masterSha256": "对应服务程序摘要",
  "prefetch": false,
  "allowCreate": true,
  "allowBoot": false
}
```

先运行 `node tools/configure-local.mjs --manifest operator.json`，确认路径、授权和预检结果。核对无误再加 `--apply`。避免登记整块盘或根目录。预先生成的虚拟机需另提供本插件生成记录中的 `id`、`jobSha256`、`baseSha256`、`vmxSha256`、`firstSector`。缺少来源证明的虚拟机不能直接用作已绑定任务。重新指定已有绑定时先核查差异与备份。

没有现有绑定时，本机预检和受保护的创建过程要核对系统记录。无法识别受支持的系统就停止。不要把不明虚拟机登记为本案的派生机。再次使用已有绑定时仍会核对来源、引擎、VMX 和磁盘链。

## 单盘原件与隔离取证盘

1. 本机操作者用 tools/configure-local.mjs 的 --manifest 参数预检专用清单。确认现有输出位置、解析器目录、火眼及 Master 程序摘要、取证启动盘、虚拟机和回执摘要。加 --apply 才会写入用户主目录下的 .dsh-forensics/settings.json。配置保留旧值和变更前备份。清单和取证盘均在分发包外。模型无法扩展允许范围。
2. 打开单文件案件，preflight 返回 directReadOnly、ready、network 和 vmId。已有绑定时复用原 VM。若明确允许创建，火眼使用 keep、禁用网络和自动启动。插件校验产品任务结果、账户操作告警、VMX、只读父盘及差分盘关系。与其他进程抢占、指纹改变或链条不符时停止。
3. 原系统的启动状态用 capture 观察。插件临时启动已停机的本案 VM，从 Workstation 的挂起状态读取绑定的控制台 PNG，检查尺寸、像素与校验值，恢复后结束本次运行。该方法会短暂暂停来宾。原系统要求输入凭据时保留画面，不修改账户，不向来宾输入密码。
4. 做题用 solve。临时替换的是派生 VM 的启动配置。已核验的 Debian 取证盘、查询盘和只读证据盘接入同一台断网 VMware 虚拟机。来宾核对容量和磁盘前缀，设置只读后检查各分区。仅回传允许的结构化字段。串口数据带本次随机标识和摘要，静态解析器再核对分区、系统注册表及日志。保留截图与来源，关机后还原启动配置并复查摘要。运行中不要手动切换 VM、断开火眼映射或卸载原件。
5. 使用 background 和每次操作唯一的 requestId。dfir_job 的 status 查看进度，output 取结果。原请求编号可用于识别重试。dfir_guest 的 last_screen 返回本案最近一张已核对截图，screenshot 只返回活动任务已采集的画面。取证盘画面不表示已经登录原系统。review_run 只接受本机操作者预先固定的 nonce 和回执，校验查询盘、日志、摘要、来源及截图，输出标为回放。
6. solve 的 partition 为 0 时只做元数据采集。省略时，题目中的设备名唯一命中 Windows 系统才自动选取完整分区做 SHA-256。正整数显式指定 GPT 或 MBR 分区编号。远程连接来源需多个事件吻合。识别被控端时还要核对本机租约，多地址、有静态网卡或时间不符时不得据此定案。Linux 的休眠和阵列判读要求来宾 blkid 与静态字节一致。只登记候选，不覆盖已有答案。缺证据时不猜。
7. 完整分区需与 dfir_mount 的 partition_sha256 复算。严禁将 E01 文件、整盘解包字节、GPT 完整分区、NTFS 可用簇四种口径混用。截图仅作佐证，按 dfir_artifact 取回原文，dfir_verify 复核，dfir_submission 只在本机导出。

以下示例前两行调用 dfir_vm，中间两行调用 dfir_job，最后两行调用 dfir_guest。将示意编号替换成本次返回值。

~~~jsonl
{"action":"preflight","disks":[[0]]}
{"action":"solve","partition":0,"background":true,"requestId":"case-metadata-001"}
{"action":"status","jobId":"任务编号"}
{"action":"output","jobId":"任务编号"}
{"action":"last_screen","vmId":"虚拟机编号"}
{"action":"read_screen","vmId":"虚拟机编号","jobId":"已完成的任务编号"}
~~~

read_screen 会先核对任务、帧来源、图像大小和 SHA-256，再由本机 Tesseract 识别。省略 jobId 取最近一帧，同一台虚拟机经历不同启动阶段时建议指定编号。authentication_prompt 表示原系统提出认证要求，此时不发送输入。offline_verifier 是从取证盘启动的独立来宾。match、different 和 unreadable 分别表示画面与回传内容一致、不一致和无法确认，不能据此自动确认答案。用结构化回执和独立解析结果复核分区摘要、RAID 等字段。

取证盘显示标准 8×16 字符时，插件再按字符格逐个匹配固定字形指纹，独立读取 RAID 数字和摘要行。先识别画面，再比较回执。reader 为 console-8x16 时，tesseractState 保留通用 OCR 的原始判断。遇到未知字形、重复标签或不兼容的图像格式，不补写字符。两种识别都不能用作独立证据。

本机已实测火眼生成 VMware 实例、预启动画面采集、独立只读取证盘启动、完整分区摘要、串口回传与 VMX 还原。原系统在预启动阶段要求认证。原系统桌面登录、应用操作及 SSH 传输需另外验收。

## 普通副本的调用顺序

1. 先用插件打开案件，分段文件各自登记为检材。用 dfir_vm 的 preflight 检查设备和空间。磁盘索引从零开始，按证据登记顺序定位。disks 为 [[0,1],[2]] 表示第一、二项是系统盘的 E01、E02，第三项为独立数据盘。单文件案件可省略 disks。
2. 同一组 disks 传给 create。火眼仅收到工作副本路径。启动文件的默认名字是 vm.vmx，虚拟机的显示名是插件随机生成的 dfir-UUID。未取得成功终态、启用账户处理、厂商返回的目录与本案不符，均不会登记可启动实例。list 的 pending 项需要先核实厂商任务，不要自动重复提交。
3. 用返回的 vmId 调用 start，再调用 status。插件限定启动本案的 VMX，实例检查包括路径、显示名、可用 UUID/MAC、虚拟磁盘和网卡模式。其余 VMware 实例不显示在插件列表。仅报告正在运行不代表来宾可查询。使用 dfir_guest 的 probe 查询 Tools、来宾通道和已允许导出的文件 ID。
4. 来宾 exec 接受 query 为 hostname、os、time 或 processes。命令由插件固定，Linux 仅列 PID、父 PID 和进程名。pull 接受 fileId，从当前 VM 的只读映射中选择一个文件。来宾不接受自由命令、上传、任意地址或明文密码。截图请调用 screenshot。
5. 需要桌面交互时，在已绑定的 VMware 控制台中打开目标来宾，打开本机 console 设置，再调用 screenshot。使用返回的 frameId 调用 ui_action，input 允许 click、tab、up、down、left、right、pageup、pagedown。click 还需要按原图像素给出 x、y。每帧仅可使用一次，60 秒内有效。重新核对返回的下一帧是否出现期望结果。控制台桥只向目标子窗口发送消息，不会移动宿主鼠标，也不会自动切换窗口。应用若不接受鼠标消息、画布无法读取或用户切换了标签，须在本地检查界面。
6. checkpoint 记录 VM 绑定和当前状态，resume 重新查询原 VM 的开机情况，不重放操作，也不滚回磁盘。结束时 stop 对登记的 VM 发送 soft 停机并复查。若来宾不能正常响应，任务会显示未确认，插件不强制杀进程。保留工作目录供复核。

## 受信任的本机配置

以下是传给运行时的 settings.vm 服务端配置示例。模型不能通过工具调用修改设置。路径、指纹、用户和地址均须来自本机实测，示例占位值不能用于运行。

~~~json
{
  "vm": {
    "network": "none",
    "console": false,
    "verifiedKeep": [
      {
        "cliSha256": "已验证的火眼 CLI 的 SHA-256",
        "masterSha256": "已验证的火眼 master 的 SHA-256",
        "systemDisk": ["已核实账户保留行为的系统盘第 1 段 SHA-256"]
      }
    ]
  }
}
~~~

程序优先查找标准的 Program Files 安装目录，非标准安装可用 vm.bootmagix 和 vm.vmrun 指定已信任的绝对路径。preflight 返回的 cliSha256 和 masterSha256 标识安装文件，不能代替账户保留验证。当前火眼附带说明指出，部分系统即使请求保留账户仍可能自动修改来宾。应先在独立副本上由管理员确认相同厂商版本与系统盘的保留行为。仅对确认过的组合录入 verifiedKeep，分段顺序与 disks 首组一致。无法确认时保持该项为空，返回 VM_KEEP_UNVERIFIED。插件始终请求保留账户，关闭自动启动和安装 OpenSSH。遇到账户选择、自动修改提示或结果不明时，插件拒绝继续启动。来宾电源开启和厂商启动修复都可能改变工作副本。

若需要 SSH/SFTP，在创建前设置 network 为 hostonly，并为已登记 VM 配置专用的本地凭据引用。仅使用已有的 SSH 服务和既有授权，不修改来宾登录机制。未开启网络时可使用 VMware 控制台。vm.guests 中每个键都是创建时返回的 vmId。下例展示该键对应的值。

~~~json
{
  "os": "linux",
  "uuid": "从本案来宾 probe 取得的 32 位 UUID",
  "mac": "本案来宾网卡的 MAC",
  "address": "192.168.173.5",
  "port": 22,
  "adapter": "VMware Network Adapter VMnet1",
  "user": "已授权用户",
  "hostname": "已核实的主机名",
  "knownHosts": "C:/受保护的本地配置/本虚拟机的主机公钥记录",
  "identityFile": "C:/受保护的本地配置/已授权的私钥文件",
  "files": { "application_log": "/var/log/example.log" }
}
~~~

os 可选 linux 或 windows。识别来宾地址时先核对 VMware Tools 的结果。Tools 没有提供地址时，核对已登记的仅主机适配器上已有的邻居记录及其 MAC。没有可信记录则停止，不扫描网段。SSH 必须通过已绑定的主机公钥、指定密钥和主机名校验，需具备非交互式身份验证条件。文件路径采用远端 SFTP 绝对路径，Windows 路径遵循该来宾的 SFTP 映射。打开 console 后，必须能识别 vmware.exe 的前台窗口、精确的虚拟机标题和唯一可见的 MKSEmbedded 或 MKSEmbeddedWindow 画布。关闭时仅尝试 vmrun captureScreen，不提供可操作的界面帧。

## 证据与限制

- 当下接受本地自包含的 raw、dd、img 及 E01/Ex01 数字段镜像。检查同目录中的连续分段，单段 EWF1 批量读取会校验节描述符、索引与数据块，其他受支持格式使用本机 libewf。存在外部依赖或父盘的虚拟磁盘应先由受信任的工作流程形成独立副本。磁盘空间预检仅覆盖复制与最小预留量，不推算厂商写层未来增长。
- 普通副本的机器目录位于 workRoot/.dfir-vm 下，受案件约束。captures 下的产物和 provenance.json 记录来宾来源、时间、SHA-256、证据索引和变更。仿真中的文件、时间、进程和截图属于运行态结果，不能直接冒充原镜像在采集时的事实。取证程序返回的账户或口令字段不会写入事件日志。
- 命令和传输可用性依赖来宾既有授权及可验证的通道。Windows 控制台需要交互桌面，启动窗口的进程权限、名称、标题、控件类别及渲染方式都可能影响识别。显卡加速画布有可能返回黑屏。操作后应检验新帧，不能只凭消息已发送判定成功。
- 为避免错误关联，软件重启以后仍保留工作记录。中断留下的 pending 项或 VM_RESOURCE_BUSY 必须先确认原来任务已终止和厂商状态。插件不会自动删除任何虚拟机、工作副本或其他会话的锁。checkpoint 用于恢复绑定，暂不管理 VMware 快照。
