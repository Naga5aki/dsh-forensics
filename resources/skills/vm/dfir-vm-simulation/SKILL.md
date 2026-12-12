---
name: dfir-vm-simulation
description: "从计算机镜像通过 BootMagix 火眼仿真建立 VMware 来宾。先用 dfir_vm preflight 核对已登记镜像、火眼 Master 和 VMware，保留原账户，禁用联网与共享。"
---

# 从计算机镜像通过 BootMagix 火眼仿真建立 VMware 来宾

先用 dfir_vm preflight 核对已登记镜像、火眼 Master 和 VMware，保留原账户，禁用联网与共享。directReadOnly 为 true 时核对绑定标识，复用已有仿真。需要确认原系统画面用 capture，挂起取图后恢复，遇到认证界面不可推断已登录。solve 在同一台隔离 VM 中启动已校验的取证盘，读原盘未加密区域。普通副本才按磁盘和分段顺序 create、start、status。任务中断先查 dfir_job，不重复创建。记录 VMX、来源、变化、关机和恢复状态。

仅处理本案登记的派生虚拟机。每次恢复先核对案件、VMX、可用 UUID 和来宾身份。区分开机前原始事实与复现后变化。记录生成时间、来宾时钟偏移和操作影响，产物回传本案并校验哈希。

本路线所需的能力为 bootmagix.cli、vmware.control。调用前查本机能力与真实参数。缺项时可复查已有离线材料，并保留尚未完成的工具验收。
