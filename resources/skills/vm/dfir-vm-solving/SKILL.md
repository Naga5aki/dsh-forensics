---
name: dfir-vm-solving
description: "在 VMware 来宾截图、读取应用状态并回传证据。用 dfir_vm solve 配合 background 和唯一 requestId，在 VMware 来宾采集并回传结果。"
---

# 在 VMware 来宾截图、读取应用状态并回传证据

用 dfir_vm solve 配合 background 和唯一 requestId，在 VMware 来宾采集并回传结果。partition 置 0 只查元数据，省略时由题面设备名选系统分区做 SHA-256。用 dfir_job 查进度和完整输出，dfir_guest last_screen 取画面，read_screen 按 vmId 和 jobId 核对已保存截图。遇到 authentication_prompt 停止输入，offline_verifier 是取证盘。当 reader 为 console-8x16，须保留 tesseractState。截图与 OCR 不作独立证据，模糊或矛盾的字段回看结构化记录。review_run 只复核已登记的回执。按题核对注册表、RDP 事件来源和租约、分区边界、休眠、阵列与静态摘要。自动候选需独立复核。普通副本如有来宾通道，可用 probe 确认身份，按白名单查证并校验回传文件。

仅处理本案登记的派生虚拟机。每次恢复先核对案件、VMX、可用 UUID 和来宾身份。区分开机前原始事实与复现后变化。记录生成时间、来宾时钟偏移和操作影响，产物回传本案并校验哈希。

本路线所需的能力为 vmware.control、vm.guest。调用前查本机能力与真实参数。缺项时可复查已有离线材料，并保留尚未完成的工具验收。
