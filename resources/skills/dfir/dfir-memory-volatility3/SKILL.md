---
name: dfir-memory-volatility3
description: "用 LovelyMem 和 Volatility 复核内存镜像。用 dfir_mcp get_case_context 核对 LovelyMem 当前镜像、代次、系统和权限，再查 list_starmem_plugins。"
---

# 用 LovelyMem 和 Volatility 复核内存镜像

用 dfir_mcp get_case_context 核对 LovelyMem 当前镜像、代次、系统和权限，再查 list_starmem_plugins。仅提交 linux.info 或 windows.info，按 job_id 轮询 get_starmem_job。完成后按插件过滤 list_starmem_artifacts，用返回的 json_file 调 query_starmem_report，续页带 expected_sha256。在同一会话内，list_files 仅查 starmem 中与当前报告同名的文件，read_file 与 analyze_csv 可复核对应 JSON 和 CSV。核对来源标记、构建号、摘要和代次。将缓存命中、缺失字段、告警和 complete 分开记录。Linux 内核与 dfir_memory 的 banners.Banners 交叉核对。镜像不符时停用该通道，不自动卸载或清理。

以采集时刻、系统架构和符号版本为前提。保存插件名称、过滤条件、对象地址和父证据 ID。遇到缺页、符号不合或解析器报错时报告覆盖限制，不能把失败解释成对象不存在。

本路线所需的能力为 lovelymem.mcp、vol。调用前查本机能力与真实参数。缺项时可复查已有离线材料，并保留尚未完成的工具验收。
