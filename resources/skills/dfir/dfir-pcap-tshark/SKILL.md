---
name: dfir-pcap-tshark
description: "用 LovelySpark 和 tshark 核验离线 PCAP。先核对 LovelySpark MCP 当前捕获文件与时间范围，选定协议、会话方向和最小事务。"
---

# 用 LovelySpark 和 tshark 核验离线 PCAP

先核对 LovelySpark MCP 当前捕获文件与时间范围，选定协议、会话方向和最小事务。用 tshark 对同一帧单独提取字段，重传按序列区间排除。对象哈希注明传输编码、内容解码和缺片情况，不能将截断导出当完整文件。

只分析本案捕获文件和导出物。注明抓包点、捕获开始与结束、时间偏差、截断和丢包。引用帧号、流号、方向和字段原值。存在重传或乱序时先按协议序号整理，再按题目要求的单位计数。

本路线所需的能力为 lovelyspark.mcp、tshark。调用前查本机能力与真实参数。缺项时可复查已有离线材料，并保留尚未完成的工具验收。
