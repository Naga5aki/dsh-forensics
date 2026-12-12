---
name: competition-bundle-sourcemap-recovery
description: "从离线前端包映射源文件与行号。核对 bundle 的构建标识、sourceMappingURL 与已有 map 的 file 字段。"
---

# 从离线前端包映射源文件与行号

核对 bundle 的构建标识、sourceMappingURL 与已有 map 的 file 字段。只有 sourcesContent 或明确提供的对应源码才能支持原文还原。用相邻映射点核验生成列与源列，记录缺失模块。

仅对已提供的文件做离线静态分析。先核对样本哈希、体系结构与版本。记录文件偏移、虚拟地址或方法签名及上下文。反编译器的变量名和类型是推测，关键判断回到指令、常量或清单核实。
