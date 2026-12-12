---
name: dfir-windows-host
description: "核验 Windows 用户、注册表及执行痕迹。用 ProfileList 将 SID 映射到用户目录，按 SYSTEM 的 Select 核对实际 ControlSet。"
---

# 核验 Windows 用户、注册表及执行痕迹

用 ProfileList 将 SID 映射到用户目录，按 SYSTEM 的 Select 核对实际 ControlSet。核查 EVTX 事件记录号、登录会话和源字段。Amcache、Shimcache 的出现仅构成线索，需结合 Prefetch、执行日志或其他独立证据判断是否运行。

记录主机、采集时间、用户和时区。先按对象 ID 或业务键串联不同来源，再排时间线。核对时钟漂移、启动会话、日志轮换和保留窗口后再判断缺失。用离线副本复查关键字段。
