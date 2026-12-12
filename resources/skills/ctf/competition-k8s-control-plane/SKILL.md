---
name: competition-k8s-control-plane
description: "对齐 Kubernetes 审计、对象与控制器事件。按 auditID、命名空间、对象 UID、resourceVersion 和响应阶段核对。"
---

# 对齐 Kubernetes 审计、对象与控制器事件

按 auditID、命名空间、对象 UID、resourceVersion 和响应阶段核对。区分用户发起请求、准入决定、对象落库和控制器后续更新。同名重建对象必须分段统计。

仅使用已提供的日志、配置快照和审计导出。将请求、授权决定、业务执行和持久化结果分开记录。以请求号或对象版本关联，避免把不同租户、不同时间或不同处理层的事件误并。
