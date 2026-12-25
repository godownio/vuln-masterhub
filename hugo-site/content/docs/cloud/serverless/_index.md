---
title: Serverless
weight: 1
---

# Serverless

## 这层是什么

函数计算、事件注入与权限。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [AWS Lambda S3 触发器事件注入：可控 object key 进入 os.system，上传特殊文件名即执行命令](cloud-serverless-lambda-s3-event-key-command-injection/) | verified | high | 2026-11-15 |
| [AWS Lambda 绑定 VPC 后内网探测：/tmp 运行 kscan/fscan 扫同 VPC 的 EC2 并外带结果](cloud-serverless-lambda-vpc-internal-scan/) | verified | medium | 2026-11-15 |
| [SQS 消息属性注入 → Lambda 消费拼 SQL 的二次注入（含 event 参数枚举与 CLI v2 payload 编码）](cloud-serverless-sqs-lambda-second-order-sqli/) | verified | high | 2026-11-08 |
| [云函数 API 网关 WebSocket 消息中转反弹 shell：websocat 桥接 TCP，双端 ConnectionID 用数据库配对](cloud-serverless-apigw-websocket-reverse-shell-relay/) | verified | medium | 2026-11-17 |
| [云函数反连 VPS 搭 SOCKS5 隧道：本地 SOCKS5 代理触发函数、Forward Server 双向 socket 承载 TCP 长连接](cloud-serverless-scf-socks5-vps-reverse-bridge/) | verified | medium | 2026-11-17 |
| [用云函数当出口 IP 池：mitmproxy 插件把整条流量改写成 POST 到函数 URL，靠云厂商 NAT 出口绕过 IP 封禁与限速](cloud-serverless-function-url-mitmproxy-egress-ip-rotation/) | verified | high | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
