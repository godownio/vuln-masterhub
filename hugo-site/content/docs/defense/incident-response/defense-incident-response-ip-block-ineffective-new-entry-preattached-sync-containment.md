---
id: defense-incident-response-ip-block-ineffective-new-entry-preattached-sync-containment
title: 封禁攻击 IP 未打断攻击：新入口已提前接入（02:08:52 新 IP 已在日志 → 02:08:57 主力 IP 403 → 02:09:02 新 IP 注册 200），应急须 IP 封禁 + 账号冻结/会话失效/接口限流/提现暂停同步处置并排查新增管理员
type: scenario
domain: defense
path: defense/incident-response
technique: ip-block-new-entry-preattached-sync-containment-admin-recheck
tags:
- defense
- incident-response
- containment
- ip-block
- session-invalidation
- admin-account
cve: []
severity: high
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/incident-response/defense-incident-response-ip-block-ineffective-new-entry-preattached-sync-containment/
draft: false
kb_aliases:
- 封 IP 后秒级换 IP
- 新入口提前接入
- 封禁 IP 只是临时止血
- 联动封禁 账号冻结 会话失效
- 封禁未打断攻击
- 应急排查 新增管理员
---

## 一句话结论

应急时只封当前主力 IP 挡不住已经准备好的后续通道：本案封禁时刻 02:08:52 日志里已出现新的国内 IP，02:08:57 原主力 IP 才连续 403，02:09:02 新 IP 调用注册接口已返回 200——「秒级换 IP」其实是新入口提前接入。封 IP 只能作为临时止血，必须同步做账号冻结、会话失效、接口限流、提现暂停，并排查攻击者新增的管理员账号与持久化通道。

## 原理

- **时间线证据**：02:08:52，一个国内 `139.*.*.*` 地址已出现在请求记录中（`/actuator/health` 等）；02:08:57 起原主力 IP `159.203.30.77` 连续返回 403；02:09:02 起该国内 IP 调用注册接口返回 200。说明封禁动作发生时，攻击者的替代入口早已接入。
- **封禁后的新入口行为**：02:08 到 19:12，该国内 IP 共发起 6,742 次请求，其中凌晨 2 点这一小时 4,045 次：`register` 无鉴权建号成功 52 次；`file/downloadZip` 请求 182 次、大部分返回 200；小程序文件及回调接口扫描 5,000 余次；继续测试 `test/run`、Nacos 控制台和 API 文档等路径；服务端出现 2,910 次 500 和 2,326 次 502。这些错误码反映服务异常，不能直接等同于新的入侵成功；后续回调接口扫描未造成新增资金损失。
- **访问日志的边界**：文件下载接口是 POST，访问日志只能证明请求发生及返回状态，无法据此确认具体下载了哪些文件，还需请求体、应用审计、文件访问记录和存储侧日志。
- **持久化不能漏**：主力 IP 在 9 月 27 日 02:49 调用 `/admin/init/user/register` 创建两个后门管理员账号（并有管理员列表查询，返回 200 393056 字节）。即使原登录口令被修改、已有会话被清理，攻击者仍可利用新增账号再次进入后台。应急处置因此不能只封 IP 和改弱口令。
- **为什么封 IP 不够**：人工封 IP 赶不上自动化切换；「封 IP 仍有必要，但只能作为临时止血动作。账号、会话、设备、接口和资金操作如果没有同步处置，攻击者仍可从其他入口继续。」

## 触发条件

- 已确认攻击者在进行自动化/多 IP 活动（如 AI 辅助攻击、多 IP 分工），且有可核查的访问日志。
- 应急响应中已封禁当前主力 IP 或准备封禁。
- 具备账号/会话管理、接口与资金操作的控制面（可冻结账号、失效会话、限流、暂停提现）。

## 利用步骤

1. **封禁前先查是否已有其他来源在活动**：核对封禁动作前后的秒级日志（本案 02:08:52 新 IP 已出现，02:08:57 主力 IP 才 403），判断是否有替代入口提前接入。
2. **封 IP 同时执行联动动作**：账号冻结、会话失效、接口限流、提现暂停，并保留人工复核入口。
3. **排查新增管理员与持久化通道**：核对 `/admin/init/user/register` 等管理员创建/列表调用（本案 02:49 新增 2 个后门管理员、管理员列表 200 393056 字节）；检查新增账号、权限、计划任务/服务等。
4. **持续监控封禁后的新 IP**：统计请求量、注册成功次数、下载接口与回调接口扫描、5xx 数量（本案 6,742 次请求、register 成功 52 次、downloadZip 182 次、回调接口 5,000+ 次、500×2,910 / 502×2,326）。
5. **POST 下载类接口的实际内容**不能只看访问日志，要结合请求体、应用审计、文件访问记录与存储侧日志。
6. **复盘**：不要只改弱口令、只封 IP；同步资产收敛、接口鉴权、业务复核与自动化联动封禁。

## PoC

无 PoC（防御处置卡）。以下为原文封禁时刻的最小日志序列（脱敏）：

```text
# 封禁时刻日志序列
02:08:52  139.*.*.*        GET  /actuator/health                 401 118  "curl/7.29.0"
02:08:57  159.203.30.77    GET  /                                 401 103  "curl/7.88.1"
02:08:58  159.203.30.77    GET  /                                 200 2328 "curl/7.88.1"
02:09:02  159.203.30.77    POST /api/paasbase/system/user/login   403 153  "Mozilla/5.0"
02:09:09  139.*.*.*        POST /admin/init/user/register        200 1316 "curl/7.29.0"
02:09:10  159.203.30.77    GET  /v3/api-docs                      403 153  "curl/7.88.1"
# 封禁后 02:08–19:12 国内 IP：6,742 次请求（凌晨 2 点 4,045 次）；
# register 成功 52 次；file/downloadZip 182 次（多数 200）；回调接口扫描 5,000+ 次；
# 500×2,910、502×2,326
```

## 变体与关联

- **关联**：[[defense-forensics-ai-assisted-attack-access-log-multi-ip-role-division]]（本案日志判读与多 IP 分工）、[[defense-incident-response-same-entry-multi-stage-infra-rotation]]（同一入口多轮利用与基础设施切换关联分析）、[[defense-incident-response-threat-intel-ip-attribution-dshield-socket-pivot]]（IP 溯源）、[[web-generic-auth-unauth-user-create-admin-takeover]]（未授权管理员创建接口）。
- **变体**：攻击者也可能不换 IP 而是换账号/换会话/换接口；封禁动作若只覆盖 IP，同样挡不住已准备好的账号与凭据。
- **边界**：日志只能证明请求发生与状态，不能证明下载内容（需请求体/应用审计/存储日志）；500/502 是服务异常，不能等同于入侵成功。

## 检测与防御

- **检测**：封禁动作后持续比对新出现的来源 IP、UA 与注册/登录成功记录；监控管理员创建接口与管理员列表调用；对无鉴权注册接口的批量成功建号告警。
- **防御**：自动化联动封禁（IP 封禁 + 账号冻结 + 会话失效 + 接口限流 + 提现暂停）；应急同步排查新增管理员与持久化通道；账号口令与会话一并清理；资产收敛与接口鉴权基线；日志统一留存并校准时间，先保存日志和关键现场再重启或清理。
