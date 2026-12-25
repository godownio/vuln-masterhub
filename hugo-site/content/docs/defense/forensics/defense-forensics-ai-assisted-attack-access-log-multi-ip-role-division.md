---
id: defense-forensics-ai-assisted-attack-access-log-multi-ip-role-division
title: AI/Agent 辅助攻击的访问日志判读：默认脚本 UA 占主力 + 读前端 JS→测 Swagger→接口模糊测试的连续决策 + 多 IP 分工（扫描爆破/业务操作/漏洞探测）+ 响应长度筛选与按放款反馈调金额的闭环
type: scenario
domain: defense
path: defense/forensics
technique: ai-assisted-attack-access-log-multi-ip-role-division-feedback-loop
tags:
- defense
- forensics
- log-analysis
- ai-assisted
- access-log
- user-agent
- multi-ip
- incident-response
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/forensics/defense-forensics-ai-assisted-attack-access-log-multi-ip-role-division/
draft: false
kb_aliases:
- AI 辅助攻击 日志判读
- 多 IP 分工 日志识别
- 默认脚本 UA aiohttp urllib curl
- norma UA 一次性出现
- 读 JS 后测 Swagger API 文档
- 响应长度筛选 爆破结果
- AI 攻击判读边界
---

## 一句话结论

判读一次入侵是否有 AI/Agent 参与，不能凭单个 UA 或一次高并发就贴标签，要看整段行为链：默认脚本 UA（Python aiohttp/urllib、curl）占主力请求量、先读前端 JS（约 622KB）再连续探测 Swagger/API 文档、随后对接口做模糊测试并据返回调整下一步、用响应长度筛选爆破结果、按放款失败反馈调整金额；多个 IP 按角色分工（扫描/爆破/漏洞探测 IP 与带 Chrome+小程序内置浏览器 UA 的业务操作 IP）。同时要写明判读边界：UA 可伪造、日志只能说明自动化特征，不能据此认定全流程无人（创建后门管理员、准备收款资源仍可能是人工决策）。

## 原理

- **UA 分布是入口线索**：主力 IP `159.203.30.77` 约 152.5 万次请求（占已统计总量 35%），UA 统计为 `Python/3.12 aiohttp/3.14.3` 约 146.2 万、`Python-urllib/3.12` 约 3.56 万、`curl/7.88.1` 约 1.09 万、`python-requests/2.34.2` 约 7.9 千，另有 `Mozilla/5.0 (log4j-review)` 47 次、Nmap Scripting Engine 8 次；`norma/0.4` 只在首条 `GET /` 出现一次（来自 norma SDK，其他工具也可能调用，只能作框架识别辅助线索）。AI Agent 未专门伪装 UA 时通常会直接保留 Python、curl 等客户端特征；UA 本身不能定性，但与后续连续行为结合后参考价值高。
- **连续决策链**（时间线，北京时间）：20:29:30 首次 `GET /`（UA 由 `norma/0.4` 切为 `curl/7.88.1`）→ 20:29:35 读 `/js/index.js`（200，622,041 字节）与 CSS 等静态资源 → 20:30:25~30 连续探测 `/swagger-ui/index.html`、`/v2/api-docs`、`/v3/api-docs`、`/api-docs`、`/.git/config`、`/.git/HEAD`（均 404）→ 20:40:03 `POST /api/statistics/user/total` 200，13,582,176 字节（约 13.58MB）未授权接口，距首次请求 10 分 33 秒 → 21:01 起对验证码/登录接口模糊测试（占位手机号、连续验证码、不同参数组合），22:17:19 首个账号爆破成功（密码 123456），共 8 个账号被相同弱口令攻破。读 JS 提取路由/接口/参数、再按技术栈选测试路径，体现的是连续任务规划而不是固定字典。
- **响应长度筛选**：短信登录失败响应长度 67、成功 4,597；POST 接口不能只看 URL，要把状态码、响应长度和响应内容放一起筛，长度明显偏离失败基线的即优先排查对象。
- **多 IP 角色分工**：`159.203.30.77`（某海外云机房，扫描、爆破、接口探测、数据获取及 WebShell 尝试）；`207.57.190.11`（某国际线路，3,249 次请求，Chrome 与小程序内置浏览器 UA，登录后台操作余额、审批和提现）；`27.102.115.211`（韩国机房，4,582 次请求，Log4Shell、Nacos 等漏洞探测及 DNSLog 回连验证，`${jndi:ldap:...}`、`${jndi:rmi:...}`、`${jndi:dns:...}` + 按目标定制的 DNSLog 域名）；`207.57.185.123`（与 207.57.190.11 同网段，第二轮提现接替）。多个 IP 分别承担自动探测、漏洞扫描和业务操作，具备并行任务分工特征，但是否属于同一框架仍不能仅凭日志确认。
- **反馈闭环**：提现时按放款失败原因调整金额（单笔超额 → 收款日限额 → 未查询到实名 → 未绑定工卡 等返回信息成为下一轮输入）；把返回结果转成后续策略，形成「测试—反馈—再测试」循环。
- **判读边界**：文中反复强调不能靠一个 UA 或一次高并发请求就贴上「AI 攻击」标签；「自动化攻击不等于完全自主攻击」——后门管理员账号的创建、收款资源准备和线下资金处理更可能包含人工决策；日志也无法说明攻击者白天做了什么（只看到活动减少）。

## 触发条件

- 防守方有 Web 访问日志（时间、来源 IP、URL、状态码、响应长度、UA），时间窗覆盖事件；日志时间已校准（本案为北京时间）。
- 能按 IP/UA/路径/响应长度聚合统计，并能访问应用审计、账号/管理员变更记录做交叉验证。
- 出现异常高频来源、默认脚本 UA 集中、或短时间内的接口探测/爆破/业务操作链。

## 利用步骤

1. **按 IP 统计请求量与 UA 分布**：`grep '<ip>' access.log | grep -oP '"[^"]*"$' | sort | uniq -c | sort -rn | head -15`，看是否以 Python aiohttp/urllib、curl、python-requests 等默认脚本 UA 为主；留意只出现一次的 UA（如 norma/0.4）与扫描器 UA（Nmap、log4j-review）。
2. **按时间线还原同一 IP 的路径序列**：是否先读前端 JS（大响应 `/js/index.js`）与静态资源，再测 Swagger/API 文档（404），随后接口模糊测试。
3. **找未授权/异常大响应接口**：如一次返回 13.58MB 的 `/api/statistics/user/total`——它给出的用户数据（手机号等）是后续爆破的输入；平台不同接口鉴权配置不一致（200/401/499 混现）。
4. **看爆破接口的响应长度分布**：失败 67 vs 成功 4,597，结合状态码与内容筛出成功请求。
5. **按 IP 角色分工归类**：扫描/爆破/漏洞探测 IP（含 JNDI/DNSLog 探测与定制 DNSLog 域名）与业务操作 IP（Chrome+小程序内置浏览器 UA，操作余额单/审批/提现）。
6. **找反馈闭环**：按放款失败原因调整金额、按返回结果调整下一步（测试—反馈—再测试）。
7. **找持久化**：`/admin/init/user/register` 等管理员创建/列表调用（本案 02:49 新增 2 个后门管理员、管理员列表 200 393056 字节），核对新增管理员与权限。
8. **核对封禁后是否已有新入口接入**：封 IP 前后秒级日志里出现的新 IP/新注册成功记录（本案 02:08:52 新 IP 已出现 → 02:08:57 主力 IP 403 → 02:09:02 新 IP 注册 200）。
9. **结论写法**：列出「日志特征 → 反映的能力」对应表，并写明判读边界（UA 可伪造、日志不能证明全自主、自动化 ≠ 无人值守）。

## PoC

```bash
# 主力 IP 的 UA 分布统计（原文做法，access.log 为脱敏示例格式）
grep '<ip>' access.log | grep -oP '"[^"]*"$' | sort | uniq -c | sort -rn | head -15
# 1462095 "Python/3.12 aiohttp/3.14.3"
#   33564 "Python-urllib/3.12"
#   10893 "curl/7.88.1"
#    8622 "Mozilla/5.0"
#    7949 "python-requests/2.34.2"
#      47 "Mozilla/5.0 (log4j-review)"
#       8 "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
```

```text
# 时间线片段（脱敏）
20:29:30  GET  /                          200 1024     "norma/0.4"
20:29:35  GET  /js/index.js               200 622041   "curl/7.88.1"
20:30:25  GET  /swagger-ui/index.html     404
20:30:26  GET  /v2/api-docs               404
20:30:27  GET  /v3/api-docs               404
20:40:03  POST /api/statistics/user/total 200 13582176
22:17:19  POST /api/paasbase/user/smsLogin 200 67（大量失败）/ 成功 4597
02:49:08  POST /admin/init/user/register  200 1316
02:49:36  POST /admin/init/user/list      200 393056
```

```text
日志特征                                   → 反映的能力
默认脚本 UA（aiohttp/urllib/curl）占主力    → 脚本化 Agent 直接调用工具（前提：未专门伪装 UA）
先读前端 JS，再测 Spring 接口文档，随后模糊测试 → 能按技术栈和返回结果调整下一步，不是固定字典
多 IP 分别承担自动探测、漏洞扫描和业务操作    → 并行任务分工特征（同一框架仅凭日志不能确认）
响应长度筛选爆破结果、按放款反馈调整金额      → 把返回结果转为后续策略（测试—反馈—再测试循环）
用户数据→弱口令→余额审批→提现连续推进       → 把单点漏洞组合成业务攻击链，压缩各环节时间
```

## 变体与关联

- **关联**：[[defense-detection-ai-pentest-agent-ua-env-behavior-fingerprint]]（AI 渗透智能体识别的 UA 强/弱标记 + 无头浏览器环境 + 行为特征三层指纹）、[[defense-forensics-access-log-attack-chain-tool-ua]]（access.log 按 UA 与路径还原攻击链）、[[defense-forensics-access-log-ip-url-graph-neo4j-cypher-trace]]（IP-URL 图追踪）、[[web-generic-payment-withdraw-limit-bisection-probe-batch-approval-cashout]]（本案提现限额试探）、[[defense-incident-response-ip-block-ineffective-new-entry-preattached-sync-containment]]（封禁未打断攻击的处置）。
- **变体/边界**：攻击者统一伪装 UA 时 UA 证据失效，需靠行为（路径多样性、响应长度筛选、业务反馈闭环）与环境指纹；日志无法证明「全流程无人」；多 IP 是否同一框架不能仅凭日志确认；访问日志只记 URL，POST 下载类接口的具体内容要结合请求体、应用审计、文件访问记录与存储侧日志。

## 检测与防御

- **检测**：对默认脚本 UA 集中、短时高频、读 JS 后集中测 API 文档、同一来源爆破等行为做告警；对「成功响应长度明显偏离失败基线」做关联；监测大响应未授权接口与管理员创建接口调用；封禁后持续比对新来源 IP/UA 与注册成功记录。
- **防御**：收敛公网暴露面（关闭不必要的 Swagger/API 文档、测试接口、Nacos 控制台、注册入口）；管理后台走 VPN/白名单/零信任；统一鉴权基线、限制公开接口返回字段与频率；高风险接口分别限速；资金操作独立复核；建立自动化联动封禁（IP 封禁 + 账号冻结 + 会话失效 + 接口限流 + 提现暂停）并保留人工复核。
