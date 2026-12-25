---
id: web-generic-ssrf-blind-canary-sidechannel-internal-host-discovery
title: 盲 SSRF 验证方法论：用 canary 回连证明内网命中，结合状态码/长度/时间侧信道与 DNS 数据扩展内网主机
type: scenario
domain: web
path: web/generic/ssrf
technique: blind-ssrf-canary-sidechannel-verification
tags:
- ssrf
- blind-ssrf
- canary
- side-channel
- timing
- dns-recon
- altdns
- internal-network
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V952
  verified_at: '2026-11-18T04:46:32+08:00'
  notes: 已对照原文核对：canary 概念、XXE 错误差异、状态码/长度/时间侧信道、DNS/AltDNS 内网主机发现均与原文一致；图片仅先知社区 logo 无信息。方法论卡（SSRF README 允许总览/方法卡），dedup 无同链重复；未执行 PoC。
url: /docs/web/generic/ssrf/web-generic-ssrf-blind-canary-sidechannel-internal-host-discovery/
draft: false
kb_aliases:
- 盲 SSRF 验证
- SSRF canary
- SSRF 侧信道判定
- AltDNS 内网主机发现
- blind SSRF impact proof
---

## 一句话结论

当 SSRF 只能确认请求发出、读不到响应时，把内部 URL 指向一个自身会发起外连的服务（SSRF canary），或在带 XML 解析/错误回显的入口观察错误差异，就能把盲 SSRF 变成可判定的命中；再结合状态码、响应长度、响应时间三种侧信道，以及 DNS 数据源配合 AltDNS/massdns 枚举内部主机，可以把单点 SSRF 扩展成内网资产面。

## 原理

- **盲 SSRF 的判定问题**：服务端发出请求但响应不回显，攻击者能控制的只有目标地址和有限的观察面。要证明影响，必须让某个可观察事件依赖于"请求是否成功/命中了什么"。
- **SSRF canary**：选一个内网服务，它自身具备"向外部 URL 发起请求"的功能（另一个 SSRF、盲 XXE、开放重定向、Webhook 测试、图片/头像抓取等）。让入口 SSRF 请求它的这个端点，并把该端点要访问的地址指向攻击者 canary。canary 收到请求即同时证明三件事：入口 SSRF 可达该内部服务、该服务存在可被触发的出站请求功能、该服务能出网，可作为进一步 gopher/HTTP 链的跳板。
- **侧信道判定**：即使没有 canary，同一入口对可达与不可达目标的响应往往不同：
  - 错误信息：把 URL 交给 XXE 解析器时，`System.Xml.XmlException: Expected DTD markup was not found. Line 1, position 1.` 说明目标可达并返回了内容；`System.Net.WebException: Unable to connect to the remote server` 说明主机或端口不可达。
  - 状态码：在线资产返回 200 OK，离线资产返回 500 Internal Server Error。
  - 响应长度：响应体字节数随目标是否可达而变化。
  - 响应时间：开放端口快速建立连接，关闭端口因超时/重试明显变慢。
- **内部主机发现**：DNS 数据源常泄露内部记录。云环境中 ELB 常指向 VPC 内主机，例如 `livestats.target.com -> internal-es-livestats-298228113.us-west-2.elb.amazonaws.com -> 10.0.0.82`，从命名可推测 `es` 为 Elasticsearch 并直接作为攻击目标。用 AltDNS 对已收集域名做排列组合、massdns 批量解析，筛出解析到私网/内部 ELB 的主机，再把这些主机作为 canary 目标批量喷洒。
- **为什么成立**：盲 SSRF 的判定不依赖响应内容，而依赖目标行为。攻击者只要选对能被观察的行为（回连、报错、时延），就能把不可见的内网交互转成可见信号；canary 还把"是否存在漏洞"升级为"能访问什么、能进一步做什么"。

## 触发条件

- 存在服务端 URL 抓取/请求点，且攻击者不能直接读取响应（盲或半盲 SSRF）。
- 内网目标上存在一个会发起外连的功能（本服务或其他服务的 SSRF/XXE/Webhook/图片抓取/开放重定向）。
- 攻击者拥有可接收外连的 canary 主机（HTTP/DNS），或有可观察的错误/时延差异。
- 入口到内部服务网络可达；内部服务到 canary 出网可达（不要求入口本身能访问互联网）。

## 利用步骤

1. 在入口提交外部 canary URL，确认请求确实由服务端发出（DNS/HTTP 命中）。
2. 建立侧信道基线：对已知可达与已知不可达的内部地址各测一次，记录状态码、响应长度、响应时间的差异。
3. 从 DNS 数据源收集内部域名，用 AltDNS 生成变体、massdns 解析，筛出指向私网地址或内部 ELB 的主机名。
4. 对候选主机和常见端口喷洒 URL，用侧信道判断存活与协议；结合默认页/错误页指纹识别服务。
5. 找到带"拉取外部 URL"功能的内部服务后，按对应产品的 canary 端点构造请求，让入口 SSRF 请求该内部端点，并把该端点要访问的 URL 指向 canary。
6. canary 收到请求即确认命中；记录服务指纹与出网能力，再升级为回显读取、gopher 打内网服务或产品自身的 RCE。

## PoC

```text
# 外部 canary 目标（DNSLog / Collaborator / 自建 HTTP）
http://CANARY/

# 入口 SSRF 请求内部服务的 canary 端点，端点再把请求打到 canary
GET /fetch?url=http://internal-service:PORT/<canary-endpoint>?<param>=http://CANARY/

# 侧信道对照
可达：200 OK / 响应体较长 / 响应快
不可达：500 Internal Server Error / 响应体短 / 响应慢（连接超时）

# XXE 错误差异
System.Xml.XmlException: Expected DTD markup was not found. Line 1, position 1.   -> 目标可达并返回内容
System.Net.WebException: Unable to connect to the remote server                 -> 主机/端口不可达

# DNS 数据源示例
livestats.target.com -> internal-es-livestats-298228113.us-west-2.elb.amazonaws.com -> 10.0.0.82
```

无单一完整 PoC（方法论卡）；各产品 canary 端点见关联卡。

## 变体与关联

- 变体：canary 主机换成 DNSLog/Burp Collaborator；目标不能出网时，用内网自建 HTTP 服务接收回连。
- 变体：入口只允许固定域名时，用开放重定向把该域名跳到 canary；或用盲 XXE 的外部 DTD 作为 canary。
- 关联：[[web-generic-ssrf-internal-service-canary-endpoint-catalog]]——具体产品的 canary 端点与 payload。
- 关联：[[web-generic-xxe-oob-exfil]]——盲 XXE 的 OOB 外带细节；[[web-generic-ssrf-lylme-get-head-curl-blind-timing]]——时间侧信道实例。
- 边界：入口禁止出网、内部服务无外连能力时 canary 不响，只能依赖侧信道；统一出站代理、连接复用和缓存会削弱时间差信号。

## 检测与防御

- 检测：内部服务对攻击者域名的出站请求；同一入口短时间内对大量内部主机/端口的请求；URL 参数包含内网地址后紧跟外部回连；XXE 错误信息中泄露内网主机可达性。
- 防御：服务端抓取只允许 http/https 并解析目标 IP 阻断私网/回环；统一出站代理与域名白名单；关闭不必要的 URL 抓取功能；XML 解析禁用 DOCTYPE 与外部实体；内部服务默认禁止任意出网。
