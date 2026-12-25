---
id: web-generic-waf-cloud-architecture-non-waf-path-bypass
title: 云 WAF 架构层绕过：同云同网段 VPS 内网访问目标 / 借子站 SSRF 访问目标，让攻击流量不经过 WAF 集群
type: scenario
domain: web
path: web/generic
technique: cloud-waf-architecture-traffic-not-through-waf-cluster
tags:
- web
- waf-bypass
- architecture
- cloud
- same-network
- vps
- ssrf
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:05:28+08:00'
  notes: 已对照原文 1.2/1.3 节核对：同云同网段 VPS 与子站 SSRF 两条不经 WAF 集群的路径、原文未给 PoC 与具体云厂商名（卡内亦无）；原文外链图未落盘，卡内未采用图片独有细节；未本地复现。
url: /docs/web/generic/web-generic-waf-cloud-architecture-non-waf-path-bypass/
draft: false
kb_aliases:
- 架构层 bypass WAF
- 同网段 VPS 绕 WAF
- 子站 SSRF 绕 WAF
- 云内网流量 不经 WAF 集群
- 不经过 WAF 集群
---

## 一句话结论

云 WAF 的检测前提是请求流量真的经过 WAF 集群（DNS 把域名解析到 WAF 节点或强制代理）。只要换一条不经过 WAF 集群的路径直击源站即可整体绕过：① 目标与该云 WAF 同属一家云服务商时，在同一云购买 VPS，从内网（局域网）向目标发起攻击，云内流量可能不经过边缘 WAF 检测；② 找不到源站 IP 时，寻找同一体系下“子站”的 SSRF 漏洞，若子站访问目标不经过 WAF 集群，就用该 SSRF 把攻击流量送到目标。能否成功取决于云服务商的网络配置（原文：能不能成功，关键在于云服务商的网络配置）。

## 原理

- 云 WAF（典型为 DNS 引流型）在域名解析层把访问引入 WAF 集群，检测后再回源；它只能检查经过集群的流量。
- 从同一云服务商的内网（同网段/同 VPC）VPS 访问目标时，报文走云商内部路由，可能根本不经过边缘 WAF 集群的七层检测，WAF 无流量可检，于是“带着 payload 的请求原样到达源站”。
- 子站/旁站服务器的出站路径如果不经过目标前的 WAF 集群，那么把攻击 payload 放进子站可发起的请求（SSRF 可控 URL/参数）里，借子站的出站流量打到目标，同样绕开 WAF。
- 与“发现源站 IP 后直连”的区别：直连是绕过 WAF 的域名解析引流；同网段 VPS 和子站 SSRF 解决的是“即使不直连源站 IP，也能让流量走 WAF 集群之外”。

## 触发条件

- 目标接入云 WAF（DNS 引流或代理型），且其 WAF 只在集群节点上做检测。
- 同云路径：目标部署在该云服务商并使用其云 WAF；攻击者能在同一云（同地域/内网可达）创建 VPS，且云商对租户间的内网流量不做 WAF 检测（取决于云服务商网络配置）。
- 子站 SSRF 路径：存在同体系子站；子站到目标的出站路径不经过 WAF 集群；子站存在可利用的 SSRF（攻击者可控请求地址）。
- 需自行验证：直连内网/经子站发出的请求是否仍被 WAF 拦截（看响应是否为业务页而非 WAF 拦截页）。

## 利用步骤

1. 确认目标是云 WAF 防护（域名解析到 WAF 节点、存在 WAF 拦截页/特征头等）。
2. 路径一（同云同网段）：在同一云服务商开通 VPS → 从云内网地址访问目标站点或其内网地址 → 发送普通攻击 payload，观察是否被 WAF 拦截；未被拦截即绕过成功。
3. 路径二（子站 SSRF）：枚举子站/同体系服务 → 找 SSRF → 让子站服务器请求目标站上带攻击 payload 的地址 → 由子站出站流量完成攻击。
4. 验证：对比经 WAF 域名与经内网/子站路径的响应差异，确认为无 WAF 检测后按常规漏洞利用方式投递 payload。

## PoC

无 PoC（原文仅给出架构层思路，未提供具体请求或案例）。

## 变体与关联

- 关联：[[pentest-recon-origin-ip-cloudflare-bypass-workflow]]、[[pentest-recon-c-segment-host-collision-origin-ip-cloud-waf-bypass]]、[[web-generic-ssrf-origin-ip-direct-waf-bypass-cache-query-miss-imds-identity-credentials]] —— 架构层另一条路：先找出源站真实 IP 再直连源站（信息泄露渠道如页面注释/GitHub 源码泄露/未接 WAF 前被搜索引擎收录，以及穷举 IP 按页面特征匹配源站）。
- 关联：[[web-generic-ssrf-outer-url-waf-inner-url-bypass]] —— SSRF 作为绕过 WAF 的另一用法（多层 URL 只校验外层）。
- 变体：同网段路径也可用云内网的其他资源（同云函数、同云主机）发起；子站 SSRF 的协议/回显能力决定可投递的 payload 形式。
- 边界：同云 VPS 路径依赖云商网络配置（可能因租户内网隔离或内网同样被检测而失败）；子站路径依赖确实存在 SSRF 且其出站不经 WAF。

## 检测与防御

- 防御：源站安全组/防火墙只允许 WAF 回源 IP 访问，禁止云内网与任意公网直连源站；对云内网到源站的访问同样做检测/隔离；子站出站做域名白名单并防 SSRF。
- 检测：对比 WAF 日志与源站访问日志，源站出现非 WAF 回源 IP 的请求即旁路访问告警；同云内网 IP 直连源站 80/443 的告警；子站服务器向目标站发起的异常出站请求。
