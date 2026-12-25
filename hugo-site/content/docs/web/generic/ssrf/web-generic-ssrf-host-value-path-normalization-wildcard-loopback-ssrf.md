---
id: web-generic-ssrf-host-value-path-normalization-wildcard-loopback-ssrf
title: 可控 Host 被拼进回源 URL 路径后再规范化：Host 填 ../?x=<泛解析回环域> 得到 http://outage.<回环域>/?x=...，借通配解析打到 127.0.0.1
type: scenario
domain: web
path: web/generic/ssrf
technique: host-value-path-normalization-wildcard-loopback-ssrf
tags:
- web
- ssrf
- host-header
- path-normalization
- wildcard-dns
- loopback
- routing
- reverse-proxy
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1512
  verified_at: '2026-12-22T07:14:49+08:00'
  notes: 已对照原文核对：Host 值被拼进出站路径/主机前缀（双重出现）、Host ../?x=.回环域 经路径规范化落到 outage.<回环域>/?=x=...、公共泛解析回环域名全子域解析 127.0.0.1 的描述与原文一致；原文未给版本、无 CVE；域名用占位符，未复跑。
url: /docs/web/generic/ssrf/web-generic-ssrf-host-value-path-normalization-wildcard-loopback-ssrf/
draft: false
kb_aliases:
- Host 值路径规范化 SSRF
- Host 拼进 URL 后 ../ 穿越
- 泛解析回环域名 SSRF
- Host 注入问号 路径穿越
- 回环泛解析域名
- wildcard loopback domain SSRF
---

## 一句话结论

某些错误路由系统会把请求的 `Host` 值嵌进它对外发起的 URL（如请求路径和主机名里都出现该 Host 值，并拼成 `http://<前缀>.<Host>/<Host>/<Host>` 一类形式）；把 `Host` 写成 `../?x=<回环域>` 这种带路径穿越与查询串的值，经过服务器 URL 规范化后 URL 会落到 `http://<前缀>.<回环域>/?x=...`。选用所有子域都解析到 `127.0.0.1` 的公共泛解析回环域名（占位 `loopback.example`），就能让服务端自己发出对回环（本机）HTTP 服务的请求，等价于本机 SSRF。

## 原理

- **异常行为**：某类服务器/网关收到 `Host: foo.tld` 时，会向外发出 `GET /foo.tld/foo.tld HTTP/1.1` 且 `Host: outage.foo.tld`——也就是把 Host 值同时拼进「出站请求的路径」和「出站请求的主机前缀」。任何能控制 Host 的人都会让这类系统生成这样的外发请求（域名为泛解析/自控时能看到）。
- **Host 值可控且无过滤**：这个外发请求的 URL 由 Host 直接拼接而成，Host 里的 `/`、`..`、`?` 会被带进 URL 结构。
- **路径规范化**：把 Host 设为 `../?x=<回环域>` 时，拼接结果里出现 `/<回环域>/../?=x=...`；经过规范化（消除 `..`、把 `?` 之后转成查询串）后，URL 变成 `http://<前缀>.<回环域>/?=x=<回环域>` 这种只在回环域上的镜像路径。
- **泛解析回环域名**：存在公共域名（其所有 `*.<domain>` 都解析到 `127.0.0.1`）可直接利用；也可以用自己的泛解析域名（A 记录 127.0.0.1 或内网 IP，配合 wildcard 证书支持 HTTPS）。这样规范化后的 `outage.<回环域>` 依然解析到 127.0.0.1。
- **结果**：请求由该服务器自己发出、目标是自己（127.0.0.1），可绕过「Host 只能访问外部」或站点只信任回环来源的校验，访问仅本机可达的服务（管理页、本地内部接口）。
- **原文的用途**：原文用这个方法把异常系统引向自身回环；随后又提到利用 `../` 等把请求规范化到 `http://<回环域>/?x=...`。本卡按同一机制描述并匿名化占位。

## 触发条件

- 存在会把 `Host` 值拼进出站请求 URL（路径和/或主机名）的代理/网关/预取组件，并且该行为可触发外部请求。
- Host 中的 `/`、`..`、`?` 等字符未做过滤或规范化前即被拼接。
- 服务端可解析到「所有子域解析到 127.0.0.1」的域名（公共泛解析回环域名或攻击者自控域名）。
- 目标本机存在仅 127.0.0.1 可达的 HTTP 服务（或只信任回环 IP 的接口）。

## 利用步骤

1. 用唯一子域验证异常 Host 处理：`Host: <uniq>.<collab-domain>`，应收到 `GET /<uniq>.<collab-domain>/<uniq>.<collab-domain>` 且 `Host: outage.<uniq>.<collab-domain>` 这类回连；这说明 Host 被拼进出站 URL。
2. 测试特殊字符可否穿透：把 Host 改成 `../` 开头（或前面带 `x?`、`#` 等），看回连路径里出现 `..`/查询串。
3. 选定回环域名：使用公共泛解析回环域名（占位 `loopback.example`，全部子域解析到 127.0.0.1）或自建一个 `*.attacker.example` 解析到 127.0.0.1。
4. 构造 Host：`../?x=<回环域>`（原文也用了点号前缀变体 `.loopback.example` 形成 `?x=.loopback.example`）；发送 `GET /`。
5. 观察服务端生成的出站 URL 是否成为 `http://outage.<回环域>/?x=...`（或同形）；解析成功会打到本机的 HTTP 服务（响应或回连）。
6. 用路径/查询变形让出站 URL 落到想访问的回环路径（如 `/`、管理路径、内部 API），配合 Host 前缀/端口、协议（https）找可读内容。

## PoC

```http
GET / HTTP/1.1
Host: ../?x=.loopback.example
Connection: close
```

触发的服务端出站请求（示意，按原文将 Host 值代入）：

```http
GET /loopback.example/../?=x=.loopback.example
Host: outage.loopback.example
```

规范化后：

```text
http://outage.loopback.example/?=x=.loopback.example
=> 解析到 127.0.0.1 的回环请求
```

先确认 Host 值被拼接的回连（用唯一子域）：

```http
GET / HTTP/1.1
Host: <uniq>.<collab-domain>
Connection: close
```

```text
GET /<uniq>.<collab-domain>/<uniq>.<collab-domain> HTTP/1.1
Host: outage.<uniq>.<collab-domain>
```

## 变体与关联

- 变体：回环域名可以换成攻击者自控域名（A 记录指向 127.0.0.1 / 内网 IP）或做 DNS 重绑定（第一跳校验为公网、第二跳 127.0.0.1）。
- 变体：路径穿越放在 Host 的不同位置（`../`、`%2e%2e/`、`?`、`#`、`@`）取决于拼接模板与规范化库；可先用回连观察拼接后 URL 结构。
- 变体：同样的「拼进 URL 后规范化」还可见于 Referer/Referer-url、URL 参数、X-Forwarded-Host 等注入点。
- 关联：[[web-generic-ssrf-host-header-routing-ssrf]]（Host 路由 SSRF）、[[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]（泛解析/DNS 重绑定）、[[web-generic-ssrf-host-header-hex-ip-domain-internal-hostname-deny-bypass]]、[[web-generic-ssrf-cracking-the-lens-hidden-header-request-line-probe]]（盲探测与关联回连）、[[web-generic-ssrf-nginx-proxy-pass-variable-regex-capture-host]]。
- 关联同文卡：[[web-generic-ssrf-host-routing-line-protocol-admin-content-length-command-injection]]、[[web-generic-ssrf-host-header-userinfo-at-waf-routing]]、[[web-generic-ssrf-cache-prefetch-absolute-img-url-xss-to-ssrf]]。
- 边界：若拼接后用 `urlparse` 等规范化失败返回错误，则需调整 `/`/`?` 位置；若出站被限制到公网且禁止 127/8，则回环失败；部分环境对「127.0.0.1 域名」在 DNS 解析后做了 IP 校验，可用 DNS 重绑定绕。

## 检测与防御

- 根本修复：不要把客户端可控的 Host 字符串拼进任何出站 URL；若需要反射 Host，只用白名单映射后的常量（如受管站点 ID）。
- 出站前对完整 URL 做结构化解析与协议/主机/IP 白名单，规范化后再次校验；禁止访问 127/8、私网、链路本地地址。
- 应用层拒绝 Host 中的非法字符（`/`、`?`、`#`、`@`、`..`、`%`），严格按 `host[:port]` 语法解析。
- 检测：请求 Host 含 `..`、`?`、`#`、`@`、`%2e` 等；解析后的出站 URL 指向回环/私网或泛解析域名；DNS 查询出现 `outage.*`、`*.loopback` 类模式或随机子域集中解析到 127.0.0.1。
