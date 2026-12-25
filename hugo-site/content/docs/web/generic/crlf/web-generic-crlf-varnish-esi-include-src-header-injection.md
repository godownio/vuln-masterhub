---
id: web-generic-crlf-varnish-esi-include-src-header-injection
title: Varnish ESI include src 不转义 CR/LF：%0d%0a 注入任意 HTTP 头（伪造 X-Forwarded-For 等）造成 HTTP Response Splitting 与 SSRF
type: scenario
domain: web
path: web/generic/crlf
technique: varnish-esi-include-src-crlf-header-injection
tags:
- web
- crlf
- esi
- varnish
- http-response-splitting
- header-injection
- ssrf
- x-forwarded-for
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1314
  verified_at: '2026-12-15T23:48:28+08:00'
  notes: '已对照原文全文与3张图片核对：Varnish ESI include src 不转义 CR/LF 的 payload 与注入头记录（X-Forwarded-For: 127.0.0.1、JunkHeader: JunkValue）与原文逐字一致，2018-01-25 上报/2018-02-13 修复时间线、Fastly 不受影响、Squid CVE 属 DoS 排除等表述均准确。dedup 其余候选仅 related（本卡与同篇 SSRF/ESI 卡为关联不同机制）；无CTF名，domain=web 与 path 一致，无sources；原文未给受影响版本号（仅时间线），未 set-versions；无 CVE 编号（原文未给）。未验证点：本方未对 Varnish 实机复现。已 verify。'
url: /docs/web/generic/crlf/web-generic-crlf-varnish-esi-include-src-header-injection/
draft: false
kb_aliases:
- Varnish ESI CRLF 注入
- ESI include src 换行注入
- ESI 头注入
- HTTP Response Splitting ESI
- X-Forwarded-For 头注入 ESI
- varnish-esi crlf
---

## 一句话结论

Varnish Cache 解析 ESI `<esi:include src="...">` 时不转义 `src` 属性中的回车/换行符：攻击者在 src URL 中放入百分号编码的 CRLF（`%0d%0a`）及伪造头文本，Varnish 构造子请求时会把它们解码并注入 HTTP 头（如额外插入 `X-Forwarded-For: 127.0.0.1` 与 `JunkHeader: JunkValue`），形成 HTTP Response Splitting（HRS）/头注入并可用于 SSRF（如伪造内网来源头绕过基于 `X-Forwarded-For` 的访问控制）。该漏洞 2018-01-25 上报、2018-02-13 修复（原文未给 CVE 编号）；Fastly 的后端虽与 Varnish 相似，但似乎不受 CRLF 注入影响。

## 原理

- **ESI 子请求**：Varnish 解析上游响应中的 `<esi:include src="URL"/>` 后，会以 src 为地址向后端发起子请求并把结果嵌入响应。src 的内容来自被解析的响应（可能含用户可控输入）。
- **未过滤 CR/LF**：`src` 属性值在进入 HTTP 请求目标/头部构造前没有转义 CR、LF 或其它控制字符；URL 中编码的 `%0d%0a` 经解码后是 `\r\n`，会把原本 header 行截断并另起一行，把后续文本变成新的 HTTP 头（CRLF 注入）。
- **为什么是 HRS/SSRF**：注入的头部在代理发出的请求中被后端当作真实头处理。原文 payload 注入了 `X-Forwarded-For: 127.0.0.1` 和 `JunkHeader: JunkValue` 两个头，使后端看到的请求头中出现伪造来源 IP（还叠加原头 `X-Forwarded-For: 209.44.103.130`）以及自定义头——后端若信任 `X-Forwarded-For`（来源限制、IP 白名单、host 判定等）即可被绕过，形成 SSRF/越权请求；原文将其归为“形式各异的 HTTP Response Splitting（HRS）漏洞”。
- **披露时间线**：2018-01-25 上报，2018-01-26 确认，2018-02-13 修复。
- **产品差异**：Fastly 后端与 Varnish 高度相似，但原文测试发现 Fastly ESI 无需代理服务器标头即可解析 include，且似乎不受 CRLF 注入影响。同文测试 Squid3 发现的两个 ESI 解析 NULL 解引用漏洞（CVE-2018-1000024/CVE-2018-1000027）属 DoS，与 CRLF 链无关。

## 触发条件

- 目标使用启用了 ESI 的 Varnish Cache，且版本在漏洞修复（2018-02-13）之前（原文未标注具体受影响版本号）。
- 攻击者能控制/注入上游响应中 `<esi:include>` 的 `src` 属性内容（例如应用把用户输入反射进 ESI 解析的响应，或可影响上游响应）。
- 该响应会被 Varnish 当作 ESI 解析（来自上游服务器、符合 ESI 解析条件）。
- 主机白名单等策略会限制 include 的目标主机，但不影响 src 中 CRLF 的注入行为本身。

## 利用步骤

1. 确认目标经过启用 ESI 的 Varnish（可观察 `X-Varnish`、`Via`、`Surrogate-Control` 等），且用户输入能进入 ESI 解析的响应并位于 `esi:include src` 中。
2. 构造带编码 CRLF 的 src（用 `%0d%0a` 表示换行，后续头内容按 URL 编码）：
   `<esi:include src="http://anything.com%0d%0aX-Forwarded-For:%20127.0.0.1%0d%0aJunkHeader:%20JunkValue/"/>`
3. 将该 payload 注入上游响应（原文字面描述为“发送携带 payload 请求”），让 Varnish 解析 include 并向后端发起子请求。
4. 在后端/回连侧观察被注入的请求头（原文化给出的请求头记录）：

   ```http
   GET / HTTP/1.1
   User-Agent: curl/7.57.0
   Accept: */*
   Host: anything.com
   X-Forwarded-For: 127.0.0.1
   JunkHeader: JunkValue
   X-Forwarded-For: 209.44.103.130
   X-Varnish: 120
   ```

   可见 `X-Forwarded-For: 127.0.0.1` 与 `JunkHeader: JunkValue` 被插入在原 `X-Forwarded-For: 209.44.103.130` 之前。
5. 利用注入头达成目标：如伪造 `X-Forwarded-For: 127.0.0.1` 让后端信任请求来自本机/内网，或注入其他安全相关头实现 SSRF/访问控制绕过（原文以 SSRF 表述）。

## PoC

```text
<esi:include src="http://anything.com%0d%0aX-Forwarded-For:%20127.0.0.1%0d%0aJunkHeader:%20JunkValue/"/>
```

结果（后端收到的请求头，原文）：

```http
GET / HTTP/1.1
User-Agent: curl/7.57.0
Accept: */*
Host: anything.com
X-Forwarded-For: 127.0.0.1
JunkHeader: JunkValue
X-Forwarded-For: 209.44.103.130
X-Varnish: 120
```

说明：payload 中的 `%0d%0a` 被解码为 CRLF 后注入头行；本会话未实机复现（原文亦未附图片，仅文字给出 payload 与头部结果）。

## 变体与关联

- **ESI 注入主链**（Cookie 外带/SSRF/能力矩阵）：[[web-generic-ssrf-esi-include-vars-cookie-exfil-proxy-matrix]]。
- **关联 CRLF 卡片**：[[web-generic-crlf-php-header-location-response-splitting]]（PHP header Location 响应拆分）、[[web-generic-crlf-nodejs-unicode-latin1-truncation-request-splitting]]（Node 请求走私/CRLF）、[[web-generic-crlf-nginx-uri-location-set-cookie]]（Nginx URI 注入 Set-Cookie）。
- **变体**：注入的头部取决于后端信任哪些头（`X-Forwarded-For`、`X-Forwarded-Host`、`X-Real-IP`、自定义信任头等），可替换为任意头名/值；不同目标可达到 HRS、缓存污染、SSRF 等不同后果。
- **边界**：2018-02-13 修复后的 Varnish 失效；Fastly 似乎不受影响；主机白名单仍可能限制 include 目标；Squid3 的 CVE-2018-1000024/CVE-2018-1000027 是 DoS（不建卡）。

## 检测与防御

- **检测**：上游响应/请求参数中出现 `<esi:include` 且 `src` 内含 `%0d%0a`、`%250d` 或裸 CR/LF/控制字符；Varnish/后端日志里同一请求出现两条 `X-Forwarded-For` 或 `JunkHeader` 类非预期头；代理版本低于 2018-02-13 修复版且启用 ESI；WAF/网关对 ESI src 中的 CRLF 编码序列告警。
- **防御**：升级 Varnish 到修复版本（2018-02-13 之后）；在 ESI `src` 进入 HTTP 头部构造前拒绝/转义 CR、LF 及控制字符（仅允许合法 URL 字符）；对用户输入做 HTML 实体编码/过滤 ESI 标签（同 XSS 防护）；配置 ESI 主机白名单限制 include 目标；后端不无条件信任来自代理的 `X-Forwarded-For`（只认最外层受信代理写入的值）。
