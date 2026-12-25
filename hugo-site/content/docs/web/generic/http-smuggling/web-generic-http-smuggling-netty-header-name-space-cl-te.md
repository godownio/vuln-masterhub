---
id: web-generic-http-smuggling-netty-header-name-space-cl-te
title: 'Netty <4.1.42 请求头名空格解析差异（CVE-2019-16869）：ELB 忽略 Transfer-Encoding : chunked、Netty 按 TE 解析形成 CL.TE 走私'
type: scenario
domain: web
path: web/generic/http-smuggling
technique: netty-header-name-space-cl-te-smuggling
tags:
- web
- http-smuggling
- netty
- elb
- transfer-encoding
- content-length
- header-parsing
- cve
cve:
- CVE-2019-16869
affected_versions: Netty < 4.1.42.Final（原文标记）
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1239
  verified_at: '2026-12-14T09:49:11+08:00'
  notes: '已对照原文与图12核对：Netty <4.1.42.Final 的 splitHeader 遇到空格或冒号即结束字段名，Transfer-Encoding : chunked（冒号前空格）被 Netty 按 TE 解析，ELB 按 RFC 忽略该畸形头回退 CL，形成 CL.TE；PoC（CL:64 + 内嵌 GET /hacker）与原文一致，修复为 4.1.42.Final（PR 9585）与 CVE-2019-16869 对应正确。证据级别：原文仅有 ELB/Netty 示意图（图12）与 CVE 修复说明，无本机抓包，卡内 confidence medium 恰当。未验证点：未复现 ELB+Netty 环境。'
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-netty-header-name-space-cl-te/
draft: false
kb_aliases:
- CVE-2019-16869
- Netty 请求走私
- Transfer-Encoding 冒号前空格
- 头名空格解析差异
- ELB Netty CL.TE
- splitHeader 空格截断
---

## 一句话结论

Netty 4.1.42.Final 之前解析 header 时把空格与冒号一样当作字段名终止符，因此 `Transfer-Encoding : chunked`（冒号前带空格、不符合 RFC 7230 的 `field-name ":" OWS`）会被 Netty 当作合法 TE 并按 chunked 优先解析；而 ELB 等严格前端认为该头非法、忽略它并回退 Content-Length，两者对同一字节流的边界判断不同，形成 CL.TE 请求走私。

## 原理

- **RFC 规范**：header 字段名后应紧跟冒号，冒号前不允许空白；严格实现（如 ELB）遇到 `Transfer-Encoding : chunked` 会视为畸形头忽略/丢弃，改用 Content-Length 判断 body 长度。
- **Netty 的宽松实现**：Netty < 4.1.42.Final 的 `HttpObjectDecoder.splitHeader` 在扫描字段名时，遇到 `:` 或 `Character.isWhitespace(ch)` 就结束字段名，等于把 `Transfer-Encoding ` 截成 `Transfer-Encoding` 后正常识别，值 `chunked` 被接受——Netty 按 TE 优先处理。
- **走私过程**：前端按 CL 认为整个 body（含 `0\r\n\r\n` 与内嵌的第二个请求）都属于第一个 POST，原样转发给 Netty；Netty 按 chunked 在 `0` 块处结束请求，把剩余字节当作下一个请求的起始。后端缓冲区里的不完整请求会与下一个正常用户的请求拼接，使其被解析成攻击者构造的请求（原文示例让下一请求访问 `hacker.com`，返回 404）。
- **为什么成立**：两端对同一个「非法头」采取相反策略（严格丢弃 vs 宽松接受），且前后端复用 TCP 连接；攻击者无需浏览器，直接发原始字节即可。
- **修复**：Netty 4.1.42.Final 起对头名中出现空格返回 400（对应官方 issue/PR：正确按 RFC 处理头名空白）。

## 触发条件

- 后端使用 Netty < 4.1.42.Final 的 HTTP codec（如基于 Netty 的网关/框架），前端为 ELB 等严格解析代理，且二者复用后端连接。
- 前端不规范化、不改写、不拒绝 `Transfer-Encoding : chunked` 这类畸形头。
- 攻击者能直接向代理发送原始 HTTP 字节（nc/脚本），并能观察到走私效果（如下一请求被影响）。

## 利用步骤

1. 确认前端与后端：探测响应头/错误页判断 ELB + Netty 组合；用时间延迟法测试 CL.TE/TE.CL 差异。
2. 构造带畸形 TE 的 POST：`Content-Length` 覆盖整个 body，另加 `Transfer-Encoding : chunked`（冒号前空格），body 为 `0` 块加内嵌请求。
3. 发送一次或多次，观察下一请求是否被解析成内嵌请求（方法/路径/响应异常）。
4. 利用走私请求绕过前端 ACL（访问 /admin）、劫持下一用户请求或投毒缓存；用完恢复正常流量。

## PoC

```http
POST /getusers HTTP/1.1
Host: www.backend.com
Content-Length: 64
Transfer-Encoding : chunked

0

GET /hacker HTTP/1.1
Host: www.hacker.com
hacker: hacker
```

说明：ELB 忽略带空格的 TE、按 CL 64 放行整包；Netty 按 TE 解析，`0` 块结束后把 `GET /hacker ...` 当作下一请求，并使其与后续正常请求拼接（原文示意图：下一用户请求被导向 hacker.com 返回 404）。原文未给出本机抓包输出，属 CVE 机制与修复说明级证据，confidence: medium。

## 变体与关联

- 关联：[[web-generic-http-smuggling-te-te-obfuscated-transfer-encoding]]——重复/畸形 TE 头的通用混淆清单（`xchunked`、冒号前空格、tab、obs-fold 等）；本卡是 Netty 对「冒号前空格」的具体宽松实现导致的产品级 CVE。
- 关联：[[web-generic-http-smuggling-jetty-http09-double-cl-chunk-size-truncation]]——同类「解析器实现差异」的产品 CVE 卡。
- 关联：[[web-generic-http-smuggling-front-end-acl-bypass-smuggled-request]]——走私绕过前端访问控制的利用方式。
- 变体：头名中的空格可换成 tab 或其他空白；也可利用重复 TE、大小写等其它宽松解析差异，需按目标中间件实测。
- 边界：前端规范化/拒绝畸形头、前后端不复用连接、Netty 升级到 4.1.42.Final 及以上时失效。

## 检测与防御

- 检测：请求中出现 `Transfer-Encoding` 与冒号间有空格/tab、头名含空白等畸形写法；同一连接上前端按 CL、后端按 chunked 的解析结果不一致（响应错位、下一请求异常）。
- 检测：走私特征（下一请求路径/方法异常、404 指向外部域名、缓存出现非预期内容）。
- 防御：升级 Netty ≥ 4.1.42.Final；前端代理统一规范化/拒绝含空白的头名；禁用前后端 TCP 连接复用或改用 HTTP/2；WAF 对畸形 TE 头直接拦截。
