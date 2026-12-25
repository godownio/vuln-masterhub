---
id: web-generic-ssrf-absolute-form-request-target-host-override-whitelist
title: 主机覆盖：Host 头白名单只查 Host，请求行 absolute-form 的 http://内网主机/ 才是实际路由目标，绕过白名单访问内网站点
type: scenario
domain: web
path: web/generic/ssrf
technique: absolute-form-request-target-host-override-whitelist-bypass
tags:
- web
- ssrf
- host-header
- request-line
- absolute-form
- whitelist-bypass
- reverse-proxy
- routing
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1512
  verified_at: '2026-12-22T07:14:57+08:00'
  notes: 已对照原文核对：Host 白名单只校验 Host 头、请求行 absolute-form 指定主机优先（GET http://内网主机/ + 合法 Host）访问内网站点的描述与原文一致；原文未给版本、无 CVE；域名为占位符，未复跑。
url: /docs/web/generic/ssrf/web-generic-ssrf-absolute-form-request-target-host-override-whitelist/
draft: false
kb_aliases:
- 主机覆盖
- Host 覆盖 absolute-form
- 请求行绝对 URI 优先
- Host 白名单请求行绕过
- absolute-form host override
- 请求行指定内网主机
---

## 一句话结论

有些前端的 Host 白名单只校验 `Host` 头，但真正决定路由/转发目标的却是请求行 absolute-form（`GET http://<host>/... HTTP/1.1`）里的 authority——按 RFC 7230，absolute-form 下服务器必须忽略 Host 头、以 request-target 中的主机为准。因此请求行写内网主机、Host 头仍填白名单域名，就能绕过白名单访问内网站点/其它虚拟主机，把前端当成内网代理。

## 原理

- **HTTP request-target 形式**：request-target 可以是 origin-form（`/path`）、absolute-form（`http://host/path`）、authority-form（CONNECT 的 `host:port`）或 asterisk-form（`OPTIONS *`）。RFC 7230 规定收到 absolute-form 时，服务器 MUST 忽略 `Host` 头、改用 request-target 携带的 authority。
- **校验与使用不一致**：某些代理/网关只对 `Host` 头做白名单（域名白名单），校验通过后就按 absolute-form 的 authority 去选后端/转发；或者前端不解析、把绝对 URI 原样交给下游，下游（如 Apache 等按绝对 URI 解析的实现）再按请求行主机路由。
- **主机覆盖**：请求行写 `GET http://<internal-host>/ HTTP/1.1`、`Host: <whitelisted-domain>`：`Host` 白名单看到的是合法域名→放行；路由看到的是 `<internal-host>`→请求被送到内网站点（并可带其虚拟主机名）。
- **与镜像手法的区别**：另有「校验请求行绝对 URL、路由却看 Host」的反向差异；本卡是「校验 Host、路由看请求行 absolute-form」。
- **结果**：原文用这一手法把存在缺陷的前端当作网关，访问了大量不同的内网站点（包括其攻击面库和公共论坛里提到的文件传输服务）。
- **边界**：若服务端只接受 origin-form、或在任何路由前用规范化后的 Host 覆盖、或 absolute URI 被 WAF 拦截/改写，此手法不成立。

## 触发条件

- 前端存在 `Host` 头白名单/校验，但路由或转发目标使用请求行 absolute-form 的 authority（或把绝对 URI 原样交给按绝对 URI 解析的下游）。
- 服务端接受 absolute-form request-target（多数 HTTP 服务器/代理接受）。
- 攻击者知道或可枚举内网主机名/虚拟主机/IP。
- 前端到目标内网主机端口可达。

## 利用步骤

1. 确认 Host 白名单：未知 Host（如 `Host: <random-domain>`）被拒（400/403/无响应），白名单域名正常。
2. 保持 Host 合法，把请求行改成 absolute-form 指向协作域名：`GET http://<uniq>.<collab-domain>/ HTTP/1.1` + `Host: <whitelisted-domain>`；观察回连平台是否收到 DNS/HTTP 交互——收到说明请求行主机被当作目标（或至少被解析/取用）。
3. 把 absolute-form 主机换成内网 IP/内网主机名，路径指向 `/`、`/admin` 等；用响应状态/长度判断目标是否存在。
4. 对猜到的内网虚拟主机名逐个试（绝对 URI 主机名同时充当 vhost）；也可结合 Host 头白名单域名保持通过。
5. 需要 HTTPS 时可在 absolute-form 写 `https://` 或在代理以外处理 TLS。

## PoC

```http
GET http://<internal-host>/ HTTP/1.1
Host: <whitelisted-domain>
Connection: close
```

回连确认（协作域名）：

```http
GET http://<uniq>.<collab-domain>/ HTTP/1.1
Host: <whitelisted-domain>
Connection: close
```

## 变体与关联

- 变体：镜像方向——若校验的是请求行绝对 URL 的 host，可写合法绝对 URL + 内网 `Host` 头（见 Host 路由型 SSRF 卡）。
- 变体：authority-form 的 `CONNECT <host>:<port> HTTP/1.1`（代理开着 CONNECT 时）；以及 `GET <host>:<port>/path HTTP/1.1` 这种 proxy-style 请求行（把 `<host>` 当上游目标；原文用它在无法使用其他形式时让系统回连第三方域名，只能证明出站路由，不能直接访问内网）。
- 关联：[[web-generic-ssrf-host-header-routing-ssrf]]、[[web-generic-ssrf-haproxy-absolute-uri-apache-host-routing]]、[[web-generic-host-header-validation-bypass-ambiguity]]、[[web-php-parse-url-request-uri-host-absolute-form-request-line-bypass]]、[[web-generic-ssrf-cracking-the-lens-hidden-header-request-line-probe]]。
- 关联同文卡：[[web-generic-ssrf-host-routing-line-protocol-admin-content-length-command-injection]]、[[web-generic-ssrf-host-header-userinfo-at-waf-routing]]、[[web-generic-ssrf-host-value-path-normalization-wildcard-loopback-ssrf]]、[[web-generic-ssrf-cache-prefetch-absolute-img-url-xss-to-ssrf]]。
- 边界：若 `Host` 与请求行主机被要求相等、或服务器统一按 origin-form 解析，则失败；内网目标若有额外鉴权，只能从前端所在网络位置访问。

## 检测与防御

- 只接受 origin-form 的 request-target（以 `/` 开头）并拒绝 absolute-form；或者解析 absolute-form 时按 RFC 使 Host 头一致化，再统一用同一值做白名单与路由。
- 白名单同时校验 Host 与请求行 authority，任一不一致即拒绝；请求行出现内网/未知主机直接丢掉。
- 代理与内网之间加出站 ACL；内网服务不信任来自代理的任何来源，需鉴权。
- 监控：请求行包含 `http(s)://` 且与 Host 不一致；absolute URI 中主机为内网地址/未知域名；Host 合法却回连到内网 IP。
