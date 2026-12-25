---
id: web-generic-ssrf-hawtio-proxy-localhost-whitelist
title: Hawtio <2.5.0 ProxyServlet 白名单默认仅 localhost 且不限端口协议：未授权 /proxy/ 代理本机服务 SSRF（CVE-2019-9827）
type: scenario
domain: web
path: web/generic/ssrf
technique: hawtio-proxy-whitelist-host-only-ssrf
tags:
- ssrf
- java
- hawtio
- proxy
- whitelist-bypass
- cve-2019-9827
- tomcat
cve:
- CVE-2019-9827
affected_versions: Hawtio < 2.5.0（原文明确标注）
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1219
  verified_at: '2026-12-14T05:51:22+08:00'
  notes: 已对照原文与全部14张图片核对：ProxyWhitelist默认localhost/127.0.0.1、仅校验host不限端口协议、页面未授权，/proxy/代理127.0.0.1:80回显内网页面；CVE-2019-9827 affected <2.5.0与原文一致
url: /docs/web/generic/ssrf/web-generic-ssrf-hawtio-proxy-localhost-whitelist/
draft: false
kb_aliases:
- CVE-2019-9827
- Hawtio SSRF
- Hawtio proxy 漏洞
- ProxyWhitelist 绕过
- proxy servlet SSRF
---

## 一句话结论

Hawtio 2.5.0 之前版本中，ProxyServlet 处理 `/proxy/` 请求时只用 ProxyWhitelist 校验目标 host（默认白名单仅 `localhost`/`127.0.0.1`，或管理员配置项），不限制端口与协议，且该页面本身缺少访问控制；攻击者未授权请求 `/hawtio-default-2.5.0/proxy/http://127.0.0.1:80/<path>`，即可让服务器代理访问本机/内网服务并回显内容，形成 SSRF（CVE-2019-9827）。

## 原理

- `ProxyServlet.service()` 先 `parseProxyAddress(request)` 从请求路径解析出目标 URL，再用 `ProxyWhitelist.isAllowed(details)` 校验目标 host；通过后交给 HttpClient 发起请求并把响应回显。
- `ProxyWhitelist` 的默认行为：未配置 `whitelistStr` 时白名单为空集合；`probeLocal=true` 时探测本机地址加入白名单，否则固定加入 `localhost` 与 `127.0.0.1`。也就是说默认配置下**本机地址永远可代理**。
- 校验只针对 host：没有限制端口、没有限制协议（http/https 之外的协议处理取决于底层 HttpClient）、也没有解析目标域名后的 IP 复查。因此可代理到本机任意 HTTP 管理端口（Tomcat manager、其他 localhost 服务），也可通过用户已加入白名单的内网主机横向探测。
- 漏洞成立的另一半是**缺少页面鉴权**：Hawtio 的 `/proxy/` 页面可直接未授权访问；修复版本增加了访问控制，未授权请求返回 403（原文对 2.9.1 的验证即为此）。
- 审计视角：凡是"代理/预览/抓取 URL"类 Servlet，只做 host 白名单而不校验端口、协议与解析后 IP，都等价于把服务器当内网浏览器；默认放行 localhost 的白名单本身就是可利用面（本机管理端口通常只绑定 127.0.0.1）。

## 触发条件

- 目标部署 Hawtio < 2.5.0，`/hawtio-*/proxy/` 路径可未授权访问；
- 目标 host 命中白名单（默认即 `localhost`/`127.0.0.1`，或管理员配置的域名/IP）；
- 本机或白名单主机上存在可访问的服务（HTTP 管理端口、内部接口）。

## 利用步骤

1. 确认 Hawtio 路径（如 `/hawtio-default-2.5.0/`）与 `/proxy/` 是否可未授权访问。
2. 代理到本机 HTTP：`GET /hawtio-default-2.5.0/proxy/http://127.0.0.1:80/<path>`，响应回显本机 Web 内容（原文代理到 127.0.0.1:80 返回内网博客页面）。
3. 更换端口探测本机开放服务；对白名单内的内网主机同理探测。
4. 在修复版本上同样请求应返回 403（未授权），可用于确认目标版本状态。

## PoC

```http
GET /hawtio-default-2.5.0/proxy/http://127.0.0.1:80/testcms/ HTTP/1.1
Host: victim:8080
```

响应体为服务器侧访问 `http://127.0.0.1:80/testcms/` 得到的页面内容；对未开放端口则返回代理错误。

## 变体与关联

- 同类 proxy servlet SSRF：业务把 url 参数直接交给 `new URL().openConnection()` 或 HTTP 客户端（见 [[web-generic-ssrf-fe-proxyservletutil-url-echo]]）。
- 白名单只校验 host 的绕过面：端口扫描（同一 host 任意端口）、协议切换（file/gopher 等视客户端支持）、DNS rebinding（域名解析到内网 IP，若未做解析后 IP 校验）。
- 本机 SSRF 的放大：可访问仅绑定 127.0.0.1 的管理端口（如 Tomcat manager），配合弱口令/未授权接口进一步利用。

## 检测与防御

- 修复：升级 Hawtio 至 2.5.0 以上并在 2.9.x 验证访问控制生效；对 `/proxy/` 增加认证与授权。
- 加固：白名单同时限制协议与端口；解析目标域名后校验 IP 段，拒绝内网/本机地址（防 DNS rebinding）；网络层限制应用服务器访问本机管理端口与内网敏感网段。
- 检测：代理接口访问 127.0.0.1/内网地址的日志；`/proxy/` 路径的未授权访问尝试。
