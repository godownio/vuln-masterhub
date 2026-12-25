---
id: web-generic-ssrf-cache-prefetch-absolute-img-url-xss-to-ssrf
title: 缓存/预取代理把绝对 URL 资源当缓存填充：后端 XSS 写 <img src="http://内网主机/路径/fake.jpg"> 让前端代理抓取并缓存内网响应，再把 XSS 升级为可读取的 SSRF
type: scenario
domain: web
path: web/generic/ssrf
technique: cache-prefetch-absolute-img-url-xss-to-ssrf
tags:
- web
- ssrf
- cache
- prefetch
- reverse-proxy
- xss
- absolute-url
- internal-network
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1512
  verified_at: '2026-12-22T07:14:52+08:00'
  notes: 已对照原文核对：预取代理对响应中相对引用用 Host 拼绝对 URL 抓取、后端 XSS 写绝对 img URL 指向内网、缓存抓取后按路径+Host 回读内网响应的过程与原文一致；原文未给版本、无 CVE；域名为占位符，已去除工具名，未复跑。
url: /docs/web/generic/ssrf/web-generic-ssrf-cache-prefetch-absolute-img-url-xss-to-ssrf/
draft: false
kb_aliases:
- 缓存预取 SSRF
- 资源预取 XSS 升级 SSRF
- cache prefetch SSRF
- img 绝对 URL 内网抓取
- 缓存代理预取绝对资源
- XSS to SSRF via cache prefetch
---

## 一句话结论

带资源预取/缓存填充功能的缓存反向代理会解析响应 HTML 里的 `<img src>` 等引用并主动抓取（相对引用会用请求的 Host 扩展成绝对 URL）；若后端应用存在 HTML 注入/XSS，只要写入 `<img src="http://<internal-host>/<path>/fake.jpg"/>`，缓存代理就会用自己的网络位置去抓该绝对 URL 并把响应存入缓存；攻击者随后按同一路径与 `<internal-host>` 的 Host 读取缓存，即可拿到内网响应，把 XSS 升级为可读结果的 SSRF。

## 原理

- **预取/缓存填充**：边缘/缓存反向代理会主动解析经过它的响应里的资源引用（`<img src>`、`<script src>` 等）并提前抓取缓存，以提升后续命中率。原文观察到：用 `Host: <collab-domain>` 请求某内部服务器，正常响应返回后几秒，回连平台收到 `GET /jquery.js`、`GET /abrams.jpg`——这就是代理按响应中的相对引用、用请求 Host 拼成绝对 URL 去抓取。
- **绝对 URL 放大**：若响应中出现带绝对 URL 的资源引用（`src="http://<other-host>/..."`），预取组件会直接以该主机为目标去请求，而不再受当前 Host 白名单约束——原文特别指出：「在绝对 URL 中使用 XSS，即使应用拒绝了请求（不被识别的 Host 头），这种攻击也会起作用」。
- **缓存键**：抓到的响应会以「路径（+Host）」为键存入缓存（如 `/index.php/fake.jpg`）。攻击者之后以该路径和 `<internal-host>` 为 Host 发请求，就能从缓存命中读回内网响应。
- **为什么这是 SSRF 升级**：XSS 只影响浏览器端，且往往没有回显；预取由服务器端（缓存代理）发起并访问内网，结果还能被缓存回读，因此可以得到盲/盲时也可读的内网内容。
- **原文的实证**：先以协作域名做 Host 确认预取行为，再在后端应用找到 XSS（POST 到 `/xss.cgi`），POST 值写 `<img src="http://<internal-host>/index.php/fake.jpg"/>`；缓存代理随即抓取并缓存该 image，随后 `GET /index.php/fake.jpg` + `Host: <internal-host>` 取得内网响应。原文以「假图片」路径存入/回读。
- **边界**：预取组件要能看到响应 HTML（在缓存链路上）、会抓取绝对 URL、不做内网限制；内网响应可被缓存且缓存键可被攻击者预测；无 HTML 注入点则无法让响应中出现该引用。

## 触发条件

- 目标有缓存反向代理/资源预取组件，会对响应中的资源引用发起服务端抓取（原文表现为 `Host` 异常时也会对页面内 `jquery.js`/图片发起请求）。
- 应用存在 HTML 注入/XSS（反射或存储，能将 `<img src>` 写入 HTML 响应且未被转义）。
- 注入内容能让预取组件解析到绝对 URL，且预取组件能路由/访问内网目标。
- 预取结果被缓存且可用攻击者已知的路径 + Host 取回。

## 利用步骤

1. 确认预取行为：构造 `GET / HTTP/1.1` + `Host: <uniq>.<collab-domain>`，观察回连平台是否在数秒内收到页面引用资源（如 `GET /jquery.js`、`GET /foo.jpg`）的回连——说明组件会用 Host 扩展相对引用去抓取。
2. 确认绝对 URL 也被抓：在某可控页面或已找到的注入点放入 `<img src="http://<uniq>.<collab-domain>/x.jpg">`，看回连平台是否收到请求。
3. 找后端 HTML 注入：反射型/存储型 XSS、留言、注释、模板预览等能把 `<img src="http://...">` 写进响应的位置。
4. 写注入：POST 该 XSS 端点，内容为 `<img src="http://<internal-host>/<path>/fake.jpg"/>`（原文用 `/xss.cgi` 的 `xss` 参数）。
5. 等待预取：缓存代理会解析该 img 并以自己的出口访问 `http://<internal-host>/<path>/fake.jpg`，把响应存进缓存（以 `/path/fake.jpg` 为键）。
6. 回读：发送 `GET /<path>/fake.jpg` + `Host: <internal-host>`（或按缓存键对应的入口）取回被缓存的内网响应；变更 `<path>` 以探测内网接口/文件。
7. 若返回内容不是期望的（被 content-type 过滤/不缓存），换路径、扩展名或目标接口。

## PoC

**第一步：确认预取（Host 用协作域名）**

```http
GET / HTTP/1.1
Host: <uniq>.<collab-domain>
Connection: close
```

回连平台稍后记录：

```http
GET /jquery.js HTTP/1.1
GET /abrams.jpg HTTP/1.1
```

**第二步：利用后端 XSS 写入绝对 URL 的 img**

```http
POST /xss.cgi HTTP/1.1
Host: <front-host>
Content-Length: 103
Connection: close

xss=<img src="http://<internal-host>/index.php/fake.jpg"/>
```

**第三步：从缓存读回内网响应**

```http
GET /index.php/fake.jpg
Host: <internal-host>
Connection: close
```

## 变体与关联

- 变体：触发标签不限于 `<img>`：`<script src>`、`<link href>`、`<iframe src>`、CSS `url()`、`<video poster>` 等只要预取组件会解析。
- 变体：若预取组件支持 `srcset`/`<source>`、ESI、preload 头，也可用来发起内部请求；若页面被多个层的缓存/预取（CDN、图片优化代理、SSR）处理，逐层试。
- 变体：相对引用配合 Host 注入本身即可构成 Host 路由型 SSRF；本卡强调绝对 URL 可在「Host 被拒」时仍生效。
- 关联：[[web-generic-ssrf-host-header-routing-ssrf]]、[[web-generic-ssrf-cracking-the-lens-hidden-header-request-line-probe]]、[[web-generic-ssrf-stored-xss-admin-xhr-same-origin-url-fetch-gopher-redis]]（另一种 XSS→SSRF）、[[web-generic-ssrf-blind-canary-sidechannel-internal-host-discovery]]。
- 关联同文卡：[[web-generic-ssrf-host-routing-line-protocol-admin-content-length-command-injection]]、[[web-generic-ssrf-host-header-userinfo-at-waf-routing]]、[[web-generic-ssrf-host-value-path-normalization-wildcard-loopback-ssrf]]。
- 边界：若 XSS 的 HTML 被 CSP/sanitizer 过滤掉 `<img>` 或引用被改写，则失败；缓存若不回读或键不可预测，可改用延时回连/侧信道。

## 检测与防御

- 缓存/预取组件只允许同源相对路径或白名单资源：解析到绝对 URL、内网地址、回环地址一律拒绝，并禁止预取内网。
- 对响应做统一的 HTML 编码/过滤，杜绝 XSS 写入资源引用；在响应头加 CSP 只是辅助。
- 缓存键按 Host 严格隔离（Host + 路径），禁止跨 Host 读缓存；禁止缓存命中受信任内网内容给未认证用户。
- 出站 ACL：缓存节点不可访问内网/元数据地址（127/8、10/8、169.254/16 等）。
- 检测：缓存/预取日志中出现指向内网的资源抓取；响应 HTML 中出现指向未知/内网主机的 `img`；`Host` 异常却触发对页面资源的大量抓取。
