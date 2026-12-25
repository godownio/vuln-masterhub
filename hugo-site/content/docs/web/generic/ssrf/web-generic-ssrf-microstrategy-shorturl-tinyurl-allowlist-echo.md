---
id: web-generic-ssrf-microstrategy-shorturl-tinyurl-allowlist-echo
title: MicroStrategy taskProc shortURL 只校验 tinyurl 域名且跟随 302：未授权回显型 SSRF 探测内网并在目标域渲染钓鱼页
type: scenario
domain: web
path: web/generic/ssrf
technique: url-shortener-allowlist-redirect-echo-ssrf
tags:
- ssrf
- java
- microstrategy
- allowlist-bypass
- redirect
- url-shortener
- response-disclosure
- phishing
- bug-bounty
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1007
  verified_at: '2026-11-22T22:56:00+08:00'
  notes: 已对照原文与关键截图核对：img08/img09 为 WebTasks.jar 中 ShortURLTask 类源码（ALLOW_DOMAINS="tinyurl.com"、isValidUrl、协议 http/https 检查、URLConnection localURLConnection=localURL.openConnection()）；img12 回显 tinyurl 抓取内容、img13 Collaborator 回连 199.201.64.1、img16 内网 127.0.0.1:8080 返回 WWW-Authenticate Basic realm、img18 目标域反射 XSS（m-nexus.thefacebook.com says m-nexus.thefacebook.com），与卡片白名单+302+回显+可信域渲染的原理/PoC 一致。taskProc 未授权、taskId 枚举、tinyurl 生成短链、内网批量探测与钓鱼页叙述均与原文一致。dedup 除自身外为不同 sink 的 MicroStrategy uploadFile/wikiScrapper 卡与不同产品 SSRF 卡（related），非同链。原文未给 MicroStrategy 具体版本，未设 affected_versions。未执行任何 PoC
url: /docs/web/generic/ssrf/web-generic-ssrf-microstrategy-shorturl-tinyurl-allowlist-echo/
draft: false
kb_aliases:
- MicroStrategy ShortURLTask
- taskProc taskId=shortURL
- tinyurl 白名单绕过
- ALLOW_DOMAINS tinyurl.com
- 短链重定向 SSRF
- 回显型 SSRF
- 可信域钓鱼托管
- mstrWebAdmin 门户
---

## 一句话结论

MicroStrategy Web SDK 的 `/servlet/taskProc?taskId=shortURL` 任务未要求认证，`ShortURLTask` 只把 `srcURL` 的域名限制为 `tinyurl.com`，随后直接 `new URL(srcURL).openConnection()` 且默认跟随 302；攻击者用 tinyurl 把短链指向内网地址或自己的服务器，即可借目标服务器发起未授权、带响应回显的 SSRF（探测内网、读取内部服务响应），还能让目标域渲染攻击者页面做同源反射 XSS 与地址栏可信的钓鱼登录页。

## 原理

- **任务端点可未授权枚举**：MicroStrategy Web SDK 以 `/servlet/taskProc?taskId=<任务名>` 分发功能，`mstrWeb` 端点默认要求 HTTP Basic，但 `taskProc` 对部分 taskId（如 `shortURL`）不校验会话。用 Intruder 枚举 taskId 即可找出无需凭据的任务。
- **白名单只校验初始 URL**：反编译 `WebTasks.jar` 中的 `ShortURLTask` 可见 `ALLOW_DOMAINS = "tinyurl.com"`，`srcURL` 参数先过 `isValidUrl()`（校验其主机属于 tinyurl.com），再检查协议是 `http`/`https`，然后 `URLConnection c = new URL(srcURL).openConnection()` 并读取响应。
- **重定向不二次校验**：`HttpURLConnection` 对 3xx 默认自动跟随 `Location`，代码没有关闭 `setInstanceFollowRedirects`，也没有在跳转后重新校验目标主机。tinyurl.com 的服务本身就是一个开放重定向，攻击者可把 `https://tinyurl.com/<code>` 指向任意地址（内网 IP、回环端口、攻击者服务器），服务端最终请求的是重定向目标，白名单形同虚设。
- **回显放大**：任务把抓取到的响应（含响应头，如内网服务的 `WWW-Authenticate: Basic realm=...`、内容长度、HTML 正文）返回给请求方，因此是回显型而非盲 SSRF，可直接枚举内网服务、读接口内容。
- **目标域渲染**：`taskEnv`/`taskContentType` 允许任务以 HTML 返回抓取内容；攻击者页面经 tinyurl 中转后由目标服务器取回并渲染，浏览器地址栏显示目标域（如 `https://<target>/servlet/taskProc?...`），页面内脚本在同源执行（反射型 XSS），也可直接托管仿冒登录表单收走凭据后再跳回真实站点。
- **为什么成立**：安全边界设计为“只允许可信短链服务我帮你抓”，但短链服务的本质就是 302 到任意 URL；只要校验发生在“初始 URL”而不是“最终解析并连接的目标”，任何允许的开放重定向/短链都可作为跳板。

## 触发条件

- 目标部署 MicroStrategy Web SDK，`/servlet/taskProc` 可达；`taskId=shortURL` 未要求有效会话。
- 服务器可出网访问 `tinyurl.com` 并能解析到内网/回环地址（典型生产内网形态）。
- 攻击者可匿名使用 tinyurl 生成短链（公共短链服务即可）。
- 若要升级为 XSS/钓鱼：任务响应以 HTML 渲染抓取内容且目标无 CSP 限制内联脚本。

## 利用步骤

1. 子域/资产枚举发现 `…/servlet/mstrWebAdmin` 等 MicroStrategy 特征路径，确认目标为 MicroStrategy Web 门户。
2. 用 Intruder 枚举 `taskProc` 的 `taskId`，筛出无需鉴权、返回预期状态的任务（本例 `shortURL`）。
3. 用 Burp Collaborator 生成回连域名，在 tinyurl 生成指向该域名的短链，构造 `srcURL=https://tinyurl.com/<code>` 请求，确认目标服务器发起请求且响应体被回显。
4. 为内网目标（`127.0.0.1:<port>`、RFC1918 地址、内部域名）分别生成 tinyurl 短链，用 Intruder 批量请求，按状态码/长度/响应头差异探测端口与服务；已发现的内部 HTTP 服务响应可直接读取。
5. 可选升级：把 tinyurl 指向攻击者托管的 HTML 页面（登录仿冒页/带脚本页面），诱导受害者打开构造好的 taskProc 链接；页面在目标域渲染，凭据被记录后再跳转真实站点。

## PoC

```text
GET /servlet/taskProc?taskId=shortURL&taskEnv=xml&taskContentType=json&srcURL=https://tinyurl.com/<code> HTTP/1.1
Host: target.example
```

其中 `https://tinyurl.com/<code>` 指向 `http://<collaborator>/` 或 `http://127.0.0.1:8080/` 等目标。响应中回显抓取结果（Collaborator 侧同时收到来自目标出口 IP 的请求）。

关键代码形态：

```java
private static final String ALLOW_DOMAINS = "tinyurl.com";
// srcURL 通过 isValidUrl()（host ∈ ALLOW_DOMAINS）与 http/https 协议检查后：
URLConnection c = new URL(srcURL).openConnection(); // 默认跟随 302，未复检 Location
```

## 变体与关联

- **钓鱼/同源 XSS 变体**：同一任务把抓取内容渲染在目标域，可用于仿冒登录页（地址栏 host 为目标域，凭据被记录后 302 回真实站点）或 `alert(document.domain)` 型反射 XSS。
- **白名单绕过族**：凡“只校验初始 URL 的 host/域名后缀、随后跟随重定向”的实现都可套用本手法；短链服务只是最便捷的开放重定向载体，自有 302 服务器同样可行。参见 [[web-generic-ssrf-redirect-chain-meta-refresh-error-body]]、[[web-generic-ssrf-curl-redirect-protocol-surface-suffix-whitelist-bypass]]。
- **同 SDK 其他任务**：[[web-generic-ssrf-microstrategy-usher-serverurl-validation-blind]]（validateUsherConfigTask 盲 SSRF）、[[web-generic-xss-wikiscrapper-url-fetch-render-reflected]]（wikiScrapper 抓取渲染 XSS）、[[web-generic-xss-microstrategy-uploadfile-task-content-xss]]。
- **内网探测**：回显内容含响应头时可判断服务类型（如 `WWW-Authenticate` 提示需要 Basic 认证），配合大量内网地址批量请求可发现内部管理面。

## 检测与防御

- **修复**：白名单校验必须在 DNS 解析后的最终 IP 上进行，并在每次重定向后重新校验；禁用自动跟随重定向（`setInstanceFollowRedirects(false)` 后自行校验每一跳），或仅允许固定业务域名且禁止 3xx。
- **修复**：任务输出不要把上游响应头/正文原样回显；`taskProc` 全面加认证与授权，禁用不需授权的预置任务。
- **加固**：抓取组件使用独立出口，拒绝回环、链路本地、RFC1918、云元数据地址；配置 CSP 禁止内联脚本与外部表单提交。
- **检测**：`taskProc` 请求中 `srcURL` 指向 tinyurl.com 等短链服务；短链服务出站访问后紧跟内网地址请求；响应中出现外部站点 HTML；内网服务日志出现来自应用服务器的异常请求。
