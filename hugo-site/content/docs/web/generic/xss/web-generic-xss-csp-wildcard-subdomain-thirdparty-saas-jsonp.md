---
id: web-generic-xss-csp-wildcard-subdomain-thirdparty-saas-jsonp
title: CSP 通配子域白名单下的 JSONP 绕过：枚举 *.example.com 子域找到第三方 SaaS 托管子域 forms.example.com 的 getKnownLead?callback= 端点，用 external script 绕过“有 nonce 时 unsafe-inline 被忽略”的策略
type: scenario
domain: web
path: web/generic/xss
technique: csp-wildcard-subdomain-thirdparty-saas-jsonp-callback
tags:
- web
- xss
- csp-bypass
- jsonp
- wildcard-subdomain
- subdomain-enumeration
- bug-bounty
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:43:27+08:00'
  notes: 已对照原文与图01-03核对：script-src 同时含 unsafe-inline 与 nonce 时 unsafe-inline 被忽略、通配子域白名单下第三方 SaaS 托管子域的 getKnownLead?callback= JSONP 绕过、注入点与 PoC 一致；按校验要求已将真实厂商名/域名/第三方 SaaS 名替换为占位符（example.com / vendor.example 等）；未实测。
url: /docs/web/generic/xss/web-generic-xss-csp-wildcard-subdomain-thirdparty-saas-jsonp/
draft: false
kb_aliases:
- CSP 白名单 通配子域 JSONP 绕过
- 第三方 SaaS 子域 JSONP
- SaaS 表单托管子域 getKnownLead callback JSONP
- forms.example.com CSP bypass
- unsafe-inline 被 nonce 覆盖
- 通配子域 子域枚举 JSONP
---

## 一句话结论

当 CSP 的 script-src 同时含 `'unsafe-inline'` 与 `nonce-…`（存在 nonce 时浏览器忽略 unsafe-inline，内联事件处理器全部失效）但白名单里放行了通配子域（如 `https://*.example.com`）时，可以枚举该通配符下的子域，找到由第三方 SaaS 托管（如 `forms.example.com` → 某 SaaS 的 `app-*.vendor.example`）且带 JSONP `callback` 回调的子域端点（`https://forms.example.com/index.php/form/getKnownLead?callback=…`），把外链 `<script src>` 指向它，即可绕过 CSP 在注入点执行任意 JS（原文以 `alert(document.domain)` 证明）。

## 原理

- **CSP 中的关键细节**：原文抓到的目标子域 `script-src` 为 `'self' 'unsafe-inline' 'nonce-<uuid>' 'self' 'unsafe-inline' https://internal.example.com https://apis.vendor-a.example https://www.vendor-a.example https://abc.cdn-vendor.example https://*.example.com https://rules.tracking-vendor.example https://analytics.vendor-b.example https://ssl.analytics-vendor.example https://def.cdn-vendor.example …`。按 CSP 规范，script-src 出现 nonce（或 hash）时 `'unsafe-inline'` 会被忽略，因此注入的 `<img src=x onerror=…>` 不执行——必须从“被允许的外部脚本源”加载 JS。
- **白名单里的通配子域**：`https://*.example.com` 放行任意 example.com 子域；公司子域中常有一部分 CNAME/重定向到第三方 SaaS（本例 `forms.example.com` → `https://app-ab19.vendor.example/index.php`，该子域由第三方营销/表单 SaaS 托管）。这些第三方 SaaS 域上的脚本同样被当作白名单源加载。
- **JSONP 作为脚本载体**：第三方 SaaS 常有 JSONP 端点（`?callback=函数名`），回调参数直接拼进响应体当作 JS 执行，是天然的“任意 JS”载体。本例该 SaaS 的 `https://forms.example.com/index.php/form/getKnownLead?callback=alert(document.domain);//` 返回 `alert(document.domain);//({"error":true,"errorCode":400,"message":"Subscriber '' is not valid"});`（图 01，截图域名为 app-lon02.vendor.example）。
- **发现路径**：作者先读了同目标的另一篇报告（“DOM XSS - auth.example.com”——其 CSP 绕过用的是白名单 `*.vendor.example` 上的回调参数），随后到被动 DNS/子域情报平台查看该目标的子域列表（图 02），发现 `forms.example.com` 并按该 SaaS 的常见端点构造 callback 完成绕过。
- **注入点**：`partners.example.com/p3/referrals/ms?i=<invite_code>&m=ANNIVERSARY&v=1` 中 `v` 被原样拼进 `content="static/images/milestones/anniversary/anniversary_1.png"`，`v=1"><script src=…>` 闭合属性后注入 `<script src>`（详见关联卡）。

## 触发条件

- 目标页存在可注入的 HTML 反射点（任何能被 CSP 放行外部脚本执行的 XSS 注入点）；
- CSP 的 script-src 放行了含通配符的自有子域（`https://*.domain`）或第三方 SaaS 域；
- `'unsafe-inline'` 虽在但被 nonce/hash 策略覆盖（或者本就依赖外链脚本）；
- 该通配子域下存在由第三方 SaaS 托管、提供 JSONP callback 的子域端点（可通过子域枚举如被动 DNS/证书透明平台发现）；
- 注入点允许注入 `<script src>` 标签（或任何可加载外部脚本的方式）。

## 利用步骤

1. 读 CSP 响应头：确认 `'unsafe-inline'` 是否被 nonce 抵消、有哪些通配符/第三方域名白名单。
2. 对通配子域做子域枚举（被动 DNS、证书透明、子域情报平台），挑出指向第三方 SaaS 的子域（如 forms.* → 营销/表单 SaaS）。
3. 在第三方 SaaS 域名上找 JSONP 端点（`callback=`/`jsonp=`/`jsoncallback=` 等参数）。
4. 构造 payload：在注入点闭合属性并插入 `<script src="https://<whitelisted-subdomain>/<jsonp-endpoint>?callback=alert(document.domain);//"></script>`。
5. 访问构造的 URL 验证弹窗（图 03 弹出 partners.example.com 的域）。

## PoC

```text
注入 URL（原文）：
https://partners.example.com/p3/referrals/ms?i=bq6ew1w9ue&m=ANNIVERSARY&v=1"><script src="https://forms.example.com/index.php/form/getKnownLead?callback=alert(document.domain);//"></script>

SaaS JSONP 响应（图 01）：
alert(document.domain);//({"error":true,"errorCode":400,"message":"Subscriber '' is not valid"});
```

## 变体与关联

- 同类：白名单为某大厂域名 + 其 OAuth revoke callback 的 JSONP 绕过（见 web/generic/xss 下 CSP 白名单 JSONP 类既有卡）。
- 同类：白名单为图片/静态资源域 + callback 前缀校验绕过。
- [[web-generic-xss-csp-self-jsonp-callback-bypass]]：script-src 'self' 下用同源 JSONP 回调。
- [[web-generic-xss-csp-wildcard-subdomain-hex-ip-host-bypass]]：通配子域白名单的另一绕法（十六进制 IP 编码子域）。
- [[web-generic-xss-invite-referral-hidden-param-attribute-injection]]：本案例的注入点（邀请链接 v 参数属性注入）。
- 思路来源：同目标的 auth.example.com DOM XSS 报告曾借第三方 SaaS 域名上的 callback 参数绕过 CSP。
- 变体：任意“自有通配子域 + 第三方 SaaS”的组合（表单/营销/建站 SaaS 托管子域）都可能提供 JSONP；子域枚举是发现它们的关键。

## 检测与防御

- 加固：CSP 避免通配子域（改为精确域名）；梳理并移除指向第三方 SaaS 的子域，或把这些子域从 script-src 剔除；用 nonce/hash 替代 unsafe-inline（本例也说明 nonce 能把内联事件封死）。
- 检测：CSP 报告（report-uri）中出现来自自有子域的异常脚本加载；对 *.domain 通配白名单做子域盘点，识别 CNAME 指向外部 SaaS 的子域；审计第三方 JSONP 端点。
