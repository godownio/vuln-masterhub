---
id: web-generic-xss-csp-unsafe-inline-inline-script-xss
title: CSP script-src 含 unsafe-inline 时内联脚本照常执行：白名单只拦外链 script src，注入的 <script> 直接弹 document.cookie
type: scenario
domain: web
path: web/generic/xss
technique: csp-unsafe-inline-inline-script-xss
tags:
- xss
- csp
- csp-bypass
- unsafe-inline
- inline-script
- stored-xss
- cookie
- web
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1535
  verified_at: '2026-12-22T14:47:28+08:00'
  notes: 已对照原文及全部截图核对：外链脚本被 CSP 拦截的报错截图、内联脚本执行弹窗与卡片描述一致；双写 payload、XHR 同源外带细节与原文一致，用户名参数已占位化。dedup 候选均为相关但不同链（unsafe-inline 只是其前提）。
url: /docs/web/generic/xss/web-generic-xss-csp-unsafe-inline-inline-script-xss/
draft: false
kb_aliases:
- CSP unsafe-inline 内联脚本
- script-src unsafe-inline XSS
- CSP 开了 unsafe-inline 等于没防
- 内联 script 绕过 CSP
- unsafe-inline 内联 XSS
- CSP 只拦外链不拦内联
---

## 一句话结论

页面启用了 CSP 但 `script-src` 带 `'unsafe-inline'`（原文示例 `script-src http://xxx/js/ 'unsafe-inline'`）时，CSP 对 XSS 基本失效：白名单外的外链 `<script src>` 会被 CSP 拦截，但注入的内联 `<script>…</script>` 照常执行——原文在留言板类页面注入内联脚本成功 `alert(document.cookie)`，把消息发给其他用户（管理员）即可窃取其 Cookie。

## 原理

- `script-src` 是 CSP 中约束脚本执行的指令：没有 `'unsafe-inline'` 时，内联 `<script>`、事件处理器、`javascript:` 等内联代码都会被拦截；加上 `'unsafe-inline'` 后，内联脚本被显式放行。
- 同一策略里 `'unsafe-inline'` 与来源白名单并存时，白名单只约束「外部脚本 URL」：白名单内的 `<script src>` 放行，不在白名单里的 `<script src>` 被拦（原文截图报 `Content Security Policy: 页面设置阻止读取位于 … 的一项资源("script-src http://…/js/ 'unsafe-inline'")`），而内联 `<script>` 不受白名单影响，直接执行。
- 开发者为了兼容大量内联脚本/调试，常在 `script-src` 里加 `'unsafe-inline'`，结果是「开了 CSP，但对内联注入的 XSS 没有任何防护」——原文原话是「明明开启了CSP，但是却对xss防护并没有任何帮助」。
- 原文场景是留言板/聊天板类页面：用户消息被当 HTML 渲染并可发给其他用户。攻击者把内联脚本作为消息发给管理员，管理员查看时脚本以其会话执行，可读 `document.cookie`（原文弹窗内容为 `userid=…`）。
- 外带受同源策略约束：原文的 XHR 示例把 `document.cookie` POST 回同源 `submit.php`（跨域请求会被同源策略挡住），实际利用时可借站内接口或其它既有通道带出。
- 原文截图里 payload 写作 `<scrscriptipt>`（疑似留言板对 `script` 关键字做了一次删除/替换，双写后还原为 `script`；原文正文未说明这层过滤，仅从截图可见）。

## 触发条件

- 响应头 CSP 的 `script-src` 含 `'unsafe-inline'`（且按 CSP 规范没有同时带 nonce/hash，否则 `'unsafe-inline'` 会被忽略；原文示例策略不含 nonce/hash）；
- 存在 HTML 注入点，能让其他用户（管理员）看到被注入的页面或消息（原文：留言板消息）；
- 注入点没有把 `<script>` 之类标签过滤掉（原文截图用 `scrscriptipt` 双写绕过留言板对 `script` 字样的处理）；
- 受害者 Cookie 非 HttpOnly（原文 `document.cookie` 能读出 `userid`）。

## 利用步骤

1. 看响应头 CSP：确认 `script-src` 是否带 `'unsafe-inline'`（如 `script-src http://xxx/js/ 'unsafe-inline'`）。
2. 找能被其他用户/管理员查看的 HTML 注入点（留言板、聊天消息等）。
3. 注入内联脚本 `<script>alert(document.cookie)</script>`；若站点对 `script` 字样有过滤，用双写形式（原文截图为 `<scrscriptipt>alert(document.cookie);</scrscriptipt>`）还原。
4. 管理员查看消息时脚本执行，读 Cookie；用同源接口（原文为 XHR POST 到 `submit.php`）把 Cookie 发回或直接利用。
5. 从站内接口的落库/回显处取回 Cookie。

## PoC

```html
<script>alert(document.cookie)</script>
```

原文截图中经留言板过滤后的写法（双写 script）：

```html
<scrscriptipt>alert(document.cookie);</scrscriptipt>
```

同源外带示例（原文 XHR 代码，引号在原文排版中丢失，这里补回；用户名参数以占位符替代）：

```html
<script>
var xmlhttp = new XMLHttpRequest();
xmlhttp.open("POST", "submit.php", true);
xmlhttp.setRequestHeader("Content-type", "application/x-www-form-urlencoded");
xmlhttp.send("to=<victim>&&message=" + document.cookie);
</script>
```

## 变体与关联

- 同文 CSP 系列：[[web-generic-csrf-csp-link-prefetch-get-csrf]]（严格 CSP 下 prefetch 预取请求做 CSRF）、[[web-generic-xss-csp-missing-default-src-link-prefetch-cookie-exfil]]（缺 default-src 时 prefetch 外带 Cookie）、[[web-generic-xss-csp-navigation-location-meta-refresh-exfil]]（CSP 不限制顶层导航）。
- 若 CSP 用 nonce/hash 取代 unsafe-inline，可转 nonce 窃取（[[web-generic-xss-csp-nonce-incomplete-script-duplicate-attr]]）或白名单 JSONP 类绕过（[[web-generic-xss-csp-wildcard-subdomain-thirdparty-saas-jsonp]]）。
- 变体：`'unsafe-eval'` 放行 `eval()`、`Function()`、字符串参数的 `setTimeout()`/`setInterval()`（原文同一节列出），可与内联执行配合；仅 `'unsafe-inline'` 时内联 `<script>` 与事件处理器即可用。
- 边界：按 CSP3 规范，`script-src` 同时出现 nonce/hash 时 `'unsafe-inline'` 被忽略（本卡场景的策略不含 nonce/hash）；CSP 违规报告只报告被拦截的资源，被 `'unsafe-inline'` 放行的内联脚本不会产生违规事件。

## 检测与防御

- 检测：响应头 CSP 中 `script-src` 含 `'unsafe-inline'`；页面把用户输入当 HTML 渲染；安全审计把「CSP + unsafe-inline」视为无 XSS 防护。
- 防御：`script-src` 去掉 `'unsafe-inline'`，改用 nonce/hash 或白名单外置脚本；对用户输入按输出上下文做 HTML 编码（根治）；Cookie 加 `HttpOnly`；CSP 违规上报接入监控。
