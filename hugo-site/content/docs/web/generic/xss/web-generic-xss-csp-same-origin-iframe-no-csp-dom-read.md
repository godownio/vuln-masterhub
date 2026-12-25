---
id: web-generic-xss-csp-same-origin-iframe-no-csp-dom-read
title: CSP 只保护声明策略的文档：同源无 CSP 页面存在 XSS 时，用 iframe 嵌入受 CSP 保护页面并读取其 DOM 绕过
type: scenario
domain: web
path: web/generic/xss
technique: csp-same-origin-iframe-no-csp-dom-read
tags:
- xss
- csp
- csp-bypass
- iframe
- same-origin
- dom-access
- cookie-theft
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1325
  verified_at: '2026-12-16T15:47:47+08:00'
  notes: 已对照原文与图 01 核对：同源无 CSP 页面 B 用 iframe 嵌入带 CSP 的 A 页面并经 iframe.contentWindow.document.getElementById 读 DOM（截图弹 flag{0xffff}），原理/触发条件/PoC 与原文一致；无 CVE、无版本；dedup top 候选中 csrf-xss-same-origin-token-iframe-bypass 目的为 CSRF token 而非 CSP 绕过，非同链。
url: /docs/web/generic/xss/web-generic-xss-csp-same-origin-iframe-no-csp-dom-read/
draft: false
kb_aliases:
- iframe 绕过 CSP
- 同源 iframe 读取 CSP 页面
- 无 CSP 页面套 CSP 页面
- CSP 按文档生效
- same-origin iframe CSP bypass
---

## 一句话结论

当同源站点里同时存在两个页面：A 页面带 CSP（如 `default-src 'self'; script-src 'self'`）且敏感数据在 DOM 中，B 页面不带 CSP 且存在 XSS 注入点时，在 B 页面用 JS 动态创建 `iframe` 指向 A 页面，等加载完成后通过 `iframe.contentWindow.document.getElementById(...)` 直接读取 A 页面的 DOM 内容——A 页面的 CSP 完全无法阻止这种同源读取，于是 A 的 CSP 形同虚设。

## 原理

- **CSP 是文档级响应头/元标签**：它只约束「声明了该策略的文档」自身加载脚本、样式、图片等资源的行为，不限制同源的其他文档脚本访问它的 DOM。
- **同源策略才是 DOM 访问边界**：只要 B 与 A 同源（协议、主机、端口相同），B 中运行的 JS 就能拿到 `iframe.contentWindow.document`，无论 A 是否设置了 CSP；CSP 也不会阻止同源页面用 iframe 嵌入 A（除非 A 设置了 `frame-ancestors 'none'`，而默认一般允许 self）。
- **桥页面**：B 页面没有 CSP（或 CSP 更宽松），其自身若存在一个可执行 JS 的 XSS 注入点，攻击者就能在这个"无保护文档"里发起对 A 的 DOM 读取；读到的数据可以在 B 的上下文里外带（B 未被 CSP 限制请求）或直接 `alert` 证明。
- **原文示例**：
  - A 页面：`<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'"><h1 id="flag">flag{0xffff}</h1>`；
  - B 页面（无 CSP，模拟 XSS）：
    ```js
    var iframe = document.createElement('iframe');
    iframe.src = "A页面";
    document.body.appendChild(iframe);
    setTimeout(() => alert(iframe.contentWindow.document.getElementById('flag').innerHTML), 1000);
    ```
  - `setTimeout` 是为了等待 iframe 加载完成；原文截图弹窗显示 `flag{0xffff}`，证明 CSP 页面 A 的 DOM 被同源无 CSP 页面 B 读出。
- **本质**：CSP 保护的是"代码能否在该文档执行/加载"，而不是"该文档 DOM 能否被同源读取"；只要同源存在任何一个能执行任意 JS 的页面，整站同为该源的敏感页面都暴露在 DOM 读取下。

## 触发条件

- 同源站点内存在带 CSP 保护、且敏感数据位于 DOM 的页面 A（如 flag、token、手机号等）；
- 同源存在另一个没有 CSP 保护（或 CSP 不限制其脚本执行）的页面 B，且 B 存在可执行 JS 的 XSS 漏洞/注入点；
- A 未被 `X-Frame-Options: DENY` / CSP `frame-ancestors 'none'` 阻止同源嵌入（常规配置允许）；
- 攻击者已能在 B 页执行 JS（反射/存储/DOM XSS 均可）。

## 利用步骤

1. 枚举同源页面：找出带 CSP 的敏感页 A 与不带 CSP 且存在 XSS 的页 B；
2. 在 B 页的 XSS payload 中动态创建 `<iframe src="A 的 URL">` 并挂到 `document.body`；
3. 等待 iframe 加载完成（`setTimeout` 或 `onload`），访问 `iframe.contentWindow.document` 查询 A 页目标元素（`getElementById` / `querySelector`）；
4. 读取元素内容后，在 B 页上下文外带（B 无 CSP 限制，可直接 `fetch`/`location.href`/`new Image` 发往攻击者）或 `alert` 验证。

## PoC

```html
<!-- A 页面：带 CSP，敏感数据在 DOM 中 -->
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'">
<h1 id="flag">flag{0xffff}</h1>
```

```html
<!-- B 页面：同源、无 CSP，存在 XSS 注入点，注入下列脚本 -->
<body>
<script>
var iframe = document.createElement('iframe');
iframe.src = "/A.php";                       // 指向带 CSP 的 A 页面
document.body.appendChild(iframe);
setTimeout(() => alert(iframe.contentWindow.document.getElementById('flag').innerHTML), 1000);
</script>
</body>
```

## 变体与关联

- 变体：B 页只要能让攻击者执行任意 JS 即可（反射型/存储型/DOM XSS、HTML 注入 + 内联脚本等），不要求 B 是"无 CSP"，B 的 CSP 比 A 宽松（如允许内联/`unsafe-inline`/`script-src *`）同样可当桥。
- 变体：读出的数据还可以用来伪造 CSRF token（同源 iframe 读 token）或窃取页面中的一次性敏感信息，见 [[web-generic-csrf-xss-same-origin-token-iframe-bypass]]。
- 关联：[[web-generic-cache-poisoning-smuggling-js-hijack-csp-iframe-password-theft]]（请求走私+缓存投毒控制 CDN JS 后，借同源无 CSP 页面的 iframe 绕过 SOP 读父页明文密码，其中也用到"CSP 只保护声明策略的文档"这一性质）、[[web-generic-xss-iframe-srcdoc-user-html]]（srcdoc 继承父源）。
- 边界：A 与 B 不同源时跨源 iframe 的 DOM 不可读；A 设置 `frame-ancestors 'none'`/`X-Frame-Options: DENY` 时不能被嵌入；全站统一严格 CSP 且不存在任何无保护/可 XSS 的同源页面时，该绕过不成立。

## 检测与防御

- 根因修复：修掉 B 页面的 XSS，并对同源所有页面统一部署同样严格的 CSP（避免同源遗留无 CSP 或宽松 CSP 的页面成为桥）。
- 敏感页面加 `frame-ancestors 'none'`（或至少不放行不必要的外部嵌入）、`X-Frame-Options: DENY`；敏感数据尽量不直接渲染进 DOM；凭据 cookie 加 HttpOnly/SameSite。
- 代码/配置审计：检查 CSP 头是否只覆盖部分路由或部分子域，找出未设置 CSP 的同源页面；在 CSP report-only 中观察异常的同源嵌入与违规。
- 运行期检测：监控 CSP 违规上报、同源页面中异常创建指向其他同源页面的 iframe 并访问 DOM 的行为（可在前端审计脚本/DOM 监控中告警）。
