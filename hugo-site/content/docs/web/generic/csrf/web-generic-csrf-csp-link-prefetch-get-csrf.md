---
id: web-generic-csrf-csp-link-prefetch-get-csrf
title: CSP 严格策略下 <link rel=prefetch> 预取请求仍会发出：Chrome 不拦、Firefox 拦，静态注入预取链接对站内 GET 敏感端点做 CSRF
type: scenario
domain: web
path: web/generic/csrf
technique: csp-link-prefetch-get-csrf
tags:
- csrf
- csp
- csp-bypass
- link-prefetch
- prefetch
- resource-hint
- html-injection
- chrome
- firefox
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1535
  verified_at: '2026-12-22T14:47:31+08:00'
  notes: 已对照原文及截图核对：严格 CSP 下 prefetch 预取请求仍发出的实证、Chrome 不拦与 Firefox 拦的差异、原文 payload 误写 src= 的说明均与原文一致；dedup_review 关于与既有 prefetch 外带卡在触发条件、过程、环境结论与目的上均不同的理由成立。
url: /docs/web/generic/csrf/web-generic-csrf-csp-link-prefetch-get-csrf/
draft: false
kb_aliases:
- CSP 绕过 prefetch CSRF
- link rel=prefetch 绕过 CSP
- prefetch 预取 任意 GET 请求
- CSP 严格 prefetch 不拦
- 预取链接 CSRF
- 资源提示绕过 CSP
- link prefetch CSRF
---

## 一句话结论

当页面 CSP 配得很严（原文示例 `default-src 'none'; connect-src 'self'; frame-src 'self'; script-src http://xxxx/js 'sha256-…'; font-src …; style-src 'self' 'unsafe-inline'; img-src 'self'`，内联脚本、外链脚本、图片外带全被挡）时，只要存在 HTML 注入点，注入 `<link rel="prefetch" href="...">` 仍会让浏览器发出预取请求——原文实测 Firefox 会拦截跨源预取（除非同源），Chrome 不拦截；把 href 指向站内 GET 敏感端点（原文测试环境 admin 才能用的 `submit.php?addadmin=123456`），管理员查看消息时就会以管理员身份发出该 GET 请求，形成 CSP 挡不住的 CSRF。

## 原理

- CSP 按请求类型（initiator/destination）选择指令来放行资源；`<link rel="prefetch">` 是资源提示（resource hint），原文指出该标签当时「已经被加入到现在的 csp 草案中，但是的确还没有施行」——即当时浏览器没有把它纳入 CSP 约束。
- 原文对比测试：Firefox 在 CSP 规范落实上领先，跨源 prefetch 请求会被拦（除非同源）；Chrome 不拦，请求照常发出（原文刷新后在网络面板看到请求已发出）。所以「滴水不漏」的 CSP 在 Chrome 下仍留着这条请求通道。
- 预取请求是浏览器对 href 发起的真实 GET（属于 no-cors 资源请求，对目标 URL 带 Cookie），不是 `fetch`/`img`/`script` 类型，因此 `connect-src 'self'`、`img-src 'self'`、`script-src` 白名单都管不到它。
- 与站内 GET 状态变更端点组合：原文测试环境 admin 有特殊权限，可以添加管理员（后台表单 `method=get action=submit.php`，参数 `addadmin`）。给管理员发一条含 `<link rel="prefetch" href="http://xxxx/submit.php?addadmin=123456">` 的消息，管理员浏览器预取该 URL → 以管理员会话执行 GET → 添加管理员。
- 原文的 payload 写作 `<link rel="prefetch" src="http://xxxx/submit.php?addadmin=123456">`（prefetch 实际取 `href`，原文前面示例也把 href 误写成 herf）。

## 触发条件

- 目标页面 CSP 严格（如 `default-src 'none'` + 白名单），但存在 HTML 注入点，能注入 `<link>` 标签并让管理员/其他用户浏览（原文：留言板消息）；
- 受害者使用不拦截 prefetch 的浏览器（原文实测 Chrome 不拦；Firefox 会拦跨源请求，除非同源）；
- 站内存在 GET 方式、凭 Cookie 即可执行的状态变更端点（如原文 admin 专属的 `submit.php?addadmin=…`），且无 CSRF Token/Referer 校验；
- 注入的 link 被浏览器当作资源提示处理（原文刷新页面后请求发出）。

## 利用步骤

1. 读响应头确认 CSP 严格（`default-src 'none'` 等），同时确认注入点可以注入标签（`<link>`）。
2. 找站内 GET 敏感端点（原文：admin 专属的 `form method=get action=submit.php` + `addadmin` 参数）。
3. 构造 `<link rel="prefetch" href="http://victim/submit.php?addadmin=123456">`，通过留言板等注入点发给管理员。
4. 管理员查看页面后，浏览器对 href 发起预取 GET（带管理员 Cookie），GET 端点被执行。
5. 确认效果（如管理员列表新增账号）。

## PoC

```html
<!-- 原文测试环境：admin 专属的添加管理员表单（GET） -->
<form method="get" action="submit.php">
  <input type="text" class="form-control" name="addadmin">
  <input type="submit" value="send">
</form>

<!-- 发给管理员的 payload：预取链接指向该 GET 端点 -->
<link rel="prefetch" href="http://victim.example/submit.php?addadmin=123456">
```

说明：原文正文该 payload 误写为 `src=`；`<link rel=prefetch>` 实际使用 `href`。

## 变体与关联

- [[web-generic-xss-csp-missing-default-src-link-prefetch-cookie-exfil]]：CSP 缺 default-src 时用 `rel=prefetch` 外带 Cookie（需要先有内联 JS 执行）；本卡是 CSP 严格（`default-src 'none'`）下无需任何 JS、只靠静态 link 标签发起请求做 CSRF。该卡把「写了 `default-src 'self'` 会拦住 prefetch」列为边界，本卡原文（2016 年 Chrome）实测 `default-src 'none'` 下 prefetch 仍发出、Firefox 拦截——结论随浏览器版本/实现而异，引用时以版本为准。
- [[web-generic-xss-dns-prefetch-csp-cookie-dns-exfil]]：`rel=dns-prefetch` 只做 DNS 解析，不发 HTTP 请求；prefetch 发完整 GET。
- [[web-generic-xss-csp-navigation-location-meta-refresh-exfil]]：CSP 不限制顶层导航（`location.href`/meta refresh）；本卡是资源提示请求不受 CSP 约束。
- [[web-generic-csrf-token-validation-request-method-get-bypass]]：GET 端点无 CSRF 保护的通用前提。
- 变体：同类资源提示还有 `rel=preconnect`/`rel=dns-prefetch`（只建立连接/解析 DNS，不发请求）；原文提到 prefetch 当时已被写入 CSP 草案但未施行。

## 检测与防御

- 检测：严格 CSP 的页面若存在 HTML 注入，检查是否可注入 `<link rel=prefetch>`；访问日志中看带 `Purpose: prefetch` 的请求（同库既有验证：prefetch 请求带该请求头），尤其注意带 `addadmin` 等敏感参数的 GET；CSP 报告里 prefetch 类请求在当时不受约束。
- 防御：状态变更接口一律用 POST + CSRF Token + 校验 Origin/Referer，禁止 GET 改状态；对用户输入做 HTML 编码（根治注入）；原文指出 prefetch 标签当时已进 CSP 草案但未施行，最终要靠浏览器按规范把 prefetch 纳入 CSP 约束；不要把 CSP 当作 CSRF 的防线。
