---
id: web-generic-xss-cookie-reflected-redirect-param-two-request
title: Cookie 型 XSS 升级为反射型：借 URL 参数把 payload 写进 cookie，再不带参数访问让页面从 cookie 取 payload 拼进 JS 执行
type: scenario
domain: web
path: web/generic/xss
technique: cookie-xss-to-reflected-via-url-set-cookie-two-request
tags:
- xss
- cookie-xss
- reflected-xss
- javascript-context
- redirect-param
- csrf-poc
- two-request
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1274
  verified_at: '2026-12-14T21:27:54+08:00'
  notes: 已对照原文及 2 张弹窗截图核对：redirect 参数写入 redirectTo cookie、页面从 cookie 取值拼入内联 JS（redirect = '<值>';）、URL 有参数/无参数两分支导致需两步请求（先写 cookie 再不带参数访问）以及 XHR+location 的 CSRF 串联 PoC 均与原文一致。原文为赏金项目、主机以 example.com 占位；未标注受影响版本。标题/别名/正文无比赛名，无 sources 字段，路径合法。
url: /docs/web/generic/xss/web-generic-xss-cookie-reflected-redirect-param-two-request/
draft: false
kb_aliases:
- cookie 型 XSS 转反射型
- redirectTo cookie 注入
- 两步请求触发 cookie XSS
- URL 参数写 cookie 触发 XSS
- 跨请求写 cookie 型 XSS
---

## 一句话结论

当登录/跳转页把 URL 参数（如 `redirect`）的值写进 cookie（如 `redirectTo`），同一页面又从该 cookie 读取值拼进内联 JS（`redirect = '<值>';`）且未转义时，攻击者先让受害者访问带 payload 的 URL 把 payload 写进其 cookie（此时不触发），再让受害者访问不带该参数的同一页面——页面改从 cookie 取值并执行，cookie 型 XSS 就被升级为可一键触发的反射型 XSS。

## 原理

- **cookie 型 XSS 的利用瓶颈**：注入点在"攻击者难以控制的 cookie"里，正常需要物理接触受害者浏览器或先有同域写 cookie 漏洞，因此通常被认为难利用。
- **应用逻辑**：`/login?redirect=<v>` 访问时，服务端把 `v` 存进 `redirectTo` cookie；页面渲染时把 cookie 值直接插入内联脚本 `redirect = '<v>';`；且"URL 带 redirect 参数则登录后跳该值，不带则跳 cookie 里的值"。
- **两步利用**：请求 1 `GET /login/?redirect=asd ';alert(document.domain)//asd` 把 payload 写进 cookie（因 URL 里带了参数，页面走 URL 分支、不执行 cookie 值）；请求 2 `GET /login/`（不带参数）时页面从 cookie 取值插入 JS，单引号闭合字符串、`//` 注释掉残余代码，payload 执行。
- **为什么成立**：URL 参数到 cookie 的同步写入，等于给了攻击者一个"跨请求写受害者 cookie"的原语；而 cookie 值进入 JS 字符串上下文时未做 JS 转义，形成稳定注入点。两步都是普通 GET，可用 CSRF/JS PoC（先 XHR 发请求 1，再 `location` 到请求 2）串联成一次点击。
- **HttpOnly 不是防线**：即使 cookie 带 HttpOnly，服务端仍会把它读出来回显进页面，XSS 照样成立；HttpOnly 只阻止 `document.cookie` 读取。

## 触发条件

- 应用存在把 URL 参数值写入 cookie 的逻辑（redirect/returnUrl/lang/theme 等 → 同名 cookie）；
- 同一页面从 cookie 读取该值并拼进内联 JS/HTML 且未按上下文转义；
- 应用对"URL 有参数/无参数"走不同取值分支（有参数用 URL、无参数用 cookie），使第二步能读到 cookie 值；
- 受害者浏览器接受这两步请求写入的 cookie（同站或第三方 cookie 策略允许），请求本身无 CSRF 防护。

## 利用步骤

1. 找登录/跳转页的 `redirect` 类参数，观察响应 `Set-Cookie` 是否把参数值写进 cookie。
2. 不带该参数访问同页，确认 cookie 值被反射进内联脚本（如 `redirect = '<cookie 值>';`）。
3. 按 JS 字符串上下文构造闭合 payload：`asd ';alert(document.domain)//asd`（单引号闭合、`//` 注释残余）。
4. 请求 1：`/login?redirect=<payload>` 写入 cookie（不触发）；请求 2：`/login` 从 cookie 读取并执行。
5. 用 CSRF/JS PoC 串联两步实现一键触发；实际利用时把 `alert` 换成窃取 token、发起敏感操作等。

## PoC

两步请求：

```text
# 1) 写入 cookie（payload 经 URL 编码）
GET /login/?redirect=asd%20';alert(document.domain)//asd
Set-Cookie: redirectTo=/asd ';alert(document.domain)//asd

# 2) 不带参数访问，页面从 cookie 取值插入 JS
GET /login/
<script>
redirect = '/asd';alert(document.domain)//asd';
</script>
```

一键触发（攻击者页面，示意）：

```html
<script>
fetch('https://example.com/login/?redirect=' +
      encodeURIComponent("asd ';alert(document.domain)//asd"),
      {credentials: 'include'})
  .then(() => { location = 'https://example.com/login/'; });
</script>
```

说明：原文 PoC 用 XMLHttpRequest 先请求带参数 URL 设置 cookie，延时后 `document.location` 跳到不带参数页面；PoC 为按原文流程重写的结构示意，域名占位。第三方 cookie 策略可能阻断第一步的 Set-Cookie，此时需诱导受害者在同站完成第一步或改用同站入口。

## 变体与关联

- 变体：写 cookie 的参数不限 redirect（lang、theme、returnUrl、utm 等）；注入点可以是 JS 字符串、HTML 属性或模板；若应用支持 cookie 值与 URL 参数同名同值，也可直接用参数污染替代两步。
- 关联：[[web-generic-xss-javascript-context-injection]]（闭合 JS 字符串注入）、[[web-generic-xss-dom-js-scheme-navigation-sink]]（客户端跳转参数的伪协议注入）、[[web-generic-xss-request-superglobal-sanitizer-gap]]（输入来源与过滤覆盖不一致的同类思路）。
- 边界：cookie SameSite=Lax/Strict 或浏览器第三方 cookie 限制会阻断跨站写 cookie，需要同站入口或诱导直接访问；payload 必须按 JS 字符串上下文正确闭合；若服务端对 cookie 输出做了 JS 转义，注入不成立。

## 检测与防御

- 检测：审计"URL 参数 → Set-Cookie"的写入逻辑与"cookie 值 → 页面/JS"的输出点；关注 redirect 类参数中的引号、分号、`alert`/`location` 等特征；对同一 IP 短时间内"带参数写 cookie + 不带参数访问"的序列可告警。
- 防御：不要把 URL 参数原样写入 cookie；cookie 值输出到页面时按上下文编码（JS 字符串用 JSON 序列化）；redirect 值做站内相对路径白名单；设置 HttpOnly/SameSite 降低影响，但不能替代输出编码。
