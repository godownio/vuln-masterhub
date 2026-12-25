---
id: web-generic-cors-missing-vary-client-cache-poisoning-header-xss
title: CORS 缺 Vary：Origin 的客户端缓存投毒：自定义头反射 XSS 经跨域请求写入浏览器缓存后随导航触发
type: scenario
domain: web
path: web/generic/cors
technique: cors-missing-vary-client-cache-poisoning-header-xss
tags:
- cors
- cache-poisoning
- xss
- vary-origin
- custom-header
- browser-cache
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T20:13:09+08:00'
  notes: 已对照原文核对：自定义头 X-User-id 反射 XSS、ACAO:* + Allow-Headers 放行跨域发头、缺 Vary:Origin 时响应按 URL 进浏览器缓存、受害者导航渲染触发，与原文 Client-Side cache poisoning 一节一致；原文未给可复跑 PoC，卡内 XHR 为示意。
url: /docs/web/generic/cors/web-generic-cors-missing-vary-client-cache-poisoning-header-xss/
draft: false
kb_aliases:
- 缺 Vary Origin 缓存投毒
- 自定义头反射 XSS 跨域投递
- CORS 客户端缓存投毒
- X-User-id 反射 XSS
---

## 一句话结论

页面把自定义请求头（如 `X-User-id`）未编码反射进 HTML 时，正常无法让受害者浏览器跨域发送该头；若 CORS 同时允许任意 Origin 且 `Access-Control-Allow-Headers` 放行该头，攻击者页面即可带恶意头发起请求；响应未带 `Vary: Origin` 时会被浏览器按 URL 缓存，受害者随后导航到该 URL 即渲染缓存中的注入脚本，形成客户端缓存投毒型 XSS。

## 原理

- **自定义头反射 XSS 的利用障碍**：浏览器禁止跨域脚本随意设置自定义请求头，没有 CORS 时攻击者无法让受害者的浏览器向目标发送带恶意 `X-User-id` 的请求。
- **CORS 放行发送**：目标返回 `Access-Control-Allow-Origin: *` 且 `Access-Control-Allow-Headers: X-User-id` 时，攻击者页面的 XHR 可以设置该头并发出请求；服务端把该头值未编码地回显到 HTML 响应体（如 `Invalid user: <svg/onload=...>`）。
- **XHR 不渲染，但缓存会**：XHR 拿到的响应本身不会被当作页面渲染；但响应缺少 `Vary: Origin` 时，浏览器缓存的键只按 URL，带注入内容的响应被存入缓存。
- **导航触发**：受害者之后访问同一 URL 时，浏览器直接使用缓存响应并渲染 HTML，注入的脚本执行——攻击者页面负责“投毒”，受害者正常导航负责“触发”。
- **成立前提**：反射点位于 HTML 上下文且未编码；CORS 允许发送该自定义头；缓存策略允许存储该响应（无 no-store，且响应可缓存）；受害者与攻击者页面为同一浏览器会话。

## 触发条件

- 页面存在自定义请求头反射（未编码输出到 HTML）；
- 目标返回 `Access-Control-Allow-Origin: *`（或攻击者 Origin）且 `Access-Control-Allow-Headers` 包含该头；
- 响应可被浏览器缓存且未声明 `Vary: Origin`；
- 受害者先访问攻击者页面（触发投毒），随后导航到被投毒的 URL。

## 利用步骤

1. 探测自定义头反射：向页面发送带特殊字符的自定义头，观察是否出现在 HTML 响应中。
2. 确认 CORS 允许：响应含 `Access-Control-Allow-Origin: *` 且 `Access-Control-Allow-Headers` 含该头（必要时先发 OPTIONS 预检）。
3. 在攻击者页面用 XHR 设置恶意头值发起请求，使响应进入浏览器缓存。
4. 诱导受害者在同一浏览器中导航到该 URL，缓存响应被渲染，脚本执行。

## PoC

```javascript
var xhr = new XMLHttpRequest();
xhr.open('GET', 'https://victim.example/page', true);
xhr.setRequestHeader('X-User-id', '<svg/onload=alert(document.domain)>');
xhr.send();
// 响应被浏览器缓存；受害者随后访问 https://victim.example/page 时渲染缓存内容
```

## 变体与关联

- 变体：反射点也可在 `User-Agent`/`Referer` 等浏览器自动发送的头，此时不需要 CORS 发送原语，只需缓存投毒；`Vary` 缺失的键可能是 Origin、Cookie 等。
- 关联：CORS 反射 Origin 带凭证读取 [[web-generic-cors-reflect-origin-credentials-read]]；请求头反射 XSS [[web-generic-xss-request-header-html-attribute-breakout]]；服务端缓存投毒 [[web-generic-cache-poisoning-origin-crlf-ie-edge-utf7-xss]]；未键头缓存投毒 [[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]。
- 边界：现代浏览器对 XHR 响应缓存行为有差异；若响应含 `Set-Cookie`/`Cache-Control: no-store` 则不可缓存；攻击需要同一浏览器上下文。

## 检测与防御

- 检测：审计自定义头在 HTML 中的反射；检查动态 ACAO 响应是否带 `Vary: Origin`。
- 防御：动态生成 ACAO 时必须同时返回 `Vary: Origin`；个性化响应加 `Cache-Control: no-store`；严格 Origin 白名单；对所有输出按上下文编码。
