---
id: web-generic-csrf-cors-acao-not-csrf-defense-simple-request-executed
title: 'CORS 白名单（Access-Control-Allow-Origin: <某域名>）不是 CSRF 防护：跨域简单请求（GET/表单 POST）不触发预检照样送达并被服务端处理，CORS 只挡脚本读响应'
type: scenario
domain: web
path: web/generic/csrf
technique: cors-acao-not-csrf-defense-simple-request-executed
tags:
- csrf
- cors
- access-control-allow-origin
- simple-request
- preflight
- same-origin-policy
- servlet
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1499
  verified_at: '2026-12-22T02:34:38+08:00'
  notes: '已对照原文与全部 6 张截图核对：Servlet /data/get 与 /data/post 的 getParameter(data) 打印、过滤器对响应加 Access-Control-Allow-Origin: abc.com、GET/POST 跨源请求 200 OK 且服务端控制台仍输出 Received data:get method 与 post method（图 01-04）、前端因 ACAO 不匹配弹 Error，与原文“CORS 只防读不防发、对修改数据的请求完全没用”一致；卡内 Cookie/Session CSRF 前提属原文 API CSRF 防护语境，PoC 地址已占位；原文无组件版本与 CVE，未设 affected_versions 与 cve=[] 正确；dedup 判 new（related 为 CORS 误配可读/预检 oracle 等，非同一条链）；未在真实环境复测。'
url: /docs/web/generic/csrf/web-generic-csrf-cors-acao-not-csrf-defense-simple-request-executed/
draft: false
kb_aliases:
- CORS 不是 CSRF 防御
- Access-Control-Allow-Origin 防 CSRF 误区
- ACAO 只防读不防发
- 跨域请求 响应读不到 但已被执行
- 简单请求 CSRF 不触发预检
---

## 一句话结论

`Access-Control-Allow-Origin`（哪怕只放行某个指定域名）只决定浏览器是否把跨域响应交给页面脚本读取，并不阻止跨域请求送达；跨源页面用 XHR/fetch 或表单发起的 GET / 表单 POST（简单请求，不触发预检）仍会 200 到达并被后端执行（原文 Tomcat 控制台照常打印 Received data），前端只是走 error 回调——“用 CORS 防 CSRF”是误解，状态变更接口仍可被 CSRF 盲打。

## 原理

- 浏览器同源策略限制的是**读取响应**：跨源 XHR/fetch 先把请求发出去，之后才检查响应头 `Access-Control-Allow-Origin` 是否匹配；不匹配就不把响应暴露给脚本（jQuery 进 error 回调）。副作用在响应阶段之前就发生了。
- “简单请求”不触发 OPTIONS 预检：方法为 GET/HEAD/POST，`Content-Type` 为 `application/x-www-form-urlencoded`、`multipart/form-data` 或 `text/plain`，且没有自定义请求头。提交表单/默认 jQuery `data:{}` 都是这种编码，直接发。
- 原文 demo：两个 Servlet（`/data/get`、`/data/post`）把 `request.getParameter("data")` 打印到控制台并回显；CORS 过滤器只加 `resp.addHeader("Access-Control-Allow-Origin", "abc.com")`。从非 abc.com 源的页面 `$.ajax` 请求：
  - 浏览器弹 `Error`（读不到响应），network 面板 Status 200 OK、响应头 `Access-Control-Allow-Origin: abc.com`；
  - Tomcat 控制台输出 `Received data:get method` / `Received data:post method`（POST 用默认表单编码）。
- 结论：CORS 头与请求是否被处理无关；若接口靠 Cookie/Session 鉴权又无 CSRF Token/Origin 校验，跨站页面即可让浏览器带 Cookie 发出写请求（读不到响应也能盲打）。

## 触发条件

- 目标存在基于 Cookie/Session 鉴权的状态变更接口，且无 CSRF Token、无 Origin/Referer 校验。
- 攻击者能诱导受害者浏览器访问第三方页面（或存在同源 XSS）。
- 请求可构造成简单请求（GET，或表单 POST 的三种简单 Content-Type，无自定义头）。
- 响应是否可读不影响利用；ACAO 是否存在/是否匹配都不改变请求已被处理的事实。

## 利用步骤

1. 找状态变更接口（如 `POST /data/post`），确认 Cookie 会话鉴权、无 CSRF token、无 Origin/Referer 检查。
2. 确认可用 HTML 表单或默认编码 XHR 构造（`application/x-www-form-urlencoded` / `multipart/form-data` / `text/plain`）。
3. 在攻击者页面放自动提交的 `<form>` 或 `$.ajax`/fetch 指向目标。
4. 受害者带 Cookie 访问 → 请求送达并被执行（CORS 失败只让 JS 读不到响应）。
5. 用副作用或服务端日志验证（原文看 Tomcat 控制台 Received data）。

## PoC

```html
<html>
<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.2.1/jquery.min.js"></script>
<script>
$.ajax({
  url: "http://target:8080/TestWeb/data/post",   // 目标地址（占位）
  type: 'POST',
  data: { data: "post method" },                 // 默认 form-urlencoded：简单请求，无预检
  success: function(d) { alert(d); },            // ACAO 不匹配 → 走 error
  error: function(e) { alert("Error"); }
});
</script>
</html>
```

服务端仅回 `Access-Control-Allow-Origin: abc.com` 时：前端报 Error，但后端仍收到并处理（原文 `Received data:post method`，截图 02/04）。

## 变体与关联

- 关联：[[web-generic-cors-reflect-origin-credentials-read]]、[[web-generic-cors-wildcard-star-anonymous-read]]（CORS 误配导致“读得到”的另一面；本卡是“读不到但请求已执行”）、[[web-generic-csrf-json-text-plain-form-enctype]]、[[web-generic-csrf-uebersicht-localhost-run-shell-command-text-plain-form]]、[[web-generic-csrf-missing-token-state-changing-endpoint]]（简单请求 CSRF 的其它入口）。
- 变体：`<img src>`/隐藏 `<form>` 无需 JS；带凭证 XHR（`withCredentials`）即使读不到响应，请求照发。
- 边界：若接口强制 `application/json` 或自定义头，会触发预检，正常 CORS 配置可阻断跨域发送；但错误配置会使其失效（[[web-generic-cors-preflight-options-wildcard-allow-headers-json-csrf]]）；Cookie 设 SameSite=Strict/Lax 亦可阻断跨站携带。

## 检测与防御

- 防御：状态变更接口加 CSRF Token；校验 Origin/Referer 白名单；Cookie 用 SameSite=Lax/Strict；规范要求 GET 不做状态变更；不要把 ACAO 当 CSRF 防线。
- 检测：服务端日志里来自外部 Origin/Referer 的写请求或 200 写操作；前端普遍报 CORS error 而后端有对应写操作；跨源表单提交模式。
