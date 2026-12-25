---
id: web-generic-cors-preflight-options-wildcard-allow-headers-json-csrf
title: '错配 CORS 预检击穿“强制 application/json 防 CSRF”：OPTIONS 回 Access-Control-Allow-Origin: * 且 Allow-Headers 含 Content-Type，跨源 JSON POST 预检通过并被服务端处理'
type: scenario
domain: web
path: web/generic/cors
technique: cors-preflight-options-wildcard-allow-headers-json-csrf
tags:
- cors
- csrf
- preflight
- options
- content-type
- application-json
- access-control-allow-headers
- servlet
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1499
  verified_at: '2026-12-22T02:34:48+08:00'
  notes: '已对照原文与全部 6 张截图核对：过滤器对非 application/json 的 POST 回 SC_TEMPORARY_REDIRECT、OPTIONS 回 Access-Control-Allow-Origin: *、Allow-Headers: Content-Type、Allow-Methods: GET, POST, OPTIONS；客户端 JSON POST 200 OK 且服务端处理（图 05/06 控制台 Received data:null），与原文“服务器端依旧接收到了这个请求并处理”一致；JSON 体 getParameter 为 null 的说明与原文一致；原文无组件版本与 CVE，未设 affected_versions 与 cve=[] 正确；dedup 判 new（related 为 CORS 可读类与预检 oracle、text/plain 表单 CSRF，非同一条链）；未在真实环境复测。'
url: /docs/web/generic/cors/web-generic-cors-preflight-options-wildcard-allow-headers-json-csrf/
draft: false
kb_aliases:
- ACAO * OPTIONS 预检放行
- Allow-Headers Content-Type 绕过
- 强制 application/json 防 CSRF 失效
- JSON POST 预检通过
- CORS 预检配置错误
- ACAO 白名单形同虚设
---

## 一句话结论

“POST 必须 `Content-Type: application/json`（以为 JSON 会触发预检、预检不过就发不出请求，从而防 CSRF）”的假设，会被错误的 CORS 预检配置击穿：只要过滤器对 `OPTIONS` 回 `Access-Control-Allow-Origin: *`（放行任意源）并带 `Access-Control-Allow-Headers: Content-Type`（`Access-Control-Allow-Methods` 含 POST），跨源 JSON POST 的 OPTIONS 预检就通过，浏览器随即发出真正的 JSON POST 并被服务端处理（原文实测 POST 200、服务端打印 `Received data:null`——request.getParameter 取不到 JSON 体，但请求已进入处理逻辑）。

## 原理

- 跨源 POST 使用 `Content-Type: application/json` 属“非简单请求”，浏览器先发 `OPTIONS` 预检，带 `Origin`、`Access-Control-Request-Method: POST`、`Access-Control-Request-Headers: content-type`，由服务器回答是否允许该源用该方法与请求头。
- 原文过滤器逻辑（误配）：
  - 对 POST 校验 `Content-Type` 必须存在且以 `application/json` 开头（否则 307 拒绝）——想借 JSON 触发预检做 CSRF 防护；
  - 对 `OPTIONS` 加 `Access-Control-Allow-Origin: *`，其他请求加 `abc.com`；
  - 所有响应加 `Access-Control-Allow-Headers: Content-Type`、`Access-Control-Allow-Methods: GET, POST, OPTIONS`。
  于是预检被答：“任何源、POST、允许 Content-Type” → 浏览器放行，发出真正的 JSON POST。
- 真正 POST 是否被处理与响应头 ACAO 无关：响应 ACAO 是 `abc.com`（与攻击者源不符）只导致 JS 读不到响应（原文弹 Error），请求已由 Servlet 处理。原文控制台 `Received data:null` 说明 `request.getParameter("data")` 对 JSON body 为 null，但服务端确实收到了该跨源 POST。
- 结论：CORS 的 OPTIONS 分支的 ACAO 与 `Access-Control-Allow-Headers` 是预检闸门；随手给 `*` 或把 `Content-Type` 加进 Allow-Headers（或用通配/回显任意 Origin）等于对任意源开放 JSON 预检。
- 原文另两点：`multipart/form-data`（文件上传类）不触发预检；不同浏览器（如 IE）预检触发条件有差异。

## 触发条件

- 接口要求/接受 `Content-Type: application/json` 的 POST，Cookie/Session 鉴权，无 CSRF Token、无 Origin 校验。
- CORS 过滤器：`OPTIONS` 分支 `Access-Control-Allow-Origin: *`（或回显任意 Origin）且 `Access-Control-Allow-Headers` 包含 Content-Type（Methods 含 POST）。
- 攻击者页面可发跨源 fetch/XHR 并设置 `Content-Type: application/json`。
- 受害者 Cookie 可跨站携带（未设 SameSite=Strict/Lax 限制）。

## 利用步骤

1. 抓取目标 POST 接口，确认要求/接受 `application/json` 及其 body 结构。
2. 从任意源页面发跨域 fetch `Content-Type: application/json`，在 DevTools 观察是否出现 OPTIONS 预检及其响应头：ACAO 是否 `*`/回显源、Allow-Headers 是否含 content-type、Allow-Methods 是否含 POST。
3. 预检放行后浏览器发真实 JSON POST；看服务端日志/响应（原文 status 200 OK、控制台 `Received data:null`）确认已处理。
4. 在攻击页自动化发请求，借受害者会话触发副作用（无需读取响应）。

## PoC

```html
<script>
fetch("http://target:8080/TestWeb/data/post", {   // 目标（占位）
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ data: "post method" })
});
</script>
```

原文 jQuery 客户端：

```html
<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.2.1/jquery.min.js"></script>
<script>
$.ajax({
  url: "http://localhost:8080/TestWeb/data/post",
  type: 'POST',
  contentType: "application/json",
  data: JSON.stringify({ data: "post method" }),
  success: function(d) { alert(d); },
  error: function(e) { alert("Error"); }
});
</script>
```

原文过滤器（误配）：

```java
if (request.getMethod().equals("POST")
        && (request.getHeader("Content-Type") == null || !request
                .getHeader("Content-Type").toLowerCase()
                .startsWith("application/json"))) {
    resp.setStatus(HttpServletResponse.SC_TEMPORARY_REDIRECT);
    return;
}
if (request.getMethod().equals("OPTIONS")) {
    resp.addHeader("Access-Control-Allow-Origin", "*");
} else {
    resp.addHeader("Access-Control-Allow-Origin", "abc.com");
}
resp.addHeader("Access-Control-Allow-Headers", "Content-Type");
resp.addHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
```

## 变体与关联

- 关联：[[web-generic-csrf-cors-acao-not-csrf-defense-simple-request-executed]]（同文：简单请求面，CORS 本就不拦请求）、[[web-generic-cors-options-preflight-authz-oracle]]（OPTIONS 预检鉴权缺失/枚举）、[[web-generic-csrf-json-text-plain-form-enctype]]（另一条 JSON CSRF：用 text/plain 表单绕过预检）、[[web-generic-csrf-missing-token-state-changing-endpoint]]（无 token 状态变更）。
- 变体：OPTIONS 回显任意 Origin、Allow-Headers 用 `*` 或回显 Access-Control-Request-Headers，效果等同；`text/plain`/`multipart/form-data` 本就不触发预检。
- 边界：OPTIONS 的 ACAO 不匹配源或 Allow-Headers 不含 Content-Type 时预检失败，POST 不会发出；接口有 CSRF Token、严格 Origin/Referer 校验或 SameSite=Strict 时仍可拦。

## 检测与防御

- 防御：CSRF 防御用 Token/SameSite/Origin 校验；“强制 JSON”只能算约束不能当唯一防线；CORS 的 OPTIONS 分支也用精确来源白名单（不要 `*`），Allow-Headers 只放必要项并按源校验，避免反射任意 Origin。
- 检测：日志中同一源先 OPTIONS 预检再紧跟 application/json POST；响应 ACAO 为 `*` 或回显任意 Origin；跨源 POST 返回 200 且业务被改动。
