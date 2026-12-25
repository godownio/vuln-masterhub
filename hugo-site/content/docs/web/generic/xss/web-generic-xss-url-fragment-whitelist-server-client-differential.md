---
id: web-generic-xss-url-fragment-whitelist-server-client-differential
title: DOM XSS 的 URL fragment 白名单绕过：服务端只收到
type: scenario
domain: web
path: web/generic/xss
technique: url-fragment-not-sent-server-client-location-href-dom-xss
tags:
- xss
- dom-xss
- url-fragment
- hash
- whitelist-bypass
- location-href
- document-write
- parser-differential
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T03:22:59+08:00'
  notes: '已对照 content.md 与 61 张截图逐张核对：DVWA xss_d high.php 白名单 switch 源码(图18)、?default=English#<script>alert(document.cookie)</script> 弹窗(图19)、DOM 中 option 值 English#%3Cscript%3E... 与 script 执行(图20)均与原文一致；原文文字写 English##<script>...，截图实为单 #，卡片两处均已如实记录；WebGoat Backbone Router test/:param 路由(图61)一致；正文/别名无比赛名；未本机复现。'
url: /docs/web/generic/xss/web-generic-xss-url-fragment-whitelist-server-client-differential/
draft: false
kb_aliases:
- URL fragment 绕过白名单
- null
- English##<script>
- location.href 含 fragment DOM XSS
- 服务端白名单 客户端 hash 绕过
- hash 路由 DOM XSS 白名单
- DVWA High DOM XSS 绕过
---

## 一句话结论

当页面一边在服务端用白名单校验 URL 参数（如 `switch ($_GET['default'])` 只放行 English/French/German/Spanish），一边在客户端把 `document.location.href` 里的该参数值取出来 `document.write` 进 DOM 时：在合法值后追加 `#<script>...</script>` 即可绕过——URL fragment（`#` 及其后内容）不会随请求发给服务端，服务端只看到 `default=English` 通过白名单，而浏览器端 JS 读到的 `location.href` 却包含完整 fragment，把 payload 写进 DOM 就触发 XSS。

## 原理

- **两层校验的差异**：服务端校验的是它收到的请求参数（`$_GET['default']`），此时 `#` 之后的部分根本不在 HTTP 请求里；客户端 DOM 代码却直接读 `document.location.href`（含 `#fragment`）。
  - 服务端（High 级 DOM XSS 示例）：`switch ($_GET['default']) { case "French": case "English": case "German": case "Spanish": break; default: header("location: ?default=English"); exit; }` —— 只允许列出的语言值。
  - 客户端：`if (document.location.href.indexOf("default=") >= 0) { var lang = document.location.href.substring(document.location.href.indexOf("default=")+8); document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>"); }` —— 直接拿整个 href 的尾巴拼进 HTML。
- **fragment 不发送给服务器**：URL 标准规定 `#` 之后为 fragment，仅浏览器本地使用。请求 `?default=English##<script>alert(document.cookie)</script>` 时，服务端收到的 `default` 是 `English`（白名单通过），而浏览器中 `document.location.href` 仍是完整串，JS 取到 `English##<script>alert(document.cookie)</script>`。
- **document.write 把它当 HTML 解析**：`<option value='English##...'>` 之后出现 `<script>` 标签即执行（原文截图 DOM 中可见 `<option value="English#%3Cscript%3E...">` 随后是 `<script>alert(document.cookie)</script>`）。原文说明：“这里的 `##` 是 URL 的锚点，让浏览器判断这里终止，主要是让本地存储这个 xss 语句，发送到服务端进行验证的是 `##` 前面的内容”。
- **同型案例**：WebGoat 的 DOM XSS 也是前端路由（Backbone Router）从 URL 取 `start.mvc#test/<script>alert(document.cookie)`：`#` 后的 `test/...` 由前端路由/参数解析，后端只看到 `#` 前的路由；原文注“输入 `<script>` 会自己补全，所以不用输入 `</script>`”。

## 触发条件

- 页面存在把 `location.href`/`location.hash` 等（包含 fragment 的完整 URL）取参数并写入 DOM 的 sink（document.write、innerHTML 等）。
- 同一参数上存在服务端白名单/格式校验，而该校验基于服务端收到的请求（不含 fragment）。
- 浏览器 URL 可以把 payload 放在 `#` 之后且不缺 `=` 等需要的前缀。
- 上下文允许插入 `<script>`（或 `<img onerror>` 等）标签执行。

## 利用步骤

1. 找到 DOM 型参数（如 `default`），确认前端有从 `location.href` 取值写 DOM 的代码。
2. 发正常值（`?default=English`）确认存在；发非法值（`?default=xxx`）确认会被服务端重定向/拦回默认值。
3. 构造 `?default=English##<script>alert(document.cookie)</script>`：`#` 后为 payload。
4. 服务端只收到 `default=English` → 白名单通过；浏览器端 JS 读完整 href → `document.write` → 弹窗。
5. 浏览器解码：若 payload 中的尖括号被 URL 编码可按前端 `decodeURI` 逻辑调整；成功后换 `document.cookie` 外带或 XSS 平台脚本。
6. WebGoat 类前端路由场景同理：先看路由 JS 源码找到测试路由（如 `start.mvc#test/`），再把 payload 放到 `#` 后。

## PoC

```text
?default=English##<script>alert(document.cookie)</script>
```

```text
# WebGoat 前端路由（Backbone）同型：
start.mvc#test/<script>alert(document.cookie)
```

原文截图为 DVWA DOM XSS High 级：`?default=English#<script>alert(document.cookie)</script>`（DOM 中出现 option 值与 script）弹窗成功；未在本机复现。

## 变体与关联

- 变体：前端 hash 路由（React/Vue/Backbone 等的 `#/path`）从 hash 取参数的地方，服务端路由校验同样看不到 `#` 后内容。
- 关联既有卡：[[web-generic-xss-hash-route-param-jquery-html-sink]]、[[web-generic-xss-hash-double-read-toctou-iframe-onload]]、[[web-generic-xss-dom-js-scheme-navigation-sink]]。
- 同源思路：CSP 等只对服务端看到的参数做限制的场景，同样要按“客户端实际读到的原始 URL”评估。

## 检测与防御

- 服务端校验必须与客户端 sink 使用的数据源一致：前端从 URL 取参数应使用 `URLSearchParams.get(name)` 取单个查询参数（不含 fragment），不要用 `location.href.substring(...)` 拼全串。
- 输出上下文编码：DOM 输出用 `textContent`/`setAttribute`（`option.value = lang`）而不是 `document.write` 拼 HTML。
- 对所有来自 URL/hash/路由的输入做白名单校验并拒绝含标签字符；hash 参数同样视为不可信。
- CSP 禁止内联脚本；审计前端代码中 `document.location`/`location.hash` 进入 `innerHTML`/`document.write`/`eval` 的情况。
