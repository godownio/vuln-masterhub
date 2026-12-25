---
id: web-generic-xss-wordpress-nopriv-ajax-json-encode-html-injection
title: WordPress 插件未授权 AJAX（wp_ajax_nopriv）响应 HTML 注入：POST 参数回显进 HTML 单引号属性 + json_encode 未加 JSON_HEX_TAG 且响应 Content-Type 为 text/html → 未认证反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-nopriv-ajax-json-encode-html-injection-xss
tags:
- wordpress
- plugin
- xss
- ajax
- json-encode
- content-type
- nopriv
- unauth
- php
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:33:45+08:00'
  notes: 已对照原文核对：wp_ajax_nopriv_evo_mdt 注册、mdt_form 单引号属性回显、json_encode 无 JSON_HEX_TAG、响应 Content-Type text/html 均与原文一致；PoC 为按原文机制的示意构造（原文未给完整 payload），未运行 PoC
url: /docs/web/generic/xss/web-generic-xss-wordpress-nopriv-ajax-json-encode-html-injection/
draft: false
kb_aliases:
- wp_ajax_nopriv XSS
- json_encode 未转义 HTML
- JSON_HEX_TAG
- WordPress AJAX HTML 注入
- WordPress 插件未授权反射型 XSS
- Content-Type text/html JSON XSS
- evo_mdt
---

## 一句话结论

WordPress 插件把 AJAX 动作同时注册到 `wp_ajax_` 与 `wp_ajax_nopriv_`（未登录可调），回调把未过滤的 POST 参数回显进 HTML 属性后 `json_encode()` 输出；`json_encode` 默认不转义 `<`/`>`（没有 `JSON_HEX_TAG` 等标志），而该 AJAX 响应的 `Content-Type` 是 `text/html`，浏览器就会把 JSON 字符串里的 HTML 当页面解析——攻击者 POST 一个带单引号逃逸的 payload 即可在未认证状态下触发反射型 XSS（原文为例：EventON 插件的 `evo_mdt` 动作）。

## 原理

- **未授权注册**：插件 `add_action('wp_ajax_evo_mdt', array($this,'evomdt_ajax')); add_action('wp_ajax_nopriv_evo_mdt', ...)`——nopriv 让未登录用户也能调用该 AJAX 动作。
- **回显链**：`evomdt_ajax` 读 `$_POST['type']`，`newform` 时调 `mdt_form($_POST['eventid'], $_POST['tax'])`，`editform` 时还带 `$_POST['termid']`；`mdt_form` 用 `ob_start()` 拼 HTML：`<input type="hidden" class='field' name='eventid' value='<?php echo $eventid;?>'/>`（`termid`/`tax` 同形式），变量未做任何转义（无 `htmlspecialchars`/`esc_attr`）。
- **json_encode 默认行为**：回调最后 `echo json_encode(array('content'=>$this->mdt_form(...), 'status'=>'good'));`。不带第二个参数时 `json_encode` 只转义双引号/反斜杠（默认还会把 `/` 写成 `\/`），不会把 `<`、`>` 变成 `\u003C`/`\u003E`——即不做 `JSON_HEX_TAG`/`JSON_HEX_APOS`/`JSON_HEX_QUOT`/`JSON_HEX_AMP` 的十六进制转义。
- **为什么浏览器会执行**：该响应为 `Content-Type: text/html; charset=UTF-8`（原文给出响应头）。浏览器按 HTML 解析整段响应：JSON 的引号/花括号只是文本，`<img src=x onerror=...>` 这类标签会被渲染并执行。用 `eventid=x'><img src=x onerror=...>` 闭合 `value='...'` 的单引号属性即可逃逸注入 HTML/JS。
- **未认证**：nopriv 钩子由 `admin-ajax.php` 在未登录时触发（`wp_ajax_nopriv_{action}`），无需任何账号。
- **发现**：`grep -rain "add_action([ ]*['\"]wp_ajax_"` 列出所有 AJAX 注册（找出 nopriv 的动作），再看 handler 的回显。

## 触发条件

- WordPress 站点启用带 `wp_ajax_nopriv_` 未授权 AJAX 的插件（原文：EventON 核心的 `evo_mdt`）。
- 回调把用户输入回显进 HTML 且未转义，末尾 `json_encode` 未带 `JSON_HEX_*` 标志。
- 响应 `Content-Type` 为 `text/html`（未显式 `wp_send_json()` 时常见），浏览器才会渲染 HTML。
- 攻击者可直接访问 `wp-admin/admin-ajax.php`。

## 利用步骤

1. `grep -rain "add_action([ ]*['\"]wp_ajax_"`（或插件目录搜 `wp_ajax_nopriv_`）找出未授权 AJAX 动作。
2. 看 handler 是否把 `$_POST` 变量回显进 HTML（`grep -rain "\\$_\(GET\|POST\)"` 辅助定位输入点）。
3. 抓响应确认 `Content-Type: text/html` 且 `json_encode` 没有 `JSON_HEX_*`。
4. POST 到 `wp-admin/admin-ajax.php`：`action=evo_mdt&type=newform&tax=x&eventid=x'><img src=x onerror=alert(document.domain)>`。
5. 响应 JSON 中出现注入的 HTML，浏览器按 text/html 解析即执行。

## PoC

```http
POST /wp-admin/admin-ajax.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

action=evo_mdt&type=newform&tax=x&eventid=x'><img src=x onerror=alert(document.domain)>
```

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8

{"content":"...<input type=\"hidden\" class='field' name='eventid' value='x'><img src=x onerror=alert(document.domain)>'/>...","status":"good"}
```

（示意：`json_encode` 会把响应里的 `"` 转义为 `\"`，但单引号、`<`、`>`、`=` 原样保留。）

## 变体与关联

- 变体：`termid`（editform）与 `tax` 同源；`$_GET` 同理；任何 `json_encode` 响应 + `text/html` 的反射点同型；若插件用 `wp_send_json()` 则 Content-Type 变 `application/json`，浏览器不渲染，此路不通。
- 关联卡：[[web-generic-xss-lylme-apply-url-contenttype-override]]（Content-Type 被覆盖回 text/html + json_encode 只转义斜杠）、[[web-generic-xss-jsonp-callback-html-content-type-reflected-xss]]（JSONP 回调 + text/html）。
- 边界：若回显前做了 htmlspecialchars/esc_attr、设置了 `JSON_HEX_*`、或响应 Content-Type 为 application/json，则无法执行。

## 检测与防御

- 检测：访问日志中 `admin-ajax.php` 的 nopriv action 请求带 `<`、引号、`onerror` 等 payload；WAF 对 admin-ajax 参数中的 HTML 标签告警。
- 防御：AJAX 回显一律 `esc_attr`/`esc_html`，或改用 `wp_send_json()`（`application/json`）；不要在 `wp_ajax_nopriv_` 动作里回显用户输入；`json_encode` 加 `JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP`。
