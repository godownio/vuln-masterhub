---
id: web-generic-xss-anchor-cms-current-url-sanitize-path
title: Anchor CMS current_url 经 FILTER_SANITIZE_URL+parse_url 取 PATH 后回显 404 页：<> 未被过滤导致反射 XSS
type: scenario
domain: web
path: web/generic/xss
technique: anchor-cms-current-url-sanitize-url-path-reflection-xss
tags:
- php
- anchor-cms
- xss
- reflected
- filter-sanitize-url
- path-info
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:54:47+08:00'
  notes: 已对照原文与图片核对 current_url/detect/format 与 404 回显；未实测 PATH_INFO 环境
url: /docs/web/generic/xss/web-generic-xss-anchor-cms-current-url-sanitize-path/
draft: false
kb_aliases:
- Anchor CMS 反射 XSS
- current_url XSS
- FILTER_SANITIZE_URL 保留尖括号
- system/uri.php detect
- 404 页面 XSS
---

## 一句话结论

Anchor CMS 的 404 模板把 `current_url()` 直接输出到页面；`Uri::current()` 对 `REQUEST_URI/PATH_INFO` 依次做 `FILTER_SANITIZE_URL` 和 `parse_url(..., PHP_URL_PATH)`，而 `FILTER_SANITIZE_URL` 的字符白名单包含 `<` `>` `"` `'` 等，`<script>` 会原样留在路径里，最终 404 页回显造成反射型 XSS。

## 原理

- `system/uri.php` 的 `detect()` 从 `REQUEST_URI`/`PATH_INFO` 取值，经 `filter_var($uri, FILTER_SANITIZE_URL)` 后 `parse_url($uri, PHP_URL_PATH)` 取路径；`format()` 里再做一次 `rawurldecode` + `FILTER_SANITIZE_URL`。
- `FILTER_SANITIZE_URL` 的规则是「删除除字母、数字及 `$-_.+!*'(),{}|\\^~[]`<>#%";/?:@&=.` 之外的字符」——尖括号、引号都在允许列表里，因此它只能防止明显非 URL 字符，不能防 XSS。
- `parse_url` 只做结构解析，不编码路径内容；`themes/default/404.php` 中 `<?php echo current_url(); ?>` 处于 HTML 上下文且未 `htmlspecialchars`，`<script>` 被浏览器解析执行。
- 边界：路径不能被 Web 服务器规范化丢弃（Apache/nginx 默认允许 PATH_INFO 中的 `<>` 作为普通路径字符）；若入口对 URL 做了实体编码或输出转义则不成立。

## 触发条件

- Anchor CMS 存在 404 模板回显 `current_url()` 的页面。
- Web 服务器接受路径中的 `<`、`>` 等字符（PATH_INFO 模式）。
- 受害者访问攻击者构造的链接。

## 利用步骤

1. 访问站点任意不存在的路径，并把 `<script>alert(1)</script>` 拼在入口文件后的 PATH_INFO 中。
2. 服务端 `current_url()` 返回包含尖括号的路径，404 页面原样输出。
3. 浏览器执行脚本。

## PoC

```http
GET /index.php/%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1
Host: target
```

页面 404 模板输出 `<code>/<script>alert(1)</script></code>`，脚本执行。

## 变体与关联

- 变体：`FORMAT` 阶段仍会 `rawurldecode` 一次，双重编码可绕过只检查编码后字符串的上层过滤。
- 关联：`FILTER_SANITIZE_URL` 并非为 HTML 输出设计，凡是用它当 XSS 过滤的代码都值得复查；同类还有用 `FILTER_VALIDATE_URL` 只校验语法导致伪协议 XSS。
- 防御：404 页输出用 `htmlspecialchars`；`current_url` 只作为数据使用，不直接回显；服务器层拒绝含 `<>` 的路径。

## 检测与防御

- 检测：404/错误页回显请求路径；路径中出现 `%3Cscript%3E`、`<>` 等 HTML 元字符。
- 防御：所有回显做上下文编码；用 `htmlspecialchars($url, ENT_QUOTES)`；CSP 作为纵深防御。
