---
id: web-php-parse-url-request-uri-host-absolute-form-request-line-bypass
title: PHP 域名校验绕过：请求行改写成绝对 URI 形式（GET http://<白名单域名>?...）直接控制 $_SERVER['REQUEST_URI']，让 parse_url(..., PHP_URL_HOST) 解析出白名单域名命中特权分支
type: scenario
domain: web
path: web/php
technique: php-parse-url-request-uri-absolute-form-request-line-host-bypass
tags:
- php
- parse-url
- host-validation
- request-line
- absolute-form
- request-uri
- filter-bypass
- input-validation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1451
  verified_at: '2026-12-21T03:42:57+08:00'
  notes: 已对照原文核对：REQUEST_URI→strpos(urldecode,..) 拦截、!parse_url(host) 时拼 http://REMOTE_ADDR.REQUEST_URI、parse_url 严格等值分支、分支暗号参数后写 _SESSION[auth]=hash(sha256,分支名+salt) 并 302 均与原文源码一致；绝对 URI 请求行 PoC 与原文图 02 一致；白名单域名与目标 IP 已匿名化，卡内无比赛名/题名/域名/flag。原文另有第二分支请求行写 human=YES 而源码比较 'Yes' 的笔误，卡内按源码口径。原文无版本号无 CVE，affected_versions 留空正确。dedup：与 .@userinfo+stripos 0/false 二义性卡（同 sink）差异成立（本卡靠 RFC 绝对 URI 请求行直接给出 host，无需点号过滤绕过），并列保留。
url: /docs/web/php/web-php-parse-url-request-uri-host-absolute-form-request-line-bypass/
draft: false
kb_aliases:
- 绝对 URI 请求行 绕过 host 校验
- REQUEST_URI 请求行伪造 host
- parse_url host 校验 绝对形式绕过
- absolute-form request target host bypass
- PHP 请求行 控制 REQUEST_URI
- domain whitelist request line spoof
---

## 一句话结论

PHP 用 `parse_url($_SERVER['REQUEST_URI'], PHP_URL_HOST)` 取 host 并与固定域名做严格比较（或据此分支）时，`$_SERVER['REQUEST_URI']` 就是 HTTP 请求行里 request-target 的原文；把请求行写成绝对 URI 形式 `GET http://<白名单域名>?<参数> HTTP/1.1`（Host 头仍填目标 IP），`parse_url` 就直接解析出请求行里写的白名单域名，命中特权分支（原文为写入 `$_SESSION['auth']` 并 302 进入受限页面），不需要任何已有凭据。

## 原理

- 校验代码形态（原文）：
  ```php
  $remote = $_SERVER['REQUEST_URI'];
  if (strpos(urldecode($remote), '..')) { mapl_die(); }
  if (!parse_url($remote, PHP_URL_HOST)) {
      $remote = 'http://' . $_SERVER['REMOTE_ADDR'] . $_SERVER['REQUEST_URI'];
  }
  $whoareyou = parse_url($remote, PHP_URL_HOST);
  if ($whoareyou === "a.example.test") { /* 分支一 */ }
  elseif ($whoareyou === "b.example.test") { /* 分支二 */ }
  else { /* 普通页；带 ?is_debug=1 时 show_source(__FILE__) */ }
  ```
- **REQUEST_URI 来自请求行原文**：Apache + mod_php 下 `$_SERVER['REQUEST_URI']` 是请求行 request-target 字段的原样字符串。RFC 7230 要求服务器接受 absolute-form（`GET http://host/path?query HTTP/1.1`），普通浏览器/curl 发的是 origin-form（`GET /path`）——只有 origin-form 时 `parse_url` 才取不到 host、进入 `http://<REMOTE_ADDR>.REQUEST_URI` 的拼接分支。
- **绝对形式请求行自带 host**：`GET http://a.example.test?<token>=... HTTP/1.1` 时 `parse_url($remote, PHP_URL_HOST)` 直接返回 `a.example.test`（truthy），不进拼接分支；`$whoareyou === "a.example.test"` 成立，命中特权分支。Host 头不参与这段判断，可继续填目标 IP，不影响路由。
- **前置拦截不含 `..`**：唯一的拦截是 `strpos(urldecode($remote), '..')`，绝对 URI 请求行里没有 `..`，不会触发。
- **分支内的第二道暗号**：命中分支后还要该分支专属的 GET 参数严格等于硬编码值（原文是两串：一串符号、一串 `Yes`）才会 `$_SESSION['auth'] = hash('sha256', '<分支名>' . $salt)` 并 `header("Location: <受限页>")`。这些值可以从 `is_debug=1` 泄露的源码里读到。
- 关键点：**host 取自请求行而非 Host 头**，凡把 `parse_url(REQUEST_URI, PHP_URL_HOST)` 当「来源/域名」依据的写法都可被请求行直接摆布。

## 触发条件

- 应用把 `$_SERVER['REQUEST_URI']` 交给 `parse_url(..., PHP_URL_HOST)` 取 host，并做严格比较或据此分支；
- 此前只有 `..` 之类字符拦截，没有对 scheme、`@`、绝对形式或 host 的额外校验；
- HTTP 服务器接受 absolute-form 请求行并将其原样放进 `REQUEST_URI`（Apache 常见；RFC 要求支持）；
- 能改写请求行（Burp Repeater / 原始 socket / `curl --request-target`），而不是只能改 URL 路径和 Header。

## 利用步骤

1. 读泄露源码（原文 `?is_debug=1` 走 `show_source(__FILE__)`）确认：host 判定用的白名单域名字符串、分支所需的暗号参数名与值。
2. 用 Burp Repeater 把请求行改成绝对 URI 形式：`GET http://<白名单域名>?<暗号参数>=<值> HTTP/1.1`，Host 头保持目标 IP。
3. 服务端 `parse_url` 解析出 host=白名单域名 → 命中分支 → 暗号比较通过 → 会话写入 `$_SESSION['auth']` 并 302 到受限页面。
4. 带同一 Cookie 访问受限页面（原文该页提供留言写入表单，见关联卡）。
5. 若服务器把绝对形式请求行改回 origin-form 或报 400，改走 userinfo 型绕过（见变体与关联）。

## PoC

```http
GET http://a.example.test?<token>=<urlencoded-value> HTTP/1.1
Host: 203.0.113.10
Connection: close
```

说明：白名单域名、暗号参数与值已匿名化；原文暗号是一串含 `!@#$` 的符号，需 URL 编码（如 `@!#$@!@@` 写作 `%40%21%23%24%40%21%40%40`）。响应应为 302 到受限页面并带 `Set-Cookie: PHPSESSID=...`。

对照：同样请求若用 origin-form `GET /?<token>=... HTTP/1.1`，`parse_url` 取不到 host → 走 `http://<REMOTE_ADDR>/?<token>=...` 拼接分支，host 是 IP，只会落到普通页。

## 变体与关联

- 同 sink 另一绕过：[[web-php-parse-url-host-check-remote-addr-prepend-at-userinfo-stripos-first-dot-bypass]]——同款 `REQUEST_URI → parse_url host` 代码，但那条路利用 `.@域名` 的 userinfo 与 `stripos` 0/false 二义性，需要 `.` 过滤存在且请求行不带前导 `/`；本卡不需要 `@`，靠 absolute-form 请求行让 `parse_url` 直接得到白名单 host，也不怕没有点号过滤。
- 关联：[[web-php-request-uri-leading-slash-parse-url-false-waf-bypass]]（`REQUEST_URI` 前导多斜杠让 `parse_url` 返回 false 的另一形态）。
- 变体：服务器拒绝绝对形式时，可试 `GET //a.example.test/...`（scheme-relative，parse_url 可能把首段当 host）、或 userinfo `@` 形态；`is_debug=1` 之类调试参数导致的 `show_source` 源码泄露是常见的前置信息源。
- 后续：进入受限页面后的约束写文件 webshell 见 [[web-php-rce-form-file-write-no-alnum-shorttag-backtick-glob-type-suffix-traversal]]。
- 边界：若代码不是拿 `REQUEST_URI` 而是拿 `REMOTE_HOST`/反向解析、或对 request-target 强制要求 `/` 开头并拒绝 `://`，该法失效。

## 检测与防御

- 防御：不要拿 `REQUEST_URI` 的 host 做信任/分支依据（域名应由服务端固定配置或路由决定）；必须解析时先强制 request-target 以 `/` 开头、拒绝含 `://`、`@` 的绝对形式；`parse_url` 结果做白名单严格比较并 fail-closed；调试 `show_source` 开关不要放在线上可达分支里。
- 检测：access log 中出现 request-target 为绝对 URI 的请求行（`GET http://.../ HTTP/1.1` 或带 scheme 的异常行，多为代理请求形态）；非调试场景下 `?is_debug=1`、`show_source` 类参数访问；同一 IP 紧跟受限页面的 302 链。
