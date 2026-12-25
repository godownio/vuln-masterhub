---
id: web-generic-open-redirect-php-self-path-info-double-decode
title: $_SERVER['PHP_SELF'] 取 basename 拼 Location：PATH_INFO 注入 http:%252f%252f 经 urldecode 与浏览器解码跳转外域
type: scenario
domain: web
path: web/generic/open-redirect
technique: php-self-path-info-basename-urldecode-open-redirect
tags:
- php
- open-redirect
- php-self
- path-info
- urldecode
- double-encoding
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:30+08:00'
  notes: 已对照原文与图片核对 PHP_SELF 末段与 urldecode 双重编码跳转；未实测
url: /docs/web/generic/open-redirect/web-generic-open-redirect-php-self-path-info-double-decode/
draft: false
kb_aliases:
- PHP_SELF 开放重定向
- PATH_INFO 注入 Location
- urldecode 双重编码跳转
- 取 PHP_SELF 最后一段
- 相对跳转绕过
---

## 一句话结论

跳转代码用 `end(explode('/', $_SERVER['PHP_SELF']))` 取当前脚本名并拼 `?查询串` 作为 `Location`，随后 `urldecode`。`PHP_SELF` 包含可注入的 PATH_INFO：请求 `/index.php/http:%252f%252fevil.com?redirect=1` 时，最后一段是 `http:%252f%252fevil.com`，一次 urldecode 得到 `http:%2f%2fevil.com`，浏览器解码 `%2f` 后即跳转到外部站点。

## 原理

- `$_SERVER['PHP_SELF']` 是「脚本路径 + PATH_INFO」，PATH_INFO 部分由 URL 路径决定，攻击者可任意构造且其中可含 `:`、`%`、`/` 编码等字符（服务器在 URL 解码后传递给 PHP）。
- `explode('/', PHP_SELF)` 后取 `end()`，若有 PATH_INFO，最后一段就是攻击者控制的字符串，代替了真实脚本名进入 `sprintf("%s?%s", $baseFile, http_build_query($params))`。
- `setHeaders()` 里 `urldecode($url)` 把 `%25` 解成 `%`，把 `%252f` 解成 `%2f`；`header("Location: $url")` 输出后浏览器对 `%2f` 再做 URL 解码，等价于 `//evil.com`，形成协议相对外跳（或直接 `http://`）。
- 该跳转看似「只跳到当前页面」，因此常绕过只检查参数、不检查 PHP_SELF 的校验。

## 触发条件

- 重定向逻辑使用 `PHP_SELF`（或 `REQUEST_URI`）拼接目标地址。
- 存在 PATH_INFO 注入点（服务器把路径多余部分放入 PHP_SELF）。
- 代码对拼接结果做了一次或多次 urldecode，使编码的斜杠最终生效。

## 利用步骤

1. 找到 `?redirect=1` 之类触发跳转的入口。
2. 构造路径：`/index.php/http:%252f%252fevil.com?redirect=1`，使最后一段经解码成为外部 URL。
3. 访问后收到 `Location: http:%2f%2fevil.com?...`，浏览器跳转外域。

## PoC

```http
GET /index.php/http:%252f%252fevil.example?redirect=1 HTTP/1.1
Host: target
```

```php
// 触发代码形态
$parts = explode('/', $_SERVER['PHP_SELF']);
$baseFile = end($parts);
$url = sprintf("%s?%s", $baseFile, http_build_query($_GET['params'] ?? []));
$url = urldecode($url);
header("Location: $url");
```

## 变体与关联

- 变体：单次 `%2f%2f`（若服务器不预先解码）；`@`、`\`、空白、`?` 混用绕过 scheme 白名单；`params` 数组也可注入换行（历史 CRLF）。
- 关联：`REQUEST_URI`/`Host` 头注入跳转；白名单子串匹配绕过卡。
- 防御：跳转目标只接受固定路径或域名白名单（解析后比较 host），不要用 PHP_SELF 拼目标；输出前规范化并拒绝 `:`/`//`/编码斜杠。

## 检测与防御

- 检测：URL 路径含 `http:`、`%252f`、`%2f%2f`、`@` 等；跳转响应 Location 指向外域。
- 防御：服务端维护允许跳转的相对路径白名单；跳转前用 `parse_url` 校验 scheme+host；关闭不必要的 PATH_INFO。
