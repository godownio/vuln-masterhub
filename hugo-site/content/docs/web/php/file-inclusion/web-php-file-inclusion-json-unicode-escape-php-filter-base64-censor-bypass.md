---
id: web-php-file-inclusion-json-unicode-escape-php-filter-base64-censor-bypass
title: JSON 请求体 Unicode 转义绕过原始文本关键词过滤：json_decode 还原 flag/php 关键字，php://filter base64 再绕过内容审查
type: scenario
domain: web
path: web/php/file-inclusion
technique: json-unicode-escape-php-filter-base64-censor-bypass
tags:
- php
- json
- unicode-escape
- waf-bypass
- php-filter
- base64
- file-read
- censorship
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1251
  verified_at: '2026-12-14T13:37:21+08:00'
  notes: 已对照原文与全部27张图片核对：file_get_contents(php://input) 原始文本关键词过滤与 json_decode 语义层不一致、/u 转义 php:/flag 关键字、php://filter convert.base64-encode 绕过输出内容审查均与原文一致，PoC 请求与原文截图逐字对应。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-json-unicode-escape-php-filter-base64-censor-bypass/
draft: false
kb_aliases:
- JSON \u 转义绕过 WAF
- php://filter 内容审查绕过
- file_get_contents php://input 解析差异
- Unicode 编码读 flag
---

## 一句话结论

当应用用 `file_get_contents('php://input')` 取原始 JSON、先对**原始文本**跑关键词黑名单、再用 `json_decode` 解析并 `file_get_contents($page)` 读文件时，可以在 JSON 字符串里把 `flag`、`php:` 等关键字写成 `\uXXXX` 转义：正则看原始文本不命中，`json_decode` 却还原出真实关键字交给文件读取；再用 `php://filter/convert.base64-encode/resource=/flag` 让响应只含 base64（不含被审查的明文 flag），即可同时绕过关键词过滤与输出内容审查。

## 原理

- **两套解析器看不同的数据**：`is_valid($body)` 的 `preg_match` 直接匹配原始 POST 文本；`json_decode($body, true)` 之后 `$json['page']` 是解码后的真实字符串。JSON 规范允许 `\u0066` 之类的 Unicode 转义，解码结果与明文完全等价，但原始字节里没有 `flag`/`php:` 字样。
- **关键词过滤点**：黑名单同时拦 `..`、`(php|file|glob|data|tp|zip|zlib|phar):` 与 `flag`，所以直接写 `php://filter` 或 `/flag` 都会被拒；把 `p`、`h`、`f`、`l`、`a`、`g` 等字母全部写成 `\u00XX` 即可通过。
- **内容审查点**：读取到的文件内容也会过同一黑名单，且输出前把 `flag{...}` 之类 flag 格式替换为 censored。`php://filter/convert.base64-encode/resource=/flag` 在 `file_get_contents` 层面先把文件转成 base64，响应中不含明文 flag，正则不命中，攻击者本地 base64 解码即得原文。
- **为什么成立**：安全检查发生在「原始编码层」，业务使用发生在「解码后的语义层」，两个表示不一致；内容审查只匹配明文格式，编码过滤器改变表示即可绕过。

## 触发条件

- PHP 应用把 JSON 请求体交给 `file_get_contents`/`json_decode`，并先对原始 body 做关键词黑名单。
- `$json['page']` 等字段直接进入 `file_get_contents`/`include` 等文件读取 sink。
- 黑名单拦 `flag`、`php:` 等关键字，但未在 JSON 解码后对语义值再检查。
- `allow_url_fopen` 开启（`php://filter` 依赖）；目标文件可读。

## 利用步骤

1. 正常提交 `{"page":"1"}` 确认参数格式与错误回显。
2. 直接把 `flag`/`php://filter` 写进 JSON 会被黑名单拦截（返回 not found/invalid），确认过滤点。
3. 把关键字逐字符改为 `\uXXXX` 转义，例如把 `php://filter/convert.base64-encode/resource=/flag` 写成 `\u0070\u0068\u0070\u003a//filter/convert.base64-encode/resource=/\u0066\u006c\u0061\u0067`。
4. 发送请求，响应 `content` 为 base64 字符串；本地 base64 解码得到 flag 原文。

## PoC

```http
POST /query.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

{"page":"\u0070\u0068\u0070\u003a//filter/convert.base64-encode/resource=/\u0066\u006c\u0061\u0067"}
```

响应：

```json
{"content":"ZmxhZ3s...=="}
```

原文实测返回 base64 内容（页面回显编码后的 flag），直接写明文 `flag`/`php:` 时被黑名单拦截或返回 not found。

## 变体与关联

- 其他编码层：URL 编码、UTF-16/overlong UTF-8、HTML 实体等也能制造「检查层与解码层不一致」，JSON 的 `\u` 是最直接的一种。
- 内容审查绕过：`convert.base64-encode`、`convert.iconv.*`、`string.rot13` 等 php://filter 过滤器都可改变输出表示；也可用 `php://filter/zlib.deflate`。
- 关联：[[web-php-file-inclusion-php-filter-base64-source-read]]（php://filter base64 基础读文件原语）、[[web-php-file-inclusion-json-preview-tmp-uri-php-filter-scheme-bypass]]（JSON 参数 + php://filter scheme 黑名单绕过）、[[web-generic-sqli-json-unicode-escape-charunicodeescape-mssql]]（同一 Unicode 转义思路用于 SQLi WAF 绕过）。
- 边界：若应用在 `json_decode` 后对 `$page` 再跑一次黑名单、或禁用 `php://` 流封装，本手法失效。

## 检测与防御

- 防御：在 `json_decode` 之后对语义值做检查与白名单（协议、路径），而不是只检查原始 body；禁用不必要的流封装（`allow_url_include=Off`、白名单协议）；文件读取参数用固定 ID 映射，不直接接用户路径。
- 检测：请求体中出现大量 `\u00XX` 转义且解码后命中 `php://`、`file://`、`flag` 等关键字；同一接口短时间大量 base64 响应；`file_get_contents` 打开 `php://filter` 的日志特征。
- 加固：输出前的内容审查不能作为唯一防线；对敏感文件设置独立读取权限，flag/密钥不放在 Web 进程可读的固定路径。
