---
id: web-generic-ssrf-file-scheme-at-userinfo-whitelist-host-local-read
title: SSRF host 白名单只看解析出的 host：用 file://@x@<白名单域名>/./../var/www/html/flag.php 让 host 仍是白名单串过校验，file:// 流却按路径读本地文件
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-file-scheme-at-userinfo-whitelist-host-local-file-read
tags:
- php
- ssrf
- file-scheme
- userinfo
- url-parsing
- whitelist-bypass
- file-read
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1403
  verified_at: '2026-12-20T02:57:33+08:00'
  notes: '已对照原文核对：robots.txt→source.php→POST admin=1→x-client-IP: 127.0.0.1→POST url=http://<白名单域名> 返回 download/<id>;img1.jpg；http://@127.0.0.1:80@<域名>/.//index.php 与 file://@127.0.0.1:80@<域名>/./../var/www/html/flag.php 两个 payload 与原文一致；原文仅“推测为 SSRF 解析问题”且无源码佐证，卡内已注明，confidence=medium。未实际复现。'
url: /docs/web/generic/ssrf/web-generic-ssrf-file-scheme-at-userinfo-whitelist-host-local-read/
draft: false
kb_aliases:
- SSRF file 协议读文件
- url userinfo @ 绕过白名单
- file:// 白名单 host 绕过
- parse_url host 与 file 流解析差异
- SSRF file:// 任意文件读
- 白名单域名后 @ 混淆
- /./../ 路径归一
---

## 一句话结论

SSRF 白名单要求 URL 的 host 必须是某指定域名、又没限制 scheme 时，可以构造 `file://@127.0.0.1:80@<白名单域名>/./../var/www/html/flag.php`：URL 解析按「最后一个 @ 之后才是 host」取到白名单域名通过校验（前面的 @127.0.0.1:80 只是 userinfo 干扰），而 PHP 的 `file://` 流按路径部分打开本地文件，`/./../` 归一后读到 `/var/www/html/flag.php`；http 版同理写成 `http://@127.0.0.1:80@<白名单域名>/.//index.php` 可拉取白名单站页面。

## 原理

- 入口面：robots.txt 泄露 `source.php` / `flag.php`；source.php 提示要 POST 参数 `admin`，传 `admin=1` 后追加提示 only 127.0.0.1，再在请求里加 `x-client-IP: 127.0.0.1` 头（应用信任客户端可控的 IP 头）通过；之后要求 POST `url=http://<白名单域名>`，传入后页面把抓取结果存到 `download/` 并以 `<img src="download/<id>;img1.jpg"/>` 回显。
- 白名单与解析分歧：校验以 URL 解析出的 host 是否为指定白名单域名为准。对 `http://@127.0.0.1:80@<白名单域名>/.//index.php`，按 URL userinfo 规则最后一个 `@` 之后才是 authority host，host 解析为白名单域名 → 过校验；`@127.0.0.1:80` 只是 userinfo（并不真的访问 127.0.0.1）。原文把这一步称为「推测为 SSRF 解析问题」。
- 真正读本地文件靠换 scheme：把 URL 改成 `file://@127.0.0.1:80@<白名单域名>/./../var/www/html/flag.php`——host 校验依旧通过，而 `file://` 流的流包装器按路径部分打开本地文件，`/./../var/www/html/flag.php` 归一到 `/var/www/html/flag.php`（绝对路径），即读任意本地文件。
- 两个独立的前置绕过：`x-client-IP: 127.0.0.1` 头伪造来源 IP 通过「只允许 127.0.0.1」检查。

## 触发条件

- 存在 SSRF 端点：用户可控 url，服务端抓取并把内容回显/存到可访问位置。
- 白名单校验只看解析出的 host（或字符串包含判断），未限制 scheme（未禁 file://）、未拒绝含 @ 的 userinfo、未做解析后 DNS 校验。
- 服务端（PHP）的 file:// 包装器可读本地文件（未限制 open_basedir），或能换其它协议/重定向到达内网。
- 应用采信 `x-client-IP`/`X-Forwarded-For` 等客户端可控请求头做来源 IP 判定（本条另一前置）。

## 利用步骤

1. 访问 `/robots.txt` → 得到 `source.php` `flag.php`；读 source.php，按注释提示 POST `admin=1`。
2. 提示 only 127.0.0.1 → 请求头加 `x-client-IP: 127.0.0.1`。
3. 按提示 POST `url=http://<白名单域名>`，确认响应返回下载链接 `download/<id>;img1.jpg`。
4. 验证 host 解析差分：`url=http://@127.0.0.1:80@<白名单域名>/.//index.php`，下载文件里能看到对应页面内容。
5. 换 file 协议读本地文件：`url=file://@127.0.0.1:80@<白名单域名>/./../var/www/html/flag.php` → 下载结果中读得 flag。

## PoC

```text
# 1) 来源 IP 伪造（应用用请求头判 127.0.0.1）
POST /source.php HTTP/1.1
X-Client-IP: 127.0.0.1

admin=1

# 2) SSRF：host=白名单域名（最后一个 @ 之后），userinfo 里塞 @127.0.0.1:80
url=http://@127.0.0.1:80@<白名单域名>/.//index.php

# 3) file:// 读本地 flag（路径 /./../var/www/html/flag.php 归一为 /var/www/html/flag.php）
url=file://@127.0.0.1:80@<白名单域名>/./../var/www/html/flag.php
```

## 变体与关联

- 关联：[[web-generic-ssrf-hardcoded-host-download-at-userinfo-metadata]]（@ 改写下载主机）、[[web-generic-ssrf-discuz-dreferer-logout-referer-fragment-at-parse-url-curl-bypass]]（parse_url 与 curl 解析分歧）、[[web-generic-ssrf-libcurl-file-scheme-query-drop-vs-file-get-contents]]、[[web-generic-ssrf-java-url-prefix-protocol-blacklist-bypass-file-read]]、[[web-generic-ssrf-location-contains-http-file-scheme-fragment-file-read]]。
- 变体：白名单域名后加 `@`/`#`/`?`/`/` 改 host、302 跳转、DNS rebinding、`file://`/`gopher://`/`dict://` 换协议等经典绕过。
- 边界：若 scheme 白名单、禁 userinfo、解析后强制 DNS 校验则不通；file:// 读文件受 open_basedir 限制；原文对 host 如何被解析「推测为 SSRF 解析问题」，无源码佐证，需按目标代码验证。

## 检测与防御

- 防御：URL 白名单基于解析后 host 且拒绝含 `@` 的 authority；scheme 白名单（仅 http/https）；解析 → DNS → 校验 IP 后对重定向再校验；封 127.0.0.0/8 与内网段。
- 防御（IP 判定）：不要信任 `x-client-IP` 等客户端可控请求头判断来源 IP。
- 检测：请求 url 参数含 `file://`、`@`/`%40`、`/.//`、`/./../` 等模式；download 目录出现与本地文件内容一致的下载物。
