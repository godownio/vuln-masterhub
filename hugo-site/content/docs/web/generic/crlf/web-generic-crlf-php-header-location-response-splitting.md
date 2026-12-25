---
id: web-generic-crlf-php-header-location-response-splitting
title: PHP header() 拼接用户输入进 Location：302 响应拆分注入 Set-Cookie 造成会话固定
type: scenario
domain: web
path: web/generic/crlf
technique: php-header-location-response-splitting
tags:
- php
- crlf
- response-splitting
- location
- set-cookie
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T13:56:06+08:00'
  notes: '已对照原文Location 302一节核对：header(''Location: ''.[''url''])+%0d%0aSet-Cookie注入导致会话固定，PoC与原文一致；卡片已注明现代PHP header()拒绝换行、该形态属历史/自拼头实现，与原文''已被修复''表述一致；与nginx $uri Location注入卡实现层不同(应用代码vs网关配置)非同一链，dedup候选均related/new；原文未给受影响版本，不设versions'
url: /docs/web/generic/crlf/web-generic-crlf-php-header-location-response-splitting/
draft: false
kb_aliases:
- Location 302 CRLF
- PHP 响应拆分
- Set-Cookie 注入
- 会话固定
---

## 一句话结论

PHP 用 `header("Location: " . $_GET["url"])` 拼接用户输入时，输入中的 `%0d%0a` 会在响应中把 Location 行提前结束并注入 `Set-Cookie` 等任意响应头，给访问者写入攻击者指定的会话，形成会话固定。

## 原理

- HTTP 响应首部以 CRLF 分行；把解码后的 `\r\n` 拼进 Location 头值，后续内容被客户端解析为新的响应头。
- `/?url=https://whoamianony.top%0d%0aSet-Cookie: PHPSESSID=whoami` 会返回 Location 与 Set-Cookie 两行，浏览器接受注入的 Cookie。
- 攻击者可先通过漏洞把受害者会话固定为已知 PHPSESSID，再诱导其登录，从而接管会话；注入两个 CRLF 还可控制响应体（响应拆分，危害接近 XSS）。
- 现代 PHP `header()` 已拒绝包含换行的头值，此形态主要存在于历史版本或自行拼头/框架未过滤的实现。

## 触发条件

- 应用把用户输入拼进 Location 或其他响应头值且不过滤 CR/LF。
- 客户端会接受并保存注入的 Set-Cookie（浏览器/Bot）。

## 利用步骤

1. 找到带 302 跳转且 URL 参数进入 Location 的功能。
2. 提交 `%0d%0aSet-Cookie: PHPSESSID=whoami`，抓包确认响应出现注入头。
3. 诱导受害者访问或让 Bot 跟随，使受害者会话固定为攻击者已知值。
4. 受害者登录后攻击者用该会话访问。

## PoC

```text
/?url=https://whoamianony.top%0d%0aSet-Cookie: PHPSESSID=whoami
```

```http
HTTP/1.1 302 Moved Temporarily
Location: https://whoamianony.top
Set-Cookie: PHPSESSID=whoami
```

## 变体与关联

- 变体：注入两个 CRLF 控制响应体；注入 `Content-Type`/`Refresh` 等头。
- 关联：与 Nginx Location `$uri` 注入、tiny_http 响应头注入同属响应侧 CRLF。

## 检测与防御

- 检测：响应头出现重复/异常字段；URL 参数含 `%0d%0a`。
- 防御：框架 header API 拒绝 CR/LF；输入白名单校验；输出编码；现代 PHP 升级。
