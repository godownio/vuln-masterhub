---
id: web-generic-ssrf-miniproxy-scheme-check-location-gopher
title: miniProxy 的 URL scheme 检查绕过：构造 URL 走到 Location 跳转分支，把 SSRF 客户端重定向为 gopher:// 打 MSSQL
type: scenario
domain: web
path: web/generic/ssrf
technique: miniproxy-scheme-check-location-redirect-gopher
tags:
- web
- ssrf
- gopher
- miniproxy
- redirect
- scheme-bypass
- php
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:30:35+08:00'
  notes: '已对照原文与图18/19核对：miniProxy 源码 parse_url+^https?$ 检查与 $responseURL !== $url → header(''Location: '' . PROXY_PREFIX . $responseURL) 分支一致；原文称 miniProxy.php?gopher:///db:1433//... 可走到 Location 跳转重定向为 gopher（原文对绕过细节解释较略，卡片已如实标注 confidence low 并提示精确构造需按源码复现；最终 payload 图22 中实际为 ?gopher://db:1433/A...）。无比赛名，未设 affected_versions。'
url: /docs/web/generic/ssrf/web-generic-ssrf-miniproxy-scheme-check-location-gopher/
draft: false
kb_aliases:
- miniProxy 绕过
- miniProxy gopher
- miniProxy scheme bypass
- miniProxy 重定向 gopher
- miniProxy URL 检查绕过
---

## 一句话结论

PHP 的 miniProxy 代理脚本只对 URL 的 scheme 做「`parse_url($url, PHP_URL_SCHEME)` + `preg_match('/^https?$/i', $scheme)`」前置检查，但对「最终 URL 与请求 URL 不一致」的响应又会执行 `header("Location: " . PROXY_PREFIX . $responseURL, true)` 跳转；原文称传入 `miniProxy.php?gopher:///db:1433//...` 这类 URL 时不会在 scheme 检查处 die，而是走到 Location 跳转分支，把被 SSRF 的 HTTP 客户端重定向为以 gopher 协议访问 MSSQL 1433 端口。

## 原理

- 原文给出的 miniProxy 源码片段：
  ```php
  $scheme = parse_url($url, PHP_URL_SCHEME);
  if (empty($scheme)) {
      //Assume that any supplied URLs starting with // are HTTP URLs.
      if (strpos($url, "//") === 0) { $url = "http:" . $url; }
  } else if (!preg_match("/^https?$/i", $scheme)) {
      die('Error: Detected a "' . $scheme . '" URL. miniProxy exclusively supports http[s] URLs.');
  }
  ```
  以及后续：
  ```php
  $responseURL = $responseInfo["url"];
  if ($responseURL !== $url) {
      header("Location: " . PROXY_PREFIX . $responseURL, true);
      exit(0);
  }
  ```
- 原文的说法：并非所有非 http(s) 输入都会在 scheme 检查处 die——"如果是 http 开头的，并没有直接 die，会在后面进一步检查 url 有效性，如果失败，会执行（Location 跳转）"；于是携带 `miniProxy.php?gopher:///db:1433//...` 这类"非 https 协议且 http 协议检查不合格"的字段时，最终由 `header("Location: ...")` 把客户端重定向到 gopher:// 地址。
- 客户端（跟随重定向的 HTTP 客户端，如 curl/SoapClient 链上的请求）收到 `Location: gopher://...` 后改用 gopher 协议，连接 `db:1433` 发送原始 TDS 报文，SSRF 的协议面从 http 扩到任意 TCP。
- 注意：原文对绕过细节解释较略（截图片段中非 http(s) scheme 分支会 die），构造 URL 的精确形态需按目标 miniProxy 版本的源码复现；本卡按原文所述记录，置信度 low。

## 触发条件

- 内网/本机存在 miniProxy（或同款 PHP 代理脚本）且可被 SSRF 访问。
- 客户端会跟随 Location 重定向并支持 gopher（curl、PHP 流等）。
- 能构造出通过 scheme 检查却走到 Location 跳转分支的 URL（原文示例 `miniProxy.php?gopher:///db:1433//...`）。
- 目标内网 MSSQL 1433 可达。

## 利用步骤

1. 审计 miniProxy 源码，确认 scheme 检查逻辑与 `$responseURL !== $url` → `Location` 跳转分支。
2. 构造 `.../miniProxy.php?gopher:///db:1433//<urlencoded 数据>` 形式的 URL，经 SSRF（或注入的 GET 请求）送达。
3. miniProxy 返回 `Location: gopher://...`，客户端按 gopher 协议把数据发送到 MSSQL 1433。

## PoC

```http
GET /miniProxy.php?gopher:///db:1433//<urlencoded TDS payload> HTTP/1.1
Host: localhost
```

（原文未给完整的 miniProxy 输入构造与响应截图，见上方"原理"的置信度说明。）

## 变体与关联

- 同类「重定向到 gopher」的 SSRF 升级见 `web-generic-ssrf-redirect-gopher-localhost-portscan-omi`、`web-generic-ssrf-gopher-smtp-mail-relay-spam` 等（它们由攻击者服务器 302 引导；本卡是 miniProxy 自身 scheme 检查的绕过）。
- 后续 gopher 打 MSSQL 的 TDS 报文构造见 `web-generic-ssrf-gopher-mssql-tds-blind-insert`。

## 检测与防御

- 代理脚本在所有跳转/重定向前后都强制 http(s) 白名单；不允许 Location 指向非 http(s) 协议。
- 禁用 gopher 协议（curl `CURLOPT_PROTOCOLS`）；内网 DB 端口不可达。
- 不要把 demo 代理脚本（miniProxy 等）留在生产环境。
