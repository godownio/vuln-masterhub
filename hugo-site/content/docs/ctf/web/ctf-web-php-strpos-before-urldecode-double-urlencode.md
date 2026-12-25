---
id: ctf-web-php-strpos-before-urldecode-double-urlencode
title: PHP 先 strpos 检查再 urldecode 后全等比较：参数二次 URL 编码让检查看到 %xx 字面量、解码后等于目标串
type: scenario
domain: ctf
path: ctf/web
technique: php-strpos-before-urldecode-double-urlencode
tags:
- ctf
- web
- php
- urlencode
- bypass
- code-audit
- strpos
- urldecode
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:42:57+08:00'
  notes: 已对照原文代码与截图核对：strpos 检查→urldecode→=== vidar 的代码一致，二次 URL 编码 %2576... 通关；卡片对 PHP 自动解码一次的解释正确；无比赛名/题目名/URL/来源。
url: /docs/ctf/web/ctf-web-php-strpos-before-urldecode-double-urlencode/
draft: false
kb_aliases:
- 二次 URL 编码绕过
- 双重 urlencode 绕过 strpos
- urldecode 后严格比较绕过
- strpos 检查与 urldecode 顺序缺陷
- '%2576%2569 二次编码'
---

## 一句话结论

代码先用 `if(strpos("vidar", $_GET['id']) !== FALSE) die();` 对参数做关键字检查，随后才 `$_GET['id'] = urldecode($_GET['id']);` 再 `=== "vidar"` 比较——把 `vidar` 先 URL 编码成 `%76%69%64%61%72`，再把 `%` 二次编码为 `%2576%2569%2564%2561%2572` 发送：PHP 自动解码一次后 `$_GET['id']` 是 `%76...` 字面量（`strpos("vidar","%76...")` 为 FALSE，不 die），显式 `urldecode` 后变回 `vidar` 命中全等，输出 flag。

## 原理

- PHP 在把查询串解析进 `$_GET` 时，会自动对参数值做一次 URL 解码。所以 `?id=%76%69%64%61%72` 进脚本时 `$_GET['id']` 已是 `vidar`，`strpos("vidar","vidar")` 命中 → die。
- 该题在检查之后又显式调用了一次 `urldecode`：检查看到的字符串与最终参与 `===` 比较的字符串不是同一形态，两次解码之间存在绕过空间。
- 绕过：查询串里发双重编码 `%2576%2569%2564%2561%2572`。PHP 自动解码（第一次）把 `%25` 变成 `%`，`$_GET['id']` = `%76%69%64%61%72`：它不是 "vidar" 的子串（strpos 返回 FALSE，`!== FALSE` 不成立 → 不 die）；接着 `urldecode`（第二次）解出 `vidar`，`===` 成立 → 输出 flag。
- 为什么必须二次编码：只编码一次时，PHP 解析 query 后已是 `vidar`，检查会拦下。常见误解是把原因说成“浏览器先解码”——实际是 PHP 对 query 的自动解码；用 curl/Burp 直接发原始 `%25` 请求即可复现。

## 触发条件

- PHP 对同一 GET 参数：先做基于未解码/已解码形态的检查（strpos / preg_match / 黑名单），再显式 `urldecode`，之后才与目标字符串严格比较；
- 检查函数对 `%xx` 字面量不敏感（如 strpos 子串匹配）。

## 利用步骤

1. 将目标串 `vidar` 做一次 URL 编码 → `%76%69%64%61%72`。
2. 再把每个 `%` 编码为 `%25` → `%2576%2569%2564%2561%2572`。
3. 发送 `GET /index.php?id=%2576%2569%2564%2561%2572`。
4. 服务端：自动解码得 `%76...`（通过 strpos 检查）→ `urldecode` 得 `vidar` → 输出 flag。

## PoC

```
GET /index.php?id=%2576%2569%2564%2561%2572 HTTP/1.1
Host: <target>
```

或 `curl 'http://<target>/index.php?id=%2576%2569%2564%2561%2572'`。

## 变体与关联

- 通用模式：“校验 → 变换（urldecode / rawurldecode / html_entity_decode / base64_decode / strtolower）→ 使用/比较”的顺序缺陷，都可在检查与使用之间制造形态差（二次编码、大小写、HTML 实体）。
- 类似：`parse_str` 后二次解码、`FILTER_VALIDATE_URL` 校验后再 urldecode 的路径穿越、WAF 关键字过滤后业务再解码。

## 检测与防御

- 检测：代码审计中同参数出现“先检查 → 再解码 → 再比较”的顺序；日志中出现 `%25` 嵌套编码的请求。
- 防御：先统一解码/规范化再检查，保证检查与使用针对同一规范形态；不要对已解码参数再次 urldecode。
