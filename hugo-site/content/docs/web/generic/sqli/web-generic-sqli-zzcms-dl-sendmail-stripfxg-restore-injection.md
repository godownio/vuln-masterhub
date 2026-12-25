---
id: web-generic-sqli-zzcms-dl-sendmail-stripfxg-restore-injection
title: ZZCMS dl/dl_sendmail.php 对 POST 内容先 stripfxg() 还原全局转义再拼 SQL：addslashes/HTML 实体被解开等于无过滤，直接 POST 语句注入
type: scenario
domain: web
path: web/generic/sqli
technique: zzcms-stripfxg-unescape-post-sqli
tags:
- php
- cms
- zzcms
- sqli
- stripfxg
- filter-bypass
- stopsqlin
cve:
- CVE-2018-14961
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:46:24+08:00'
  notes: 已对照原文核对（截图外链未归档）：CVE-2018-14961，dl/dl_sendmail.php 42-45 行 stripfxg() 去反斜杠（参数 $htmlspecialchars_decode 为 true 时解码 HTML 实体）把 inc/stopsqlin.php 全局转义还原后拼 SQL、直接 POST 语句注入，与原文一致；原文未给出参数名与完整 payload，PoC 已注明。已把『无需登录』这一原文未支持的表述改为『接口是否需登录原文未说明』（知识库与 staging md 同步）。dedup 仅命中自身，related（siteconfig stripfxg XSS、htmlspecialchars-addslashes 解码、adv2 等）sink 不同。cve=[CVE-2018-14961] 与原文一致；未设 affected_versions 合理；domain=web 与 path 一致；非 DoS。
url: /docs/web/generic/sqli/web-generic-sqli-zzcms-dl-sendmail-stripfxg-restore-injection/
draft: false
kb_aliases:
- CVE-2018-14961
- zzcms stripfxg SQL 注入
- stripfxg 反转义注入
- stopsqlin 全局过滤绕过
- dl_sendmail.php 注入
---

## 一句话结论

ZZCMS 的全局过滤 `inc/stopsqlin.php` 对 GET/POST/COOKIE 先 `addslashes` 加反斜杠、再转 HTML 实体；但 `dl/dl_sendmail.php` 第 42-45 行对 POST 收到的内容调用 `stripfxg()` 处理后再拼进 SQL 执行——`stripfxg()` 会把反斜杠去掉（`$htmlspecialchars_decode` 为 true 时还解码 HTML 实体），把全局过滤「还原」回原始数据，于是等于没有任何过滤，可以直接 POST SQL 语句注入。

## 原理

- **全局过滤 stopsqlin**：`/inc/stopsqlin.php` 对 `$_POST`/`$_GET`/`$_COOKIE` 统一做转义（加反斜杠 + 特殊字符转 HTML 实体），是这套 CMS 对注入的主要防线。
- **stripfxg() 把转义反向解除**：该函数原意是在输出/比较前还原被转义文本：去反斜杠（stripslashes 一类）并在 `$htmlspecialchars_decode` 为 true 时做 `htmlspecialchars_decode`。也就是说「过滤发生在入口 → 还原发生在使用时」。
- **入口先过滤、使用前又还原**：`dl/dl_sendmail.php` 42-45 行把 POST 来的内容经 `stripfxg()` 处理后直接拼接进 SQL 并执行，拼接结果「相当于没做过任何过滤」（原文），引号/注释/子查询都可用。
- **为什么是这类 CMS 的通病**：原文指出这套 CMS 产生的许多漏洞（SQL 注入与存储型 XSS）都是 `stripfxg()` 使用不当导致——只要在「入 SQL」或「入 HTML」前调用它，全局过滤就被撤销。
- **可达性**：`dl/dl_sendmail.php` 接收 POST 内容并直接拼进 SQL（原文即直接 POST SQL 语句复现；该接口是否需登录原文未说明）。

## 触发条件

- 目标为含该问题的 ZZCMS 版本（原文以 8.3 复现；CVE-2018-14961）。
- 全局过滤 `stopsqlin.php` 生效、而 `dl/dl_sendmail.php` 对参数调用 `stripfxg()` 后拼 SQL。
- 接口可外部访问，POST 参数直达该 SQL 拼接点。

## 利用步骤

1. 定位 `/dl/dl_sendmail.php`，抓包观察其 POST 参数。
2. 确认参数经 `stripfxg()` 还原：提交带引号/反斜杠的内容，观察入库或报错表现（引号未被转义）。
3. 直接按 SQL 语法 POST 语句片段（原文做法：直接 POST SQL 语句）实现注入。
4. 无回显时配合盲注/DNSlog 外带。

## PoC

```http
POST /dl/dl_sendmail.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

<被 stripfxg 处理的参数>=<闭合引号后的 SQL 语句>
# 原文未在正文给出参数名与完整 payload（截图未归档），
# 核心是：该参数经 stripfxg() 去反斜杠/解码 HTML 实体后直接拼进 SQL，引号与其他元字符均可用。
```

## 变体与关联

- 关联（同根因 stripfxg 被滥用）：[[web-generic-xss-zzcms-zt-show-user-content-stripfxg-stored]]（stripfxg 还原后入 HTML → 存储型 XSS）、[[web-generic-xss-zzcms-siteconfig-sitecount-stripfxg-config-stored]]（stripfxg 还原后写入 config.php → 存储型 XSS）。
- 关联（同站其它注入）：[[web-generic-sqli-zzcms-markit-request-uri-insert-time-blind]]、[[web-generic-sqli-zzcms-check-getip-client-ip-form-readback]]。
- 变体：任何「入口统一转义 + 使用前 stripslashes/html_entity_decode」的 CMS，只要还原后直接拼 SQL/HTML，全局过滤就会被抵消；审计时可 grep `stripfxg(` 的调用点逐个看是否进 SQL。
- 边界：若 stripfxg 的 `$htmlspecialchars_decode` 为 false 仅去反斜杠，仍足以恢复引号进行注入。

## 检测与防御

- 检测：WAF/日志中 POST 体出现 SQL 语句结构与引号；审计 `stripfxg(` 后是否接 SQL 拼接或 echo。
- 防御：SQL 参数化；全局过滤不能作为安全边界；`stripfxg()` 只应用于输出层，不得在入 SQL 前调用；移除该函数的盲目使用并逐一回归。
