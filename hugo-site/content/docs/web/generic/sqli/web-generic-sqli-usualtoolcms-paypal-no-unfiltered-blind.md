---
id: web-generic-sqli-usualtoolcms-paypal-no-unfiltered-blind
title: UsualToolCMS 前台 paypal/index.php 的 no 参数漏掉 sqlcheck：trim($_GET['no']) 直接拼入 WHERE ordernum='$no'，延时注入 (select 1 from (select sleep(n))a)
type: scenario
domain: web
path: web/generic/sqli
technique: usualtoolcms-paypal-no-unfiltered-time-blind-sqli
tags:
- php
- usualtoolcms
- cms
- sqli
- time-blind
- local-filter-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1289
  verified_at: '2026-12-15T05:18:34+08:00'
  notes: 已对照原文与 img/04 核对：paypal/index.php 的 no 参数未调 sqlcheck 直接拼入 ordernum='$no'，延时 payload 与截图 TTFB 7.28s 一致；原文仅称最新版，未设 affected_versions；未本地复现。
url: /docs/web/generic/sqli/web-generic-sqli-usualtoolcms-paypal-no-unfiltered-blind/
draft: false
kb_aliases:
- UsualToolCMS 前台 SQL 注入
- UsualToolCMS paypal 注入
- sqlchecks 局部过滤漏点
- select 1 from (select sleep(4))a
- cms_order ordernum 注入
---

## 一句话结论

UsualToolCMS 用局部过滤：常规入口把参数交给 `UsualToolCMS::sqlcheck()`（`sqlchecks()` 把 `'` 换成全角 `’`、`"` 换成 `“`、`(`/`)` 换成全角、`@`→`#`、删 `/*` `*/`）；但前台 `/paypal/index.php` 里 `$no = trim($_GET["no"])` 没有调用该过滤就拼进 `$mysqli->query("select ordernum,summoney,unit from `cms_order` WHERE ordernum='$no'")`，单引号上下文可直接闭合，无回显、关闭报错时用延时注入 `no=1' and (select 1 from (select sleep(4))a)#` 验证。

## 原理

- **局部过滤（不是全局）**：程序定义了 `sqlchecks($StrPost)`（str_replace 全角替换单/双引号、括号，@→#，删 `/*` `*/`），正常点用 `UsualToolCMS::sqlcheck($_GET["l"|"i"|"t"])` 逐个参数过滤；因此审计要点是找“可控但没调 sqlcheck 的参数”。
- **漏点**：`/paypal/index.php`：
  ```php
  require "config.php";
  $no = trim($_GET["no"]);
  $myorder = $mysqli->query("select ordernum,summoney,unit from `cms_order` WHERE ordernum='$no'");
  ```
  `$no` 只 trim，直接进入 `ordernum='$no'` 的单引号字符串 → `$no` 以 `'` 闭合即可注入。
- **延时注入**：页面无回显且 `display_errors` 关，用 `no=1'and (select 1 from (select sleep(4))a)#`（`#` 注释掉原语句后面的 `'`）使 TTFB 约 4 秒以上；原文截图 Network 面板 Waiting(TTFB) 7.28s。
- **为什么成立**：过滤函数是**局部**的——审计不能只看有没有 `sqlcheck`/`addslashes` 函数，而要看每一个拼 SQL 的入口是否真的调用了它；本处漏调即注入。

## 触发条件

- UsualToolCMS 对应版本，`/paypal/index.php` 可访问（前台、无需登录）。
- PHP 的 mysqli 可用；页面无报错回显（本例用时间盲注）。
- `no` 参数直接进入带单引号的 `WHERE`。

## 利用步骤

1. 访问 `/paypal/index.php?no=1`，确认正常。
2. 构造延时：`no=1'and (select 1 from (select sleep(4))a)#`（URL 编码发送）。
3. 观察响应时间差（原文 Network Timing 显示 TTFB ~7.3s）确认注入。
4. 把 `sleep(4)` 换成布尔/报错表达式继续盲注（或 `if(substr(...),sleep(n),0)`）。

## PoC

```http
GET /ucms/paypal/index.php?no=1%27and%20(select%201%20from%20(select%20sleep(4))a)%23 HTTP/1.1
Host: target
```

解码后：`no=1'and (select 1 from (select sleep(4))a)#`

## 变体与关联

- 同 CMS 其它注入/XXE：[[web-generic-sqli-usualtool-wechat-notify-xml-out-trade-no]]（wechat notify XML 的 out_trade_no）、[[web-generic-file-upload-usualtool-templetex-file-put-contents]]。
- “局部过滤漏点”审计法：同名程序存在 `sqlcheck` 不代表全覆盖，要逐个拼 SQL 入口确认是否调用——同思路见各 CMS 审计卡。
- 变体：`(select 1 from (select sleep(4))a)` 这种嵌套子查询延时写法可替代 `sleep()` 直接出现在谓词处的形态（原文章节提到的延时技巧）。

## 检测与防御

- 修复：所有拼 SQL 的参数统一走参数化（prepare/bind）或强类型；`$no` 用参数绑定/转义（`mysqli_real_escape_string`）。
- 检测：`/paypal/index.php` 的 `no` 参数含 `'`、`sleep`、`select`、`#`；慢响应/超时请求；WAF 规则补充（仅补充）。
- 审计：把 `sqlcheck`/`sqlchecks` 的调用面画出来，找漏网点。
