---
id: web-generic-sqli-piwigo-rate-in-array-loose-rating-injection
title: Piwigo 2.7.1 评分 rate 参数先过 in_array 松散校验再直接拼进 INSERT：数字前缀 payload 同时骗过白名单与注入
type: scenario
domain: web
path: web/generic/sqli
technique: piwigo-rate-in-array-loose-check-then-insert-injection
tags:
- php
- piwigo
- cms
- sqli
- in-array
- loose-comparison
- time-based
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: Piwigo 2.7.1
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:54:41+08:00'
  notes: 已对照原文与图片核对 Piwigo 2.7.1 评分注入入口、payload 与 sqlmap 结论；盲注未实测
url: /docs/web/generic/sqli/web-generic-sqli-piwigo-rate-in-array-loose-rating-injection/
draft: false
kb_aliases:
- Piwigo 评分注入
- rate_items in_array 绕过
- functions_rate.inc.php 注入
- 数字前缀绕过 in_array
- rate 时间盲注
---

## 一句话结论

Piwigo 2.7.1 的评分接口把 POST `rate` 交给 `rate_picture()`，只做 `in_array($rate, $conf['rate_items'])` 松散校验（`rate_items = array(0,1,2,3,4,5)`），之后把 `$rate` 原样拼进 `INSERT INTO ... VALUES (...,$rate,NOW())`；提交 `1,1 and if(...sleep(3)...));#` 时，`in_array` 因前导数字 1 判为合法，而拼接进 SQL 的部分完成闭合与时间盲注。

## 原理

- **入口**：`picture.php` 的 `case 'rate'` 把 `$_POST['rate']` 与图片 id 传给 `include/functions_rate.inc.php` 的 `rate_picture()`。
- **校验形同虚设**：`!in_array($rate, $conf['rate_items'])` 未使用 strict；PHP 7 及更早把字符串按前导数字转数值比较，`"1,1 and if(...)"` → 1，命中白名单 1。
- **二次写入**：校验通过后，`$rate` 未做类型转换或转义，直接进入 `INSERT INTO <RATE_TABLE> (user_id,anonymous_id,element_id,rate,date) VALUES (...,$rate,NOW())`；payload 用 `1,1 and if(条件,sleep(3),1));#` 补齐 VALUES 结构并在末尾注释掉残余 SQL。
- **危害**：布尔/时间盲注可读取数据库内容（原文用 sqlmap 验证 `rate` 为 time-based blind 注入点）。
- 边界：`in_array(..., true)` 或 `intval()` 强转后即失效；PHP 8 下数字前缀字符串不再松散等于整数。

## 触发条件

- Piwigo 受影响版本（原文 2.7.1），评分功能开启、允许匿名或登录用户评分。
- `rate` 参数在进入 `in_array` 前未经 `intval`/严格类型约束。
- 数据库权限允许 `if()`、`sleep()` 等函数（MySQL 常规环境满足）。

## 利用步骤

1. 打开任意图片详情页，触发 `action=rate` 请求（`picture.php?/…&action=rate`）。
2. 抓取 POST 包，将 `rate` 替换为注入 payload（下面 PoC），其余参数保持不变。
3. 观察响应时间：满足条件时 `sleep(3)` 成立，可用于逐字节判断；也可直接用 sqlmap `-p rate --technique=T` 跑库名/表名。
4. 需要回显时改用报错函数（如 updatexml）构造同类闭合。

## PoC

```http
POST /picture.php?/1/category/1&action=rate HTTP/1.1
Content-Type: application/x-www-form-urlencoded

rate=1,1 and if(ascii(substr((select database()),1,1))=112,1,sleep(3)));#
```

`rate` 的前导 `1` 骗过 `in_array`，后续 `,1 and if(...)));#` 让 INSERT 合法闭合并触发时间盲注。

## 变体与关联

- 同类：任何「先松散类型校验、再把原字符串拼进 SQL」的评分/状态/数量字段都可复用；把 `sleep` 换成 `updatexml/extractvalue` 可回显。
- 关联：与上传白名单 `in_array` 绕过同属未开 strict 的比较缺陷；payload 的数字前缀同时服务两个目的（过校验、闭合 SQL）。
- 防御：`in_array($rate, $conf['rate_items'], true)` 后仍应对 `$rate` 做 `intval` 并参数化插入。

## 检测与防御

- 检测：`rate` 参数出现逗号、空格、`if(`、`sleep(`、`#` 等非纯数字内容且请求命中评分接口；数据库慢查询日志中的 `SLEEP`。
- 防御：白名单比较加 strict、入库前强类型转换、SQL 使用预处理参数绑定；对评分接口限速。
