---
id: web-generic-sqli-wordpress-482-patch-width-token-escape-arg-shift-d
title: WordPress 4.8.2 补丁把不支持的 %4s 令牌转义为 %%4s 字面量：它不再吃掉参数，后续 %d 错位取到用户可控的 $_GET['name']，可控制查询里的 user_id
type: scenario
domain: web
path: web/generic/sqli
technique: wordpress-482-patch-token-escape-arg-shift
tags:
- web
- sqli
- wordpress
- wpdb
- sprintf
- patch-bypass
- php
affected_versions: WordPress 4.8.2（原文：4.8.2 发布时包含初版补丁）
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1499
  verified_at: '2026-12-22T02:32:24+08:00'
  notes: 已对照原文核对：4.8.2 初版补丁正则、%4s 改写为 %%4s 不再消耗参数、%d 错位取到 name 参数可控制 user_id 与原文一致；affected_versions 改为原文表述 WordPress 4.8.2；原文无 CVE，cve 保持空；dedup 判 new，同文另两卡为不同机制；未在真实环境复测。
url: /docs/web/generic/sqli/web-generic-sqli-wordpress-482-patch-width-token-escape-arg-shift-d/
draft: false
kb_aliases:
- 4.8.2 %4s 转义 %d 参数错位
- prepare 补丁副作用 参数错位
- '%4s 宽度占位符'
- wpdb prepare 补丁回归
---

## 一句话结论

WordPress 4.8.2 的初版补丁 `$query = preg_replace( '/%(?:%|$|([^dsF]))/', '%%\\1', $query );` 会把 `%d/%s/%F` 之外的所有 sprintf 令牌（宽度/位置/字符类，如 `%4s`、`%1$s`、`%c`）转成 `%%...` 字面量。`%%` 不消耗实参，导致原本配给被转义令牌的参数“顺延”被后面的 `%d` 吃掉：`$db->prepare("SELECT * FROM foo WHERE name= '%4s' AND user_id = %d", $_GET['name'], get_current_user_id())` 中 `%d` 改为取 `$_GET['name']`，攻击者把 name 设为数字即可控制查询中的 `user_id`（原文：可用于权限提升），而真正的 `get_current_user_id()` 被忽略。

## 原理

- 初版补丁：`preg_replace( '/%(?:%|$|([^dsF]))/', '%%\\1', $query )`。对 `%` 后跟非 d/s/F 字符（`%4`、`%1`、`%c`…）前面再补一个 `%` → `%4s` 变成 `%%4s`、`%1$s` 变成 `%%1$s`；`%%` 在 sprintf 中输出字面 `%`，且**不消费参数**。
- 正常（未打补丁）时：`prepare("... WHERE name= '%4s' AND user_id = %d", $_GET['name'], get_current_user_id())` —— `%4s` 消费第 1 个参数（name，宽度 4），`%d` 消费第 2 个（当前用户 id）。
- 4.8.2 打完补丁后：`%4s` → `%%4s`（字面 `%4s`，不消费参数），`%d` 便取第 1 个实参 `$_GET['name']`（被 %d 转整数），`get_current_user_id()` 无占位符可填被丢弃。
- 攻击者输入：让 `name` 为数字（如 `1`），SQL 就变为 `... user_id = 1`——指向管理员等高权限用户的记录，造成越权/权限提升（原文 “这可以被用来进行权限提升攻击”）。
- WordPress 回应 “thank you, we don't support that”（官方文档只支持 `%d`、`%s`、`%F`，按不支持处理）。
- 补丁本意：1) 禁用 `%c` 等令牌；2) 禁用 `%1$s` 位置参数——代价是“非文档令牌”的 SQL 参数绑定整体错位。

## 触发条件

- WordPress 4.8.2（初版补丁）。
- 插件/主题 SQL 的 `$wpdb->prepare()` 格式串里使用了文档外令牌（如 `%4s`、`%1$s`、`%c`），且其后还有 `%d`/`%s` 正常占位符。
- 攻击者能控制被错位后落到 `%d` 的那个参数（如 `$_GET['name']`）且能影响安全敏感字段（user_id 等）。

## 利用步骤

1. 代码审计找 `$wpdb->prepare` 的格式串：含 `%<number>s`（宽度）或 `%<n>$s`（位置）等非 `%d/%s/%F` 令牌，并且后面还跟着 `%d`/`%s`。
2. 确认该第一个参数用户可控（如 `$_GET['name']`）。
3. 打补丁后的对应关系：被转义令牌不消费参数 → 紧随的 `%d` 取到第一个参数。
4. 构造请求：`name=1`（或目标 user_id）→ 查询 `... user_id = 1`。
5. 依业务验证（读他人数据/改他人资料），扩大为权限提升。

## PoC

```php
// 原文示例（作者认为原本“安全”的写法）
$db->prepare("SELECT * FROM foo WHERE name= '%4s' AND user_id = %d",
             $_GET['name'], get_current_user_id());

// 4.8.2 补丁后：
//   %4s → %%4s（字面量，不消费参数）
//   %d  ← $_GET['name']（第 1 个实参）
//   get_current_user_id() 被忽略
// 请求：?name=1  →  SELECT * FROM foo WHERE name= '%4s' AND user_id = 1
```

补丁原文（4.8.2）：

```php
$query = preg_replace( '/%(?:%|$|([^dsF]))/', '%%\\1', $query );
```

## 变体与关联

- 关联：[[web-generic-sqli-wordpress-wpdb-prepare-vsprintf-positional-c-arg]]（同文：用户输入进 `$query` 的 `%1$s`/`%1$c` 注入）、[[web-generic-sqli-wordpress-double-prepare-meta-value-percent-s]]（同文：double prepare）、[[web-generic-sqli-php-sprintf-positional-format-addslashes-bypass]]。
- 变体：任何“转义/剥除未知格式化令牌”的实现都可能改变参数消费顺序（如把 `%1$s` 变字面量后其余 `%s/%d` 前移一位）；只要被跳过的令牌后面还有正常占位符就错位。
- 边界：只用 `%d/%s/%F` 的代码不受影响；4.8.3 起改用 placeholder_escape（`%` → 随机占位符，查询时还原），不再用该正则。

## 检测与防御

- 防御：只用文档支持的 `%d/%s/%F`；不把用户输入放进 `$query`；升级到 4.8.3+；使用 PDO/MySQLi 真预处理。
- 代码审计：grep 格式串中 `%[0-9]+\$?[a-zA-Z]` 非法令牌 + 后续 `%d/%s`；对 `prepare` 参数顺序做单元测试覆盖。
- 检测：请求中出现非数字/越界的 `name` 参数；SQL 中 user_id 与当前会话不符的查询。
