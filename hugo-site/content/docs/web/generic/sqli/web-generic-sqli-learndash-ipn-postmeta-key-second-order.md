---
id: web-generic-sqli-learndash-ipn-postmeta-key-second-order
title: LearnDash PayPal IPN 把请求字段名写入 postmeta，meta_key 后缀再拼进 ID IN(...)：特制字段名落地 wp_postmeta 的未认证二阶 SQL 注入（CVE-2020-6009）
type: scenario
domain: web
path: web/generic/sqli
technique: wordpress-postmeta-meta-key-second-order-injection
tags:
- web
- wordpress
- plugin
- lms
- learndash
- sqli
- second-order
- paypal-ipn
- php
- cve-2020-6009
cve:
- CVE-2020-6009
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: < 3.1.6（原文标记）
verification:
  verified_by: V1186
  verified_at: '2026-12-13T20:25:37+08:00'
  notes: 已对照原文核对：ipn.php 将 $_REQUEST 全量 update_post_meta 使字段名可控落地 meta_key、learndash_get_course_groups 去前缀后拼接 ID IN() 二跳、字段名注入用 /**/ 与 %23 等细节与原文一致；明显低于 3.1.6，affected_versions 已确认；IPN 有效性校验前提已在边界注明，PoC 未实测
url: /docs/web/generic/sqli/web-generic-sqli-learndash-ipn-postmeta-key-second-order/
draft: false
kb_aliases:
- CVE-2020-6009
- LearnDash SQL 注入
- ipn.php 二阶注入
- learndash_get_course_groups
- meta_key 注入
- PayPal IPN 注入
---

## 一句话结论

LearnDash 的 `ipn.php` 把 IPN 请求 `$_REQUEST` 的每个字段名和值都 `update_post_meta($post_id, $k, $v)` 原样写入 `wp_postmeta`；随后 `learndash_get_course_groups()` 把 `meta_key` 去掉 `learndash_group_enrolled_` 前缀后的剩余部分直接 `implode` 进 `SELECT ID FROM wp_posts ... ID IN (...)`，攻击者用特制字段名（如 `learndash_group_enrolled_1)AND/**/SLEEP(5)%23`）写入恶意 meta_key，再经 `ipn.php → ld_update_course_access → learndash_update_course_users_groups → learndash_get_course_groups` 触发，即形成二阶 SQL 注入（CVE-2020-6009）。

## 原理

- **第一跳（恶意数据落地）**：`ipn.php` 处理 PayPal IPN 交易时执行 `$transaction = $_REQUEST`，随后 `foreach ($transaction as $k => $v) update_post_meta($post_id, $k, $v)`。POST 的**字段名**就是 meta_key，键名中的注入片段会被原样持久化到 `wp_postmeta`——注入点在 key 而不是 value。
- **第二跳（拼接执行）**：`learndash_get_course_groups($course_id)` 先以 `$wpdb->prepare` 查询 `meta_key LIKE 'learndash_group_enrolled_%'` 的记录，用 `REPLACE(meta_key,'learndash_group_enrolled_','')` 取出后缀集合 `$col`，然后**不再预处理**，直接 `"SELECT ID FROM $wpdb->posts WHERE post_type='groups' AND post_status='publish' AND ID IN (" . implode(',', $col) . ')'` 执行。恶意后缀作为 SQL 表达式进入 `IN()` 列表。
- **为什么 key 注入成立**：PHP 解析请求时字段名即数组键，WordPress `update_post_meta` 不限制 key 内容；`ipn.php` 又把整个请求数组当作交易记录逐项写 meta。PHP 会替换键名中的空格，因此用 `/**/` 代替空格；`#` 需编码为 `%23` 用于截断 SQL 尾部。
- **触发路径选择**：`ipn.php` 自身就提供触发第二跳的调用链 `ipn.php → ld_update_course_access → learndash_update_course_users_groups → learndash_get_course_groups`，开发者无需登录即可把“注入请求”和“触发请求”都打到同一入口。
- **原文构造**：先发带 `debug=1&learndash_group_enrolled_1)INJECTION_POINT%23=1` 的 IPN 请求落地恶意 meta（`debug=1` 会令日志写入 `wp-content/uploads/learndash/paypal_ipn/`，文件名形如 `time().log`，可枚举辅助确认）；再发 `item_number=post_id` 的 IPN 请求触发，最终 SQL 形如 `... AND ID IN (1)[MALICIOUS SQL]#)`。原场景为时间盲注。

## 触发条件

- 目标启用 LearnDash 低于 3.1.6（原文标记）的版本。
- 攻击者能向 `ipn.php` 投放会被当作有效 IPN 处理的请求：原文使用 PayPal IPN Simulator 伪造有效 IPN；生产站点若严格回连 PayPal 校验，需要可被模拟/绕过的校验条件（见边界）。
- 已知/可控 `course_id`（原文构造为 1）以及后续触发用的 `item_number`（post_id）。
- MySQL 数据库，表前缀可猜测（默认 `wp_`）。

## 利用步骤

1. 构造第一个 IPN 请求写入恶意 meta_key：表单字段名包含 `learndash_group_enrolled_1)INJECTION_POINT%23`（`INJECTION_POINT` 处放实际 SQL 片段），值任意，并带 `debug=1` 便于确认。
2. 观察 `wp-content/uploads/learndash/paypal_ipn/` 下生成的日志文件（`time().log` 可按时间枚举），确认请求被处理、恶意键进入 `$transaction`。
3. 构造第二个 IPN 请求携带 `item_number=<post_id>`，触发 `ipn.php → ld_update_course_access → learndash_update_course_users_groups → learndash_get_course_groups`，恶意 meta_key 后缀被拼入 `ID IN (...)` 执行。
4. 用时间盲注（`SLEEP`/`BENCHMARK`）、布尔条件或报错验证注入；原文场景为时间盲注。

## PoC

```http
POST /wp-content/plugins/learndash/includes/paypal/ipn.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

debug=1&learndash_group_enrolled_1)AND/**/SLEEP(5)%23=1&txn_id=1&payment_status=Completed
```

（字段名为 `learndash_group_enrolled_1)AND/**/SLEEP(5)#`，`%23` 解码为 `#`；随后按原路径发送带 `item_number=<post_id>` 的 IPN 请求触发查询。注入点亦可换成报错/布尔函数，`SLEEP` 仅为时间盲注示例。）

## 变体与关联

- **同模式二阶注入**：把用户可控数据写入数据库（postmeta/option/配置表），后续以字符串拼接方式使用——审计时关注“先落库、后拼接”的二次使用点。
- **关联**：[[web-generic-sqli-zentao-preference-config-second-order-stacked-insert]]、[[web-generic-sqli-ruoyi-dept-ancestors-second-order-in]]、[[web-generic-sqli-zzzphp-save-content-pagedesc-second-order-stacked]]（均为落库后二次拼接形态）。
- **边界**：IPN 有效性校验是此链的关键前提；原文用 IPN Simulator 构造有效请求，真实站点若无法伪造有效 IPN（严格校验 PayPal 返回），链不可用。此外 WordPress 对键名中空格的替换要求注入片段不自带空格（用 `/**/` 等替代），`#` 必须 URL 编码。

## 检测与防御

- **检测**：`ipn.php` 收到的 POST 字段名中出现 `)`、`#`、`/**/`、`UNION`、`SLEEP` 等 SQL 特征；`wp_postmeta` 中出现以 `learndash_group_enrolled_` 开头但后缀含 SQL 语法的记录；插件查询引发的慢查询与 SQL 报错；`uploads/learndash/paypal_ipn/` 日志异常增长。
- **防御**：升级 LearnDash 修复版本；`ipn.php` 只接受 PayPal 已知字段名白名单（而不是任意 `$_REQUEST` 全量写 meta）；`learndash_get_course_groups` 对 `$col` 强制整型化/使用 `$wpdb->prepare`；限制 `ipn.php` 来源为 PayPal 回调网段并强制校验 IPN 有效性。
