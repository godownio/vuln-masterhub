---
id: web-generic-sqli-wordpress-double-prepare-meta-value-percent-s
title: WordPress 核心 meta.php 的 double prepare：meta_value=" %s " 在内层 prepare 后残留活 %s，外层 prepare 再用数组 meta_key=["dump"," OR 1=1 /*"] 展开填第二个 %s 注入
type: scenario
domain: web
path: web/generic/sqli
technique: wordpress-double-prepare-percent-s-smuggle
tags:
- web
- sqli
- wordpress
- wpdb
- double-prepare
- meta
- php
affected_versions: WordPress 4.8.3 修复（原文未给明确受影响区间）
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1499
  verified_at: '2026-12-22T02:32:19+08:00'
  notes: 已对照原文核对：meta.php delete_all 分支 double prepare 代码、meta_value 为空格包裹的 %s、meta_key 数组两项、输出注入串与原文一致；原文未给明确受影响区间，affected_versions 已改为原文表述（4.8.3 修复）；原文无 CVE，cve 保持空；dedup 判 new，与同文另两卡为不同触发点；未在真实环境复测。
url: /docs/web/generic/sqli/web-generic-sqli-wordpress-double-prepare-meta-value-percent-s/
draft: false
kb_aliases:
- WPDB double prepare 注入
- prepare 嵌套 二次 prepare
- meta_value %s 偷渡
- meta.php SQL 注入
- 数组参数展开 %s
---

## 一句话结论

WordPress 核心 meta.php 的 `delete_all` 分支里，先生成 `$value_clause = $wpdb->prepare(" AND meta_value = %s", $meta_value)`，再把该片段拼进 `$wpdb->prepare("SELECT ... WHERE meta_key = %s $value_clause", $meta_key)`（double prepare）。内层 prepare 只给占位符加引号、转义参数，参数 `$meta_value = ' %s '` 会被原样写进输出，使 `$value_clause` 里残留一个“活的” `%s`；外层 prepare 把它当自己的第二个占位符，`$meta_key` 传数组 `['dump', ' OR 1=1 /*']`（prepare 会把数组参数展开为多个实参）正好把注入串填进第二个 `%s`，得到 `... WHERE meta_key = 'dump' AND meta_value = '' OR 1=1 /*'`。

## 原理

- **prepare 是“加引号 + 转义参数 + vsprintf”**：`preg_replace('|(?<!%)%s|', "'%s'", $query)` 把 `%s` 变成 `'%s'`，`array_walk($args,'escape_by_ref')` 转义参数，然后 `vsprintf` 填值；若 `$args[0]` 是数组会被展开为多个参数。
- **内层输出仍含占位符**：`prepare(" AND meta_value = %s", " %s ")` 先把 `%s` 加引号成 `'%s'`，再用转义后的参数 `" %s "` 替换 → 输出 ` AND meta_value = ' %s '`。参数里的 `%s` 没被转义（escape 不处理 `%`），于是内层结果变成了一个带活 `%s` 的片段。
- **外层二次解析**：外层 `prepare("SELECT $type_column FROM $table WHERE meta_key = %s $value_clause", $meta_key)` 的 query 此时有两个 `%s`（meta_key 的 + 片段里偷渡的）。`$meta_key` 为数组 → 被展开成两个实参：第 1 个 `'dump'` 填 meta_key，第 2 个 `' OR 1=1 /*'` 填偷渡的 `%s`。
- **结果**：原文 `SELECT type FROM table WHERE meta_key = 'dump' AND meta_value = '' OR 1=1 /*'` —— `OR 1=1` 成立，`/*` 注释尾部。
- **根因**：作者强调漏洞不是某个 `%1$s` 令牌，而是“用户输入进入 prepare 的 `$query` 端”；`WPDB::prepare()` 无法单独修复，是 meta.php 的 double prepare 把内层输出当外层格式串。可通过禁止 double prepare 缓解，但不能修复原始设计缺陷（应改用真正的 prepared statements）。

## 触发条件

- WordPress ≤ 4.8.2 的核心 meta.php 路径（`delete_all` 且 `meta_value`/`meta_key` 来自用户可控输入）。
- 调用链允许 `$meta_value` 含 `%s`；`$meta_key` 可以是数组（两个元素）。
- 内层 prepare 结果被拼进外层 prepare 的 query（double prepare）。

## 利用步骤

1. 定位到 meta.php 该段代码（delete_all 分支）。
2. 令 `$meta_value = ' %s '`，`$meta_key = ['dump', ' OR 1=1 /*']`。
3. 触发请求（走调用该逻辑的接口）。
4. 观察生成 SQL 变为 `... WHERE meta_key = 'dump' AND meta_value = '' OR 1=1 /*'`（原文），注入成立。
5. 按回显/盲注扩展。

## PoC

```php
// meta.php（WordPress core，原文）
if ( $delete_all ) {
  $value_clause = '';
  if ( '' !== $meta_value && null !== $meta_value && false !== $meta_value ) {
    $value_clause = $wpdb->prepare( " AND meta_value = %s", $meta_value );
  }
  $object_ids = $wpdb->get_col( $wpdb->prepare(
      "SELECT $type_column FROM $table WHERE meta_key = %s $value_clause", $meta_key ) );
}
```

```text
$meta_value = ' %s ';
$meta_key   = ['dump', ' OR 1=1 /*'];

内层:  $wpdb->prepare(" AND meta_value = %s", " %s ")
       →  " AND meta_value = ' %s '"
外层:  $wpdb->prepare("SELECT ... WHERE meta_key = %s  AND meta_value = ' %s '", ['dump',' OR 1=1 /*'])
→ 原文：SELECT type FROM table WHERE meta_key = 'dump' AND meta_value = '' OR 1=1 /*'
```

## 变体与关联

- 关联：[[web-generic-sqli-wordpress-wpdb-prepare-vsprintf-positional-c-arg]]（同文同根因：用户输入进 `$query` 后用 `%1$s`/`%1$c` 令牌直接注入）、[[web-generic-sqli-wordpress-482-patch-width-token-escape-arg-shift-d]]（同文：4.8.2 补丁转义 %4s 造成参数错位）、[[web-generic-sqli-php-sprintf-positional-format-addslashes-bypass]]（PHP sprintf 格式化函数注入的同类思路）。
- 变体：任何“prepare 的结果再进另一个 prepare”的写法都可能有同样问题；数组参数展开让一个变量提供多个实参，是填满偷渡 `%s` 的关键。
- 边界：4.8.3 的 placeholder_escape 把 `%` 换成随机占位符、查询时还原，使偷渡的 `%s` 不再生效；只传 `%d/%s/%F` 且不 double prepare 的代码不受影响。

## 检测与防御

- 防御：禁止 double prepare（不要将 prepare 返回值再拼进 prepare query）；所有用户值走 `$args` 一次性 prepare；升级 4.8.3+；迁移到 PDO/MySQLi 真预处理语句。
- 检测/审计：grep `$wpdb->prepare(` 的 query 参数里出现 `prepare(` 返回值/含 `%` 的变量；请求参数中出现 `%s`、`%1$` 等占位符字符串。
