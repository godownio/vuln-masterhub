---
id: web-generic-sqli-order-by-escsql-identifier-context-mismatch
title: ORDER BY/标识符位置 SQL 注入：esc_sql 只转义引号、esc_attr 只转义 HTML，对无需引号的排序子句无效（WordPress 插件通用模式）
type: scenario
domain: web
path: web/generic/sqli
technique: order-by-identifier-injection-despite-esc-sql-context-mismatch
tags:
- sqli
- order-by
- wordpress
- plugin
- esc-sql
- esc-attr
- sanitizer-bypass
- identifier-injection
- blind-sqli
cve: []
affected_versions: AdRotate <= 5.2; NextGEN Gallery <= 3.2.10; Give <= 2.5.0
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1274
  verified_at: '2026-12-14T21:17:03+08:00'
  notes: 已对照原文及 14 张截图核对：AdRotate 5.2 未加引号 {} + esc_attr、NextGEN 3.2.10 ORDER BY（esc_sql 无效，order_by 注入请求/回显）、Give 2.5.0 unset 后仍插入的伪白名单三案例与补丁均一致；affected_versions 按原文 through 5.2/3.2.10/2.5.0 确认。原文称已分配 CVE 但未给编号（仅 FG-VD 号），cve 留空合理。与 wordpress-plugin-order-by-time-blind（完全未清理）非同一卡。标题/正文无比赛名，无 sources 字段，路径合法。
url: /docs/web/generic/sqli/web-generic-sqli-order-by-escsql-identifier-context-mismatch/
draft: false
kb_aliases:
- esc_sql 排序注入
- ORDER BY 无需引号注入
- 转义函数上下文错配
- esc_attr SQL 注入
- sanitize_sql_orderby 缺失
---

## 一句话结论

WordPress 插件把排序参数（orderby/sort/direction）或未加引号的数值变量用 `esc_sql()`、`esc_attr()` "清理"后拼进 SQL，仍可注入：`esc_sql` 只转义引号/反斜杠（面向引号包裹的字符串上下文），`esc_attr` 只转义 HTML 属性实体，而 `ORDER BY` 的列名/表达式位置本来就不需要引号——payload 不用闭合任何引号即可生效，多个流行插件都栽在同一模式上。

## 原理

- **转义函数的作用域**：`esc_sql()`（底层 `$wpdb->_escape()`）转义的是 `'`、`"`、`\` 等字符，设计目标是保护"被引号包裹的字符串值"；`esc_attr()` 做 HTML 属性实体转义。两者都不是 SQL 标识符/表达式白名单。
- **ORDER BY 语法特性**：`ORDER BY column [ASC|DESC]` 中 column 是标识符或表达式，可写 `(SELECT ...)`、`CASE WHEN ... END`、`IF(...)`、函数调用、逗号分隔多列等，全程不需要引号。引号转义对这里没有约束力，攻击者直接写表达式即可注入。
- **案例 1（esc_attr 用于未加引号变量）**：AdRotate <= 5.2 的 `dashboard/publisher/adverts-edit.php` 用 `$edit_banner = $wpdb->get_row("SELECT * FROM ... WHERE `id` = {$ad_edit_id};")` 拼接，`$ad_edit_id` 来自 `adrotate_manage()` 中的 `esc_attr($_GET['ad'])`；反引号标识符后直接跟变量、无引号包裹，`esc_attr` 完全不防 SQL 注入，可执行任意 SQL 并回显数据库版本。补丁仅把 `{$ad_edit_id}` 改成 `'{$ad_edit_id}'` 加引号包裹。该页还缺 CSRF token，后台场景可借 CSRF + SQLi 窃取会话令牌/触发 XSS。
- **案例 2（esc_sql 用于 ORDER BY）**：NextGEN Gallery <= 3.2.10 的 AJAX `get_displayed_gallery_entities_action` 先按参数创建 `displayed_gallery` 对象，属性经 `esc_sql`；随后 `_get_image_entities()` 取 `$this->object->order_by` / `order_direction` 直接交给 `$mapper->order_by($sort_by, $sort_direction)` 拼进 ORDER BY。`esc_sql` 对无需引号的排序位置无效，能用图库的用户即可注入（布尔/报错/时间盲注）。3.2.11 修复为列名/方向白名单：`order_direction` 只允许 ASC/DESC，`order_by` 必须命中 `get_column_names()`。
- **案例 3（白名单逻辑写错）**：Give <= 2.5.0 的 `get_order_query()` 想"删除 ORDER BY 中不存在的列"，但 `unset($ordersby[$orderby])` 之后仍执行 `$ordersby[esc_sql($orderby)] = esc_sql($order)` 把值重新插回，白名单等于没做；排序值经 `esc_sql` 后拼进 ORDER BY 依然可盲注。补丁是在 `unset` 后加 `continue;`。
- **为什么普遍**：开发者把"转义"当成万能消毒，忽视了 SQL 上下文（字符串值 / 标识符 / 表达式）与转义函数的匹配关系；WordPress magic quotes 只对 `$_GET/$_POST` 等输入加斜杠，对已拼接进 SQL 的表达式无保护作用。

## 触发条件

- 应用（WordPress 插件或任意 PHP 应用）把用户可控的排序字段/方向拼进 `ORDER BY`，或把未加引号的变量拼进 SQL；
- "清理"仅使用 `esc_sql`、`esc_attr`、`addslashes` 等引号/HTML 类转义，没有标识符白名单或预处理；
- 攻击者能到达该参数（前台 AJAX/短代码、后台页面；后台点可配合 CSRF 扩大影响）。

## 利用步骤

1. 定位排序参数进入 SQL 的 sink：`order_by`、`order`、`sort`、`sortorder`、`direction` 等，或反引号标识符后直接跟变量的拼接。
2. 确认清理方式：出现 `esc_sql`/`esc_attr`/`addslashes` 而无白名单时，按"无需引号表达式"构造 payload。
3. 选择注入形态：报错注入（`extractvalue`/`updatexml`）、布尔/时间盲注（`CASE WHEN`、`IF(...,SLEEP(n),0)`）、或直接子查询排序。
4. 多列排序时把 payload 放在逗号后的表达式位（如 `ORDER BY 1,(SELECT ...)`），避免破坏原查询。
5. 后台注入点检查 CSRF token 是否缺失，可结合 CSRF 让管理员触发注入并回显数据。

## PoC

结构示意（占位表名，未针对在线站点执行）：

```text
# ORDER BY 表达式注入（无需引号）
sort=(CASE WHEN (SELECT ASCII(SUBSTR(user_pass,1,1)) FROM wp_users LIMIT 1)>64
      THEN id ELSE user_login END)
sort=IF((SELECT COUNT(*) FROM wp_users WHERE user_login='admin')>0,SLEEP(3),0)
sort=1,(SELECT 1 FROM (SELECT SLEEP(3))x)

# 未加引号变量注入（esc_attr 场景）
?ad=1 AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT((SELECT version()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)

# 修复对比
错误: $sort = esc_sql($_GET['sort']); $sql .= " ORDER BY $sort";
正确: $sort = sanitize_sql_orderby($_GET['sort']);           // WordPress 内置
      或 $col = ['date'=>'post_date','title'=>'post_title'][$key] ?? 'id';  // 固定映射
```

说明：原文以 AdRotate 5.2、NextGEN Gallery 3.2.10、Give 2.5.0 为例给出源码与补丁截图，PoC 为按同一模式重写的结构示意。

## 变体与关联

- 变体：`esc_attr`/`addslashes`/`mysql_real_escape_string` 等引号类转义用于 ORDER BY、LIMIT、表名、列名、IN 列表等标识符位置同样无效；"先 unset 再插入"式白名单逻辑错误等价于没有白名单；数字型参数不加引号直接拼接时任何字符转义都无意义。
- 关联：[[web-generic-sqli-bootdo-sort-order-token]]（ORDER BY 文本拼接）、[[web-generic-sqli-java-identifier-table-order-by-injection]]（标识符位置无法预编译）、[[web-generic-sqli-wordpress-layerslider-popup-markup-where-array]]（esc_sql 转义循环漏掉 where 键）、[[web-generic-sqli-order-by-union-lexicographic-blind]]（ORDER BY 盲注取数）、[[web-generic-sqli-wp-fastest-cache-logged-in-cookie-cve-2023-6063]]（esc_sql 在引号字符串上下文中的正确用法对照）。
- 边界：排序值若经严格列名白名单映射、`sanitize_sql_orderby()` 或参数化查询处理，注入不成立；ORDER BY 中的子查询受数据库类型与权限限制（如部分场景禁止子查询排序）。

## 检测与防御

- 检测：审计所有拼接进 SQL 的用户输入，重点看 ORDER BY、LIMIT、表名/列名等标识符位置；识别"转义函数与上下文不匹配"（esc_sql/esc_attr/addslashes 用于非引号位置均可疑）；检查白名单实现是否真的阻断了未命中项（unset 后是否 continue/跳过）。
- 防御：排序字段用固定 key→列名映射或 `sanitize_sql_orderby()`，方向只允许 ASC/DESC；数值强制 `intval`；字符串值用 `$wpdb->prepare()` 参数化并保留引号包裹；不要用 esc_sql/esc_attr 代替白名单；后台操作补 CSRF token。
