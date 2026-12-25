---
id: web-generic-sqli-information-schema-dot-space-filter-bypass
title: SQL 注入黑名单按字面量过滤 information_schema.TABLES/COLUMNS：点号两侧加空格写成 information_schema . TABLES / . COLUMNS 绕过，union 被滤改布尔盲注拖出管理员口令
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-information-schema-dot-whitespace-keyword-filter-bypass-boolean-blind
tags:
- sqli
- waf-bypass
- blacklist-bypass
- mysql
- information-schema
- boolean-blind
- keyword-filter
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1406
  verified_at: '2026-12-20T05:06:53+08:00'
  notes: 已对照原文核对：id=1' or 1#/0# 真假回显、union 与 information_schema.TABLES/COLUMNS 被滤、点两侧加空格 information_schema . TABLES/. COLUMNS 布尔盲注绕过并获管理员口令登入后台均一致；PoC 盲注语句为卡内明示的最小化示意，原文未贴脚本。
url: /docs/web/generic/sqli/web-generic-sqli-information-schema-dot-space-filter-bypass/
draft: false
kb_aliases:
- information_schema . TABLES
- information_schema . COLUMNS
- 点号两侧空格绕过 SQL 关键字过滤
- SQL 关键字黑名单绕过
- union 被过滤 布尔盲注
- id 参数 布尔盲注
---

## 一句话结论

SQL 注入点的关键字黑名单按字面量过滤 `union`、`information_schema.TABLES`、`information_schema.COLUMNS` 时：`union` 被滤就退回布尔盲注，表名/列名探测改写成 `information_schema . TABLES`、`information_schema . COLUMNS`（MySQL 允许限定名点号两侧存在空白），黑名单匹配不到原字面量即可继续用 information_schema 布尔盲注逐字符问出库名表名与管理员口令。

## 原理

- 可观测的真假 oracle：`select_guest.php?id=1' or 1#` 与 `id=1' or 0#` 的响应内容不同（真/假回显不同记录），说明 `id` 被拼进 SQL 的字符串上下文且页面能区分真假 → 布尔盲注可行。
- 过滤的是字面子串：探测发现 `union`、`information_schema.TABLES`、`information_schema.COLUMNS` 均被拦截（页面回显中还带出形如 `str_replace($value,"",$content)` 的过滤代码片段）。这类 WAF 通常对 SQL 原文做精确子串匹配/替换；`union` 被滤无法联合查询，改用布尔盲注逐字符读数据，信息模式仍可用。
- 点号周围的空白：MySQL 语法中库名/表名限定符的点号两侧允许空白（`db . tbl` 与 `db.tbl` 等价）。把 `information_schema.TABLES` 写成 `information_schema . TABLES`（`COLUMNS` 同理）SQL 语义完全不变，但字符串不再等于黑名单字面量 → 绕过。它与“`/**/` 代空格、`like` 代 `=`、换 `schema_*` 替代视图”等技巧互补：这里过滤的是带点的完整限定名，而不是 `information` 单词本身。
- 结果：作者用布尔盲注获得管理员口令（明文）后登录后台，进入后台上传页（原文未展开盲注脚本细节）。

## 触发条件

- 存在把用户输入直接拼进 SQL 字符串的注入点（如 `select ... where id='<input>'`），响应可区分真假（记录内容/条数布尔 oracle）。
- WAF/黑名单以字面子串精确匹配 SQL 关键字，命中 `union`、`information_schema.TABLES`、`information_schema.COLUMNS` 等原样写法；未对空白/注释做归一化，也未用参数化查询。
- 后端为 MySQL/MariaDB（信息模式可用且点号两侧允许空白）；当前账号可读 `information_schema`。
- 存在可用所获管理员口令登录的后台。

## 利用步骤

1. 确认注入：`id=1' or 1#`（真）与 `id=1' or 0#`（假）响应不同，确定字符串闭合与 `#` 注释可用。
2. 探测过滤：`union`、`information_schema.TABLES`、`information_schema.COLUMNS` 均被拦 → 改布尔盲注。
3. 绕过滤：限定名改成 `information_schema . TABLES` / `information_schema . COLUMNS`（点两侧加空格），配合 `length`/`substr`/`ascii` 逐字符二分或枚举。
4. 按“库 → 表 → 列 → 数据”顺序读出管理员表的口令，登录后台（原文由此进入上传页）。

## PoC

```text
# 布尔真假判定
?id=1' or 1#      -> 真
?id=1' or 0#      -> 假

# 过滤
union                            -> 被拦
information_schema.TABLES        -> 被拦
information_schema.COLUMNS       -> 被拦

# 绕过：点号两侧加空格（MySQL 等价语法）
?id=1' and ascii(substr((select table_name from information_schema . TABLES limit 0,1),1,1))>97#

# 取列名
?id=1' and ascii(substr((select column_name from information_schema . COLUMNS where table_name='admin' limit 0,1),1,1))>97#
```

（原文未贴完整盲注脚本与逐条 payload，上面是按原文思路补的最小化示意，表名/下标按目标调整；`union` 被滤时也可尝试 `/*!50000union*/` 等变体。）

## 变体与关联

- 关联：[[web-generic-sqli-schema-auto-increment-columns-information-bypass]]（`information` 整个词被过滤时改用 `schema_auto_increment_columns` 视图）、[[web-generic-sqli-nested-comment-space-bypass-backtick-table]]、[[web-generic-sqli-union-syntax-mutation-bypass]]、[[web-generic-sqli-mysql-union-syntax-mutation-bypass]]、[[web-generic-sqli-xor-not-boolean-blind-paren-space-no-comment]]。
- 变体：点两侧空白可换 `/**/`、换行、`%09`；限定符可加反引号 `` `information_schema`.`TABLES` ``；`union` 被滤可用版本注释 `/*!union*/`、`%0a` 拆词、大小写/双写；`=` 被滤用 `like`/`regexp`。
- 边界：若 WAF 先归一化空白/注释再匹配（语义级检测），或彻底禁止访问 information_schema 只有替代视图可用，本绕过不成立；该写法依赖 MySQL 对限定名点号周围空白的容忍（其它数据库语法不同）。

## 检测与防御

- 防御：参数化查询/预编译（根本方案），不拼接用户输入；WAF 不能只做字面量黑名单，应对 SQL 词法归一化（去空白、注释、版本注释）后再检测，或上 SQL 解析级防护。
- 最小权限与存储：后台口令加盐哈希存储、加二次校验；数据库账号最小权限。
- 检测：请求中出现 `information_schema` 搭配异常空白/注释（`information_schema . TABLES`、`/**/`）、`or 1#`、布尔条件型 `substr/ascii` 载荷；高频同参数布尔探测按次数告警。
