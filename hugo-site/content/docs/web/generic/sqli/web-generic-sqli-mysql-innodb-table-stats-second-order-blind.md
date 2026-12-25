---
id: web-generic-sqli-mysql-innodb-table-stats-second-order-blind
title: MySQL 5.7 二次注入布尔盲注：or 被过滤时用 mysql.innodb_table_stats 枚举表名，session 用户名拼入 UPDATE 改密语句
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-innodb-table-stats-second-order-boolean-blind
tags:
- sqli
- second-order
- mysql
- blind
- boolean
- waf-bypass
- innodb
- session
- php
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1250
  verified_at: '2026-12-14T13:06:45+08:00'
  notes: 已对照原文核对二次注入路径、布尔 oracle 与 innodb_table_stats 爆表 payload；环境版本 5.7.27 未作为 affected_versions
url: /docs/web/generic/sqli/web-generic-sqli-mysql-innodb-table-stats-second-order-blind/
draft: false
kb_aliases:
- innodb_table_stats 枚举表名
- information_schema 被过滤时取表名
- session 用户名二次注入
- 改密 UPDATE 二次注入
- 布尔盲注 改密成功 oracle
---

## 一句话结论

改密接口把注册时写入数据库、登录后从 session 取出的用户名直接拼进 `UPDATE ... WHERE username='...'`，构成二次注入；当黑名单过滤 `or` 子串导致 `information_schema` 不可用时，MySQL 5.7 可改用 `mysql.innodb_table_stats` 的 `database_name`/`table_name` 列枚举当前库表名，并以“改密成功/失败”作为布尔 oracle 逐字符取出数据。

## 原理

- **二次注入路径**：第一阶段注册用户时，用户名（含单引号与 SQL 片段）经转义后安全入库；第二阶段登录后改密，代码从 session/数据库读出用户名，误以为可信，直接拼接成 `UPDATE users SET password='...' WHERE username='<username>'`，此时注入触发。
- **oracle 为什么可用**：注入条件写在 `username` 的 WHERE 子句里，条件为真则 UPDATE 命中并返回“密码修改成功”，为假则更新 0 行、返回失败；页面文案差异就是布尔盲注的观测点。
- **为什么能直读同表 password**：注入发生在 `users` 表自身的 WHERE 条件中，条件里可直接引用同表列（如 `ascii(substr(password,1,1))=102`），不需要子查询，因此 `select` 被过滤也不影响取密码/表名。
- **innodb_table_stats 替代字典**：`mysql.innodb_table_stats` 是 MySQL 5.6+ 自带的 InnoDB 统计表，含 `database_name`、`table_name` 两列，不包含 `information_schema` 字样；当过滤器把 `or` 子串删掉（`information_schema` 含 `or`，会变成 `infmation_schema`）时，`select group_concat(table_name) from mysql.innodb_table_stats where database_name=database()` 仍可枚举表名。注意它只收录 InnoDB 表，且需要能访问 `mysql` 库（普通账号通常可读）。
- **成立边界**：MySQL 5.6/5.7（文章环境 5.7.27）；应用以字符串拼接执行 UPDATE；改密结果有可区分的成功/失败回显；过滤器删除的是 `or` 这类子串而非整词拒绝。

## 触发条件

- 注册/改密功能把用户名从 session 或数据库取出后拼进 SQL，未参数化。
- 攻击者可自行注册账号并登录、可反复触发改密。
- 数据库为 MySQL 5.6+，且 `mysql.innodb_table_stats` 可读。
- 黑名单过滤了 `or`（导致 information_schema 不可用），但未过滤 `and`、`ascii`、`substr`、`#` 等。

## 利用步骤

1. 注册用户名为注入 payload 的账号（例如 `admin' and ascii(substr(database(),1,1))=115#` 后接填充字符），payload 以原始字符落库。
2. 登录该账号，提交改密请求；若页面返回“修改成功”，条件为真，否则为假。
3. 按 `ascii(substr(database(),i,1))=j` 逐位爆出库名；同理用 `(select group_concat(table_name) from mysql.innodb_table_stats where database_name=database())` 爆表名。
4. 找到目标表后，把子查询换成目标列（同表 password 可直接引用），逐位取出管理员密码或目标数据。
5. 自动化时每轮“注册 → 登录 → 改密”三步复用同一 session，按返回文案判断真假。

## PoC

```text
注册/改密请求中的 username 字段：
admin' and ascii(substr((select group_concat(table_name) from mysql.innodb_table_stats where database_name=database()),{i},1))={j}######################填充
```

```python
# 布尔盲注核心：改密成功即条件为真
if "Password successfully updated" in r3.text:
    result += chr(j)
```

`#` 用于注释掉 payload 后的填充字符与原 SQL 剩余部分；`and` 未被过滤时直接使用，`select` 被过滤不影响直读同表列。

## 变体与关联

- 若 `information_schema` 可用，直接 `information_schema.tables` 更通用；若只过滤 `information` 子串，还可用 `schema_auto_increment_columns` 等替代视图。
- 若 `and` 也被过滤，可尝试 `&&`、`xor`、`||` 或大小写/注释变形。
- 同类二次注入还可发生在密码找回、个人资料修改、订单备注等“入库后回读再拼接”的路径。

## 检测与防御

- 检测：审计从 session/数据库取用户名后拼接 UPDATE/DELETE/SELECT 的代码；日志关注注册用户名中的单引号、`and`、`ascii(`、`innodb_table_stats` 等特征。
- 防御：所有 SQL 使用参数化查询/预编译；用户名入库前做字符白名单；改密等敏感操作使用一次性 token 并与目标用户绑定；数据库账号最小权限，禁止普通业务账号读取 mysql 库。
