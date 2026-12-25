---
id: web-generic-sqli-mysql-join-using-duplicate-column-name-leak
title: 自连接重名列报错枚举列名：users a JOIN users b 触发 Duplicate column name，用 USING(已知列) 逐个推进
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-self-join-duplicate-column-error-enumeration
tags:
- sqli
- mysql
- column-enumeration
- error-based
- join
- information-schema-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:24:06+08:00'
  notes: 已对照原文join using注列名章节核对；自连接重名列报错再用USING逐步推进枚举列名与原文payload一致
url: /docs/web/generic/sqli/web-generic-sqli-mysql-join-using-duplicate-column-name-leak/
draft: false
kb_aliases:
- join 报错注列名
- using() 枚举列名
- Duplicate column name
- 自连接泄露列名
- 1060 列名报错
---

## 一句话结论

当 information_schema 不可用、又需要列名时，把目标表与自身做 JOIN 放进派生表：重名列会触发 1060 `Duplicate column name 'xxx'`，报错本身泄露一个列名；再用 `USING(已知列)` 把该列合并消除重复，报错就推进到下一个重名列，如此逐个枚举出全部列名。

## 原理

- 派生表/子查询的结果列名必须唯一。`SELECT * FROM users a JOIN users b` 两表列名全部重复，MySQL 在解析结果元数据时报第一个重复列名（ERROR 1060）。
- `JOIN ... USING(col)` 会把 col 声明为连接列，结果集中只保留一列，不再算重复；因此每确认一个列名，就把它加入 USING 列表，报错会"跳"到下一个尚未合并的重名列。
- 由于是自连接，连接条件由 USING 提供即可，数据行数多少不影响报错时机——错误发生在结果列名解析阶段，外层再套 `SELECT * FROM (...) c` 只是为了让派生表语法完整。
- 为什么有用：它不依赖 information_schema、不依赖列数，只依赖错误回显，是"知道表名、不知道列名"场景下最轻量的列名枚举方式；与"无列名注入"（不需要列名直接取数）互补。

## 触发条件

- 存在 SQL 注入点且数据库错误信息会回显到页面。
- 已知目标表名（或可先枚举出表名），但 information_schema/列名来源被过滤。
- 目标表至少有一个列可用于 USING 起始推进。

## 利用步骤

1. 构造自连接派生表：`SELECT * FROM (SELECT * FROM users a JOIN (SELECT * FROM users) b) c;`，报错得到第一个重复列名（如 id）。
2. 把已知列加入 USING：`... JOIN (SELECT * FROM users) b USING(id)) c;`，报错推进到下一个列名。
3. 重复步骤 2，直到语句不再报重复列名错误，此时已拿到全部列名。
4. 用得到的列名构造 UNION/报错/盲注 payload 继续取数。

## PoC

```sql
SELECT * FROM (SELECT * FROM users a JOIN (SELECT * FROM users) b) c;
-- ERROR 1060 (42S21): Duplicate column name 'id'
SELECT * FROM (SELECT * FROM users a JOIN (SELECT * FROM users) b USING(id)) c;
-- ERROR 1060: Duplicate column name 'username'（下一个列名）
SELECT * FROM (SELECT * FROM users a JOIN (SELECT * FROM users) b USING(id,username)) c;
-- 继续推进……
```

## 变体与关联

- 无报错回显时：以"是否仍报重复列名/页面是否异常"作为布尔 oracle，同样能判断某列是否存在。
- 与 `schema_auto_increment_columns` 取表名互补：先拿表名，再用本技巧拿列名，见 [[web-generic-sqli-schema-auto-increment-columns-information-bypass]]。
- 与"无列名注入"（不需要列名，按位置取数）互补，见 [[web-generic-sqli-mysql8-table-row-constructor-lexicographic-blind]]。

## 检测与防御

- 参数化查询；统一错误处理，不返回数据库报错文本。
- 数据库账号最小权限，业务查询避免 `SELECT *` 与自连接暴露元数据。
- 检测：请求中出现 `join (select * from`、`using(` 等特征串，或短时间内大量触发 1060 报错的请求。
