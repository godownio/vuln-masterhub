---
id: web-generic-sqli-mysql-polygon-error-1367-database-table-column-leak
title: information_schema 被过滤时的同表注入：polygon(列名) 触发 ERROR 1367 在报错里带出 库.表.列 名
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-polygon-error-1367-identifier-leak
tags:
- mysql
- sqli
- error-based
- polygon
- geometry
- information-schema-bypass
- table-name-leak
- same-table-injection
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1366
  verified_at: '2026-12-18T15:53:02+08:00'
  notes: '已对照原文全文核对（本篇 10 张图片为外链，下载失败，0 本地图，按正文核对）：polygon(id) 同表注入报错 ERROR 1367 (22007): Illegal non geometric ''test.test.id'' value found during parsing 与原文 SQL 示例一致，information_schema 被过滤前提、用列存在性报错（列不存在为 Unknown column，属 MySQL 行为补充）与原文一致；join using 重复列 1060 枚举列名部分在原文有同段示例未入本卡核心。dedup 复核：与 schema-auto-increment-columns、error-based-extraction、alternative-error-functions、join-using-duplicate-column-name-leak 等仅 related，非同链。无来源 URL/作者/CTF 名，domain=web 与 path=web/generic/sqli 首段一致；原文无受影响版本声明，未设 versions。'
url: /docs/web/generic/sqli/web-generic-sqli-mysql-polygon-error-1367-database-table-column-leak/
draft: false
kb_aliases:
- polygon 报错爆表名
- ERROR 1367 泄露库表列名
- Illegal non geometric 表名
- 同表注入 无 information_schema
- polygon(id) 报错
---

## 一句话结论

当注入点位于某张表的查询（同表注入）且 information_schema 被过滤、但页面回显数据库报错时，对已知存在的列调用 `polygon(列名)` 会触发 `ERROR 1367 (22007): Illegal non geometric '`db`.`table`.`col`' value found during parsing`，报错文本直接带出当前 库名.表名.列名，不查 information_schema 也能拿到表名；列名猜错时报 `Unknown column`，也可当作列存在性判断。

## 原理

- `polygon()` 是 MySQL 空间函数，参数必须是几何类型。把普通列（如 id）传进去时，MySQL 在解析/预处理阶段报 `ERROR 1367 Illegal non geometric ... value found during parsing`。
- 该错误消息会把出问题的列以完整限定名 `` `db`.`table`.`column` `` 形式写进报错文本——只要猜对一个存在的列名（如常见的 id），错误回显即同时泄露当前数据库名、表名和列名。
- 适用前提是「同表注入」：注入点所在查询本来就查目标表（如后台登录、列表查询），列名可直接引用；当 information_schema 被 WAF/黑名单过滤时，用它替代 information_schema 枚举表名。
- 若猜的列不存在，MySQL 返回 `Unknown column 'xxx' ...`，可据此逐个判断列是否存在——与 join using 重复列报错枚举列名（见关联）互补：先用 polygon 拿到表名，再用 join using 拿列名。

## 触发条件

- 存在 SQL 注入点（同表注入：注入点查询的就是目标表），且页面回显 MySQL 报错文本；
- information_schema 被关键词过滤或不可用；
- 能猜到一个存在的列名（如 id），或需要确认列名是否存在。

## 利用步骤

1. 先确认报错回显：`and 1=1` 正常、`and polygon(id)` 报错即说明可回显报错。
2. 提交 `and polygon(id)`（id 换成猜测列名）；报错文本出现 ``` `test`.`test`.`id` ``` 即拿到 库名/表名。
3. 用 `and polygon(<猜的列名>)` 是否报 `Unknown column` 判断列名是否存在（报 1367 说明列存在）。
4. 拿到表名后配合 join using 重复列报错枚举列名，再用 union/盲注继续取数。

## PoC

```sql
-- 页面回显报错时（id 为当前表存在的字段）
select * from test where name='1' and polygon(id);
-- ERROR 1367 (22007): Illegal non geometric '`test`.`test`.`id`' value found during parsing
-- → 库名 test、表名 test、列名 id
```

```text
# 经注入点（示意）
1' and polygon(id)--+
```

## 变体与关联

- 变体：列名不存在时返回 `Unknown column` 报错，可当列存在性 oracle 用。
- 关联：join using 重复列报错枚举列名（拿到表名后枚举列名）；union/盲注取数。
- 边界：注入点只能查别的表（非同表）、报错不回显、或 MySQL 吞掉/改写该错误时拿不到报错文本。

## 检测与防御

- 生产环境关闭详细数据库报错，统一错误页。
- 检测：请求参数中出现 `polygon(`、`multipoint(`、`geometrycollection(` 等几何函数特征。
- 参数化查询；数据库账号最小权限。
