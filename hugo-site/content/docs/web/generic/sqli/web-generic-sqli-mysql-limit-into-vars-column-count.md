---
id: web-generic-sqli-mysql-limit-into-vars-column-count
title: 注入点在 LIMIT 之后时用 INTO @,@ 测字段数：变量个数与结果列数不符报 1222，逐步加 @ 即可数出列数
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-limit-into-user-vars-column-count-oracle
tags:
- sqli
- mysql
- column-count
- union
- error-oracle
- limit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1223
  verified_at: '2026-12-14T06:23:54+08:00'
  notes: 已对照原文LIMIT后字段数判断章节与图片11核对；limit后into @,@成功与into @报1222的列数探测与原文一致
url: /docs/web/generic/sqli/web-generic-sqli-mysql-limit-into-vars-column-count/
draft: false
kb_aliases:
- limit 后判断字段数
- into @,@
- 1222 判断列数
- into var_list 列数探测
- LIMIT 注入点定列
---

## 一句话结论

当注入点位于 LIMIT 子句之后、无法再用 ORDER BY/GROUP BY 数字段时，在语句末尾追加 `INTO @,@,...`：MySQL 要求用户变量个数与 SELECT 结果列数严格一致，不一致即报 ERROR 1222；逐步增加 `@` 的个数，直到语句不再报错，成功时的变量个数就是字段数。

## 原理

- `SELECT ... INTO var_list` 把结果行的各列赋给一组用户变量，赋值要求"列数 == 变量数"，否则报 `ERROR 1222 (21000): The used SELECT statements have a different number of columns`。
- 该检查发生在语句执行层，与 LIMIT 位置无关：即使注入点只能出现在 `LIMIT 1,1` 之后，也可以在尾部接上 INTO 子句。
- 因此"报 1222 / 不报错"构成一个天然的列数 oracle：`into @` 对两列报错、`into @,@` 对两列成功，二分或线性递增即可得到列数。
- 为什么有用：常规的 `ORDER BY n` 数列表依赖注入点能落在 WHERE/ORDER 区域；LIMIT 之后的注入点没有排序位置可用，而 UNION 注入又必须先知道列数，INTO 变量检查正好补上这个空缺。

## 触发条件

- 存在 SQL 注入点且其位置在 LIMIT 子句之后（如 `... WHERE username LIKE 'a%' LIMIT 1,1 <注入点>`），或 ORDER BY/GROUP BY 被过滤。
- 页面能区分 SQL 报错与正常返回（错误回显，或成功/失败两种响应可观测）。
- MySQL 环境下（MariaDB 行为一致）。

## 利用步骤

1. 构造 `SELECT ... LIMIT 1,1 INTO @;`，若结果不是 1 列则报 ERROR 1222。
2. 每次多加一个 `@`（`INTO @,@`、`INTO @,@,@`…），直到语句成功执行。
3. 成功时的变量个数即字段数 n。
4. 以 n 为列数构造 UNION 注入继续取数；若报错被屏蔽，可用页面正常/异常作为布尔 oracle 完成同样探测。

## PoC

```sql
-- 表 users 有 2 列
SELECT * FROM users WHERE username LIKE 'a%' LIMIT 1,1 INTO @,@;   -- OK
SELECT * FROM users WHERE username LIKE 'a%' LIMIT 1,1 INTO @;     -- ERROR 1222
```

注入形态：`?id=1' LIMIT 1,1 INTO @,@-- -`

## 变体与关联

- 变量可任意命名（`INTO @a,@b`），不影响检查。
- 无报错回显时：错误页与正常页的差异即 1bit oracle，与布尔盲注同一思路。
- 数出列数后可衔接 UNION 注入，见 [[web-generic-sqli-union-seven-step-extraction]]。

## 检测与防御

- 参数化查询，LIMIT 参数强制整型转换，杜绝把用户输入拼进语句。
- 统一错误处理，不向客户端返回数据库报错。
- 检测：请求中出现 `into @`、`@,@` 等特征串，或 LIMIT 后跟随非数字内容。
