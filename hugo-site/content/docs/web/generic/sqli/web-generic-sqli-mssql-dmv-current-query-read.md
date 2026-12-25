---
id: web-generic-sqli-mssql-dmv-current-query-read
title: MSSQL 注入中读取当前执行 SQL：sys.dm_exec_requests 联查 dm_exec_sql_text 还原原查询
type: scenario
domain: web
path: web/generic/sqli
technique: mssql-dmv-current-query-read
tags:
- mssql
- sql-server
- sqli
- recon
- dmv
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V973
  verified_at: '2026-11-20T16:30:43+08:00'
  notes: 已对照原文与图08核对：sys.dm_exec_requests cross apply sys.dm_exec_sql_text(sql_handle) 的 UNION payload 与原文一致，回显了原查询全文；VIEW SERVER STATE 权限说明与原文相符。通用 recon 手法未设 affected_versions。未复现。
url: /docs/web/generic/sqli/web-generic-sqli-mssql-dmv-current-query-read/
draft: false
kb_aliases:
- dm_exec_sql_text 读当前查询
- sys.dm_exec_requests 注入
- MSSQL 还原注入语句
- 读取当前执行 SQL
---

## 一句话结论

在 MSSQL 注入中查询 `sys.dm_exec_requests` 并 `cross apply sys.dm_exec_sql_text(sql_handle)`，可取回当前会话正在执行的完整 SQL 文本，直接看到注入点所在语句、表名、过滤条件与其它参数，减少盲猜。

## 原理

- `sys.dm_exec_requests` 每个请求一行，`sql_handle` 指向批处理缓存中的 SQL 文本；`sys.dm_exec_sql_text(sql_handle)` 返回该批处理的 `text` 列。
- 有 VIEW SERVER STATE 权限时能看到实例上所有会话；没有该权限时只能看到当前会话——对注入者已足够，因为要还原的正是自己触发的那条语句。
- UNION 注入把 `text` 子查询放进回显列即可读出原始查询，不需要堆叠查询；读到的内容能揭示表名、列名、WHERE 条件、其它可控参数，帮助调整闭合方式与后续 payload。

## 触发条件

- 后端为 Microsoft SQL Server；
- 注入点具备 UNION 回显位或等价的结果回显通道；
- 当前账号可读这两个 DMV（至少能看到自身会话）；
- 应用回显查询结果。

## 利用步骤

1. 判断列数与回显位置。
2. 构造 UNION 查询，把 `(select text from sys.dm_exec_requests cross apply sys.dm_exec_sql_text(sql_handle))` 放进回显列。
3. 读取返回的原始 SQL，识别表名、过滤条件、参数拼接方式。
4. 按原语句结构修正后续注入（列名、闭合符、注释位置）。

## PoC

```http
GET /getItem?id=-1%20union%20select%20null,(select+text+from+sys.dm_exec_requests+cross+apply+sys.dm_exec_sql_text(sql_handle)),null,null HTTP/1.1
```

回显示例：

```sql
SELECT * FROM books where id=-1 union select null,(select text from sys.dm_exec_requests cross apply sys.dm_exec_sql_text(sql_handle)),null,null
```

## 变体与关联

- 变体：加 `where session_id=@@SPID` 只看当前会话；`sys.dm_exec_requests` 的 `query_plan`、`sys.dm_exec_cached_plans` 可进一步取执行计划。
- 关联：[[web-generic-sqli-mssql-error-stuff-quotename-batch-dump]] 等卡负责取业务数据，本卡用于注入前/中的语句还原与上下文确认。
- 边界：账号 DMV 权限被收紧、应用不回显查询结果时，改用报错或盲注通道。

## 检测与防御

- 检测：应用 SQL 中出现 `sys.dm_exec_requests`、`dm_exec_sql_text`；非 DBA 会话频繁访问 DMV。
- 防御：最小权限（收回 VIEW SERVER STATE）；审计 DMV 访问；参数化查询消除注入；WAF 拦截系统视图关键字。
