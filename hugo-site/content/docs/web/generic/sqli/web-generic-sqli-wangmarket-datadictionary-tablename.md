---
id: web-generic-sqli-wangmarket-datadictionary-tablename
title: wangmarket 后台 SQL 注入：/plugin/dataDictionary/tableView.do 的 tableName 绕过自研 filter 字典，直接拼进 INFORMATION_SCHEMA 查询
type: scenario
domain: web
path: web/generic/sqli
technique: wangmarket-datadictionary-tablename-sqli
tags:
- java
- wangmarket
- cms
- sqli
- admin
- jdbc
- mysql
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1088
  verified_at: '2026-12-12T21:07:09+08:00'
  notes: 已对照原文与31图核对：自研 filter()/INJECT_KEYWORD 仅在 setSearchColumn append 路径生效已由代码图证实；tableView.do 源码（haveSuperAdminAuth、tableName 直接拼 INFORMATION_SCHEMA.COLUMNS 查询、findMapBySqlQuery）与 sqlmap time-based blind + UNION 7 列输出一致；原文 v4.10。
url: /docs/web/generic/sqli/web-generic-sqli-wangmarket-datadictionary-tablename/
draft: false
kb_aliases:
- wangmarket tableView.do 注入
- 网市场 表字典 SQL注入
- dataDictionary tablename
- 自研 filter 未覆盖参数注入
---

## 一句话结论

wangmarket（网市场云建站系统）后台的 `/plugin/dataDictionary/tableView.do` 用 `@RequestParam tableName` 拼接 `SELECT ... FROM INFORMATION_SCHEMA.COLUMNS WHERE table_schema='<db>' AND table_name = '<tableName>'`，再交给原生 JDBC 的 `findMapBySqlQuery` 执行；该系统自研的 SQL 过滤 `filter()` 只在 `Sql.setSearchColumn` 等查询构造器路径里生效、并非全局，本参数完全绕开过滤，字符串上下文可直接注入——超级管理员会话下 sqlmap 可确认为时间盲注并 UNION 取数。

## 原理

- **自研过滤的盲区**：系统在 `Sql` 类里用 `INJECT_KEYWORD` 字典（`<`、`>`、`=`、`.`、`like`、`and`、`exec`、`xp_cmdshell` 等）+ `filter()` 做替换式过滤，并在 `setSearchColumn` 中通过 `while` 取参数值、`append` 拼接 where 条件时调用；也就是说只有走这套查询构造器的参数被过滤。
- **漏网 sink**：`tableView.do` 的控制器直接 `String sql = "SELECT COLUMN_NAME, ... FROM INFORMATION_SCHEMA.COLUMNS WHERE table_schema='"+databaseName+"' AND table_name = '"+tableName+"'"`，随后 `sqlService.findMapBySqlQuery(sql)` 用原生 JDBC 执行，没有任何 `filter()`/预编译。
- **注入上下文**：`tableName` 位于单引号字符串内（`table_name = '...'`），可用 `'` 闭合 + 注释/布尔/时间/UNION；原文 sqlmap 命中时间盲注 `tableName=123' AND (SELECT 2182 FROM (SELECT(SLEEP(5)))ALfT) AND 'tjwY'='tjwY`，并探测出 UNION 7 列。
- **权限**：控制器先判断 `haveSuperAdminAuth()`，非超级管理员直接 "无权使用！"；因此需要后台超级管理员会话（原文以 admin 登录）。
- **审计方法论**：自研过滤函数不是框架全局机制时，应按 sink（`executeQuery`/`findMapBySqlQuery`/`append`）反向枚举所有拼接点，找未接入过滤的参数；模糊搜索/表格字典这类"管理型查询"最常漏网。

## 触发条件

- 目标为 wangmarket（原文 v4.10）且启用了 dataDictionary 插件功能。
- 攻击者持有超级管理员会话（默认或已获取的后台账号）。
- 数据库为 MySQL，`INFORMATION_SCHEMA` 可读（默认可用）。
- 未部署能拦截 `SLEEP`/`UNION`/注释的 WAF。

## 利用步骤

1. 以超级管理员登录后台，确认 `/plugin/dataDictionary/tableView.do?tableName=xxx` 可访问并回显表结构。
2. 用单引号闭合探测：`tableName=123'` 观察 SQL 报错/异常。
3. 时间盲注验证：`tableName=123' AND (SELECT 2182 FROM (SELECT(SLEEP(5)))ALfT) AND 'tjwY'='tjwY`，响应延迟 5 秒。
4. 用 sqlmap 保存请求（`-r`）自动化：原文确认 `MySQL >= 5.0.12`、时间盲注与 UNION（7 列）均可用。
5. 枚举 `sea_*`/业务库表与管理员凭据等敏感数据；数据库权限高时可继续尝试文件写入。

## PoC

```http
GET /plugin/dataDictionary/tableView.do?tableName=123%27%20AND%20(SELECT%202182%20FROM%20(SELECT(SLEEP(5)))ALfT)%20AND%20%27tjwY%27=%27tjwY HTTP/1.1
Host: target
Cookie: <超级管理员会话>
```

```bash
sqlmap -r request.txt -p tableName --batch --dbs
# 原文同参数下 sqlmap 判定 MySQL >= 5.0.12，time-based blind 与 7 列 UNION 均可
```

## 变体与关联

- 变体：同一信息模式查询还可注入 `table_schema='db'` 处的库名（若可影响）；UNION 可回显表结构外数据（需匹配 7 列）。
- 关联：注入基础与堆叠语句见 [[web-generic-sqli-stacked-query-statement-chaining]]；同系统其它漏洞见 [[web-generic-xss-wangmarket-role-description-template-stored]]、[[web-generic-csrf-wangmarket-agency-create-password-change]]。
- 边界：需要超级管理员权限，普通站点用户/代理不可达；若后续版本把该参数改为预编译或接入 filter 则失效。

## 检测与防御

- 修复：`tableName` 用 `PreparedStatement` 绑定或对表名做白名单（`[A-Za-z0-9_]+`）校验；`findMapBySqlQuery` 等原生 JDBC 接口禁止外部参数直拼。
- 检测：`/plugin/dataDictionary/tableView.do` 请求的 `tableName` 含单引号、括号、`SLEEP`、`UNION`、注释符；慢查询日志中的 INFORMATION_SCHEMA 查询超时。
- 加固：把自研 `filter()` 改造成全局参数化层或统一在 DAO 层预编译；后台仅限可信网络并强口令。
