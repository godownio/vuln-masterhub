---
id: code-analysis-dynamic-tracing-db-general-log-grep-error-sqli-discovery
title: 动态代码审计的 SQL 观测：开 MySQL general_log / PostgreSQL log_statement='all'，Burp 发 SQLi 畸形数据后 tail -f 日志 | grep ERROR，用 syntax error 快速定位注入点
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: db-general-log-grep-error-sqli-discovery
tags:
- code-analysis
- dynamic-analysis
- tracing
- database
- mysql
- postgresql
- general-log
- sqli
- audit
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:40:46+08:00'
  notes: 已对照原文核对：MySQL general_log/PostgreSQL log_statement='all' 配置项与原文一致；tail -f /var/log/postgresql/postgresql-9.5-main.log | grep ERROR 及 syntax error/unterminated quoted string 等 ERROR 行取自 img 02；Burp 投放 SQLi 畸形数据（img 01）与原文一致；未复现
url: /docs/code-analysis/dynamic/tracing/code-analysis-dynamic-tracing-db-general-log-grep-error-sqli-discovery/
draft: false
kb_aliases:
- MySQL general_log 开日志
- PostgreSQL log_statement=all
- tail | grep ERROR 找注入点
- 数据库 general log 动态审计
- syntax error 定位 SQL 注入
- Burp 畸形数据打 SQL 注入
---

## 一句话结论

动态审计时临时打开数据库全量日志（MySQL：`set global general_log_file=''; set global general_log=on;`；PostgreSQL：在 postgresql.conf 配 `log_directory='pg_log'`、`log_filename='postgresql-%Y-%m-%d_%H%M%S.log'`、`log_statement='all'`），用 Burp 向 web api 发含 SQL 注入的畸形数据，再 `tail -f <数据库日志> | grep ERROR` 找语法错误行（`syntax error at or near "..."`、`unterminated quoted string` 等），哪条 payload 在日志里报错就说明它进了 SQL 拼接 → 很快定位 SQL 注入点。

## 原理

- **general log**：记录所有数据库操作（含完整 SQL 语句）；原文称会耗数据库 5%–10% 性能，平时不开，做 SQL 审计/代码审计时临时打开。
- **MySQL 开法**：`set global general_log_file=''; set global general_log=on;`（改日志文件位置并启用）。
- **PostgreSQL 开法**：编辑 postgresql.conf，配 `log_directory='pg_log'`、`log_filename='postgresql-%Y-%m-%d_%H%M%S.log'`、`log_statement='all'` 后生效，日志写到 /var/log/postgresql/…。
- **为什么 grep ERROR 有效**：注入 payload 带引号/括号/关键字，拼进原 SQL 后数据库解析失败会记 `ERROR: syntax error at or near ...`（img 02 里可见 `syntax error at or near "a"`、`syntax error at or near "or" at character 2`、`unterminated quoted string at or near "'"`、`unterminated hexadecimal string literal at or near "x' AND userid..."` 等）。这些错误行把出错的 payload 与 SQL 上下文一并暴露，等价于看到「输入 → SQL」的拼接点。
- **配合 Burp 发数据（img 01）**：Intruder 里放 SQLi 载荷（`'`、`a' or 1=1--`、`"a"" or 1=1--"`、`or a = a`、`a' or 'a' = 'a`、`1 or 1=1`、`a' waitfor delay '0:0:10'--`、`declare @q nvarchar(200)...` 等），响应为 500 的那批就是疑似出错请求。

## 触发条件

- 能改 MySQL global 变量（SUPER 权限）或改 PostgreSQL 配置并重载，且能读数据库日志；
- 目标应用把用户输入拼进 SQL（未参数化）；
- 审计者同时有 Burp 等可批量发请求的工具与日志查看权限。

## 利用步骤

1. 打开数据库全量日志：MySQL `set global general_log_file=''; set global general_log=on;`；PostgreSQL 按上文改 postgresql.conf 三项。
2. 用 Burp Intruder 向 web api 的疑似输入点发 SQLi 畸形数据（img 01 的 payload 列表）。
3. `tail -f /var/log/postgresql/postgresql-9.5-main.log | grep ERROR`（MySQL 看 general_log 文件/grep ERROR）。
4. 对报 `syntax error at or near ...` 的 payload 回看请求与参数，确认注入点与数据库类型。
5. 再按报错特征切换到联合/布尔/时间盲注验证（如 `waitfor delay` 有延迟即时间盲注成立）。

## PoC

无 PoC（原文为命令与日志截图）。原文命令：

```sql
-- MySQL
set global general_log_file='';
set global general_log=on;
```

```ini
# PostgreSQL: postgresql.conf
log_directory = 'pg_log'
log_filename = 'postgresql-%Y-%m-%d_%H%M%S.log'
log_statement = 'all'
```

```bash
tail -f /var/log/postgresql/postgresql-9.5-main.log | grep ERROR
```

```text
（img 02 节选）
ERROR:  syntax error at or near "a" at character 1
ERROR:  unterminated quoted string at or near "'" ...
ERROR:  syntax error at or near "or" at character 2
ERROR:  unterminated hexadecimal string literal at or near "x' AND userid..."
```

## 变体与关联

- 同文其他动态审计观测手段：[[code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log]]、[[code-analysis-dynamic-tracing-auditd-path-rule-file-op-audit]]、[[code-analysis-vuln-discovery-http-blind-dns-probe-ssrf-xxe-cmdi]]、[[code-analysis-vuln-discovery-burp-intruder-fuzz-multi-log-aggregation-audit]]。
- 库内 general log 相关卡：[[defense-forensics-mysql-general-log-bruteforce-source-success-time]]（取证：用 general log 看爆破来源与成功时间）、[[pentest-initial-access-mysql-3306-weak-password-general-log-webshell]]（general log 写 webshell，另一种用法）。
- 变体：开启 slow log 观察慢查询；用数据库代理/中间件（如 MySQL general_log 表、pg_stat_statements）做 SQL 侧观测；无 DB 日志权限时靠 Web 报错日志/页面回显做同样判定。

## 检测与防御

- 防御：生产默认关闭 general_log 且限制 SUPER；PostgreSQL 不随意设 log_statement='all'（或保留但不外泄日志）；代码层用参数化查询消除拼接。
- 检测：general_log / log_statement 被打开的配置变更；日志中短时间大量 syntax error；same 来源 IP 批量 SQLi 特征请求。
- 备注：general log 含全部 SQL 与参数，本身是敏感数据，审计完要及时关闭并清理。
