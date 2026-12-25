---
id: defense-detection-tedious-bulkload-sqli-xevents-allowlist-detect-mitigate
title: tedious BulkLoad 列名/表名注入的检测与缓解：导入接口关键字（WAITFOR/CREATE TABLE/SELECT INTO）、Insert bulk cannot be used in a multi-statement batch. 报错、整秒级延迟与 sys.sql_logins 访问；Extended Events 抓 SQL 文本 + 标识符 allowlist/固定表名/最小权限
type: scenario
domain: defense
path: defense/detection
technique: tedious-bulkload-sqli-xevents-allowlist-detect-mitigate
tags:
- defense
- detection
- sqli
- tedious
- mssql
- tsql
- extended-events
- allowlist
- least-privilege
- audit
- cve-2026-150443
cve:
- CVE-2026-150443
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
affected_versions: tedious 1.3.0 至 20.4.1（CVE-2026-150443 列名路径；20.4.2 列名已转义，表名仍由 this.table 拼接）
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:38:21+08:00'
  notes: 已对照原文与图 05/07/09/12/23 核对：CVE-2026-150443、tedious 1.3.0–20.4.1 与 20.4.2 修复提交、列名 ] 未转义/]] 转义、表名 this.table 拼接、getTableCreationSql 与 INSERT BULK 多语句批差异、Extended Events 与 allowlist 缓解均一致；表名路径 cve 留空符合原文。
url: /docs/defense/detection/defense-detection-tedious-bulkload-sqli-xevents-allowlist-detect-mitigate/
draft: false
kb_aliases:
- tedious BulkLoad 注入检测
- tedious SQL 注入 检测
- SQL Server Extended Events WAITFOR 检测
- sql_statement_completed 注入监测
- sys.sql_logins 访问检测
- Insert bulk cannot be used in a multi-statement batch
- T-SQL 标识符 allowlist
- 导入任务 表名 allowlist
- import_sqli_watch
- DATABASE_OBJECT_CHANGE_GROUP 审计
---

## 一句话结论

检测 tedious BulkLoad 列名/表名 SQL 注入（CVE-2026-150443）可用四类信号：导入接口的列名/表名出现 `WAITFOR`、`CREATE TABLE`、`SELECT ... INTO` 等不该出现在标识符里的关键字；`Insert bulk cannot be used in a multi-statement batch.` 突发报错（列名注入走 execBulkLoad 被拒的特征）；导入请求响应整秒级延迟（WAITFOR 盲测）；SQL Server 侧对 `sys.sql_logins` 的查询（尤其 `SELECT ... INTO`）。SQL Server 用 Extended Events 会话 `[import_sqli_watch]` 抓 `sql_statement_completed` 中 `sql_text LIKE N'%WAITFOR%' OR sql_text LIKE N'%sys.sql_logins%'`；缓解以应用层标识符 allowlist（`^[A-Za-z_][A-Za-z0-9_]{0,127}$`）、固定表名 + 字段映射、导入账号最小权限（不给 sysadmin/CONTROL SERVER/不读 sys.sql_logins）为主，WAF 帮助有限；升级 tedious 20.4.2 堵住列名，但表名 `this.table` 仍要应用层治理。

## 原理

- **为什么这些信号成立**：CVE-2026-150443 的 payload 要把 `;` 后接第二条 T-SQL 塞进列名（`x] nvarchar(100) NULL); WAITFOR DELAY ...; CREATE TABLE ...[z`）或表名（`dbo.imported(x int); ...; CREATE TABLE dbo.pwned_table_wait`），所以生成的 CREATE TABLE 会带分号、`WAITFOR`、`CREATE TABLE`、`SELECT ... INTO` 等关键字；正常 CSV 表头/JSON columns 只有字母数字下划线。
- **execBulkLoad 报错特征**：同一列名 payload 走 `execBulkLoad()`/`getBulkInsertSql()` 时 SQL Server 报 `Insert bulk cannot be used in a multi-statement batch.`（`INSERT BULK` 要求单独批），即使被拒，也说明有人在试列名注入，应告警。
- **时间延迟信号**：`WAITFOR DELAY '00:00:03'` 盲测让 20.4.1 与 20.4.2 表名路径的请求耗时约 3.01 秒（正常约 0.008 秒），整秒级延迟与 WAITFOR 的秒数对齐。
- **数据读取信号**：`SELECT name, password_hash INTO dbo.pwned_leak FROM sys.sql_logins` 读 SQL 登录哈希写进新表；正常导入服务不会查 `sys.sql_logins`。原文实验账号是 SA，普通账号受影响范围由可访问的库/表/视图决定。
- **应用日志缺口**：很多事故里应用只记「导入失败」，缺少失败的列名与表名，事后无法判断是解析错误还是注入尝试。
- **WAF 为什么弱**：payload 不是 `' OR 1=1`，而是 `]` + 类型声明 + 分号的合法列名数组 / 合法 DDL 片段；通用 SQL 注入规则难命中；标识符不能用参数化占位符替代，只能 allowlist/固定映射。
- **两层分离**：升级 20.4.2 只修列名（quoteIdentifier `]]`）；表名按原样拼接（文档「The table name is used as-is」），需应用层固定表名与校验。

## 触发条件

- 防守方排查/审计部署了 tedious BulkLoad 的 Node.js 导入、同步、报表或低代码服务；或 SQL Server 出现可疑建表/系统登录表查询/整秒延迟。
- 可读应用与导入请求日志、可查 SQL Server（Extended Events / Audit / sys.tables）、可改应用代码或数据库权限。
- 受影响目标：tedious 1.3.0–20.4.1 的列名路径与（含 20.4.2 的）表名路径。

## 利用步骤

1. **代码清点**：搜 `getTableCreationSql`、`newBulkLoad`、`addColumn`、`options.order`；确认列名/表名是否来自请求、文件头、消息字段；是否调用 `getTableCreationSql()`（CREATE TABLE 普通批可执行多语句）。
2. **应用层加固（根因）**：列名与表名都按不可信输入；allowlist 校验：
   ```javascript
   const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
   if (!IDENT.test(table) || !IDENT.test(column)) {
     throw new Error('invalid identifier');
   }
   ```
   表名固定，列名先映射到内部字段名再把内部名交给 `addColumn()`；不把原始 CSV 表头直接传给驱动；`ORDER` 键只用固定排序列。升级 tedious 20.4.2 后仍要检查 `newBulkLoad()` 第一参数与 `options.order` 键。
3. **应用侧检测信号**：导入接口的列名/表名出现 `WAITFOR`、`CREATE TABLE`、`SELECT ... INTO`；出现 `Insert bulk cannot be used in a multi-statement batch.`；请求耗时整秒级增加；应用日志记录原始列名、表名、请求 ID、数据库账号、受影响行数（不要只写「导入失败」）。
4. **SQL Server 侧 Extended Events**：抓 `WAITFOR` 与 `sys.sql_logins` 语句：
   ```sql
   CREATE EVENT SESSION [import_sqli_watch] ON SERVER
   ADD EVENT sqlserver.sql_statement_completed
   (
     ACTION (sqlserver.sql_text, sqlserver.database_name)
     WHERE sql_text LIKE N'%WAITFOR%'
        OR sql_text LIKE N'%sys.sql_logins%'
   )
   ADD TARGET package0.ring_buffer;
   ALTER EVENT SESSION [import_sqli_watch] ON SERVER STATE = START;
   ```
5. **权限与审计**：导入账号只给目标库 CREATE TABLE + INSERT，不给 sysadmin/CONTROL SERVER，不让应用账号读 sys.sql_logins；跨库写入用单独账号/连接串，不把高权限连接复用给所有导入任务；SQL Server Audit 开 `DATABASE_OBJECT_CHANGE_GROUP` 留建表/删表/改权限记录；把 `sys.sql_logins` 访问与 `WAITFOR` 当高优先级事件。
6. **防御分层**：请求层 allowlist → 应用层固定表名 + 字段映射 → 驱动层 tedious 20.4.2 → 数据库层最小权限 + 审计。WAF 不可作为主防线。

## PoC

Extended Events 会话（原文防御节）：

```sql
CREATE EVENT SESSION [import_sqli_watch] ON SERVER
ADD EVENT sqlserver.sql_statement_completed
(
  ACTION (sqlserver.sql_text, sqlserver.database_name)
  WHERE sql_text LIKE N'%WAITFOR%'
     OR sql_text LIKE N'%sys.sql_logins%'
)
ADD TARGET package0.ring_buffer;
ALTER EVENT SESSION [import_sqli_watch] ON SERVER STATE = START;
```

预期信号样例（原文实测事件）：

```
HTTP 200  TIME=3.010459   -- 20.4.1 列名 WAITFOR 盲测
HTTP 200  TIME=3.008777   -- 20.4.2 表名 WAITFOR 盲测
bulkError: "Insert bulk cannot be used in a multi-statement batch."   -- execBulkLoad 列名 payload
SQL: CREATE TABLE dbo.imported([id] int NOT NULL,[x] nvarchar(100) NULL); WAITFOR DELAY '00:00:03'; ...
SQL: ... SELECT name, password_hash INTO dbo.pwned_leak FROM sys.sql_logins; ...
```

标识符 allowlist 示意（原文）：

```javascript
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
if (!IDENT.test(table) || !IDENT.test(column)) {
  throw new Error('invalid identifier');
}
```

## 变体与关联

- 攻击链路见 [[web-nodejs-tedious-bulkload-addcolumn-bracket-identifier-escape-sqli]]（列名 `]` 未转义，CVE-2026-150443，20.4.2 修复）与 [[web-nodejs-tedious-bulkload-table-name-this-table-concat-sqli]]（表名 `this.table` 拼接，20.4.2 仍未修）。
- 同型检测思路可迁移到其他把用户可控列名/表名交给驱动拼接的 ORM/导入库（MySQL 反引号、标准双引号标识符）：同样看关键字、异常延迟与系统表访问，同样以 allowlist + 最小权限做根因缓解。
- 边界：Extended Events 谓词是按文本匹配，攻击者可用 `WAITF%` 拆分/注释/大小写等规避（原文未展开）；因此 XEvents 是补充信号，主防线仍是 allowlist 与最小权限。原文 SQL 直接可跑（SQL Server 2022 实验环境），未在本地复跑。

## 检测与防御

- **应用代码**：grep `getTableCreationSql`/`newBulkLoad`/`addColumn`；列名、表名、`options.order` 键一律不可信；allowlist 正则；固定表名 + 内部字段映射；不直接传原始 CSV 表头。
- **驱动升级**：tedious ≥ 20.4.2 修列名 `]]` 转义；升级后表名仍按原样拼接，必须应用层治理。
- **数据库权限**：导入账号只给目标库 CREATE TABLE + INSERT，不给 sysadmin/CONTROL SERVER、不读 sys.sql_logins；按任务拆账号。
- **检测信号**：导入接口关键字（WAITFOR / CREATE TABLE / SELECT INTO）、`Insert bulk cannot be used in a multi-statement batch.` 报错、整秒级响应延迟、sys.sql_logins 访问（Extended Events 会话 `[import_sqli_watch]`）。
- **审计留痕**：SQL Server Audit `DATABASE_OBJECT_CHANGE_GROUP`；应用日志记录请求 ID、表名、列名数组、数据库账号、受影响行数，便于把 HTTP 请求与 SQL 语句对上。
- **WAF 边界**：通用 SQL 注入规则对「合法列名数组/合法 DDL 片段」帮助有限，不作为主防线。
