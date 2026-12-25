---
id: web-generic-sqli-mysql-processlist-info-cross-session-plaintext-capture
title: MySQL 注入读 PROCESSLIST.INFO 跨会话截获他人 SQL 中的明文凭据（SQLSnoop：哈希前的瞬态信息泄露）
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-processlist-info-cross-session-plaintext-capture
tags:
- sqli
- mysql
- processlist
- information-schema
- union-injection
- cross-session
- plaintext-password
- transient-information
- credential-capture
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T18:49:27+08:00'
  notes: 已对照原文交付与实验截图（图17/18/26/27）核对：PROCESSLIST 运行时机制、PROCESS 权限过滤、10ms 窗口与 8 线程 90%–94% 实测、UNION/COLLATE/LIKE 要点与 PoC 均与原文一致；未在本机复跑。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-processlist-info-cross-session-plaintext-capture/
draft: false
kb_aliases:
- SQLSnoop
- PROCESSLIST.INFO 跨会话读取明文密码
- SQL 注入读其他会话正在执行的 SQL
- 瞬态信息泄露
- 哈希前明文截获
- information_schema.PROCESSLIST 明文密码
- SQL 函数参数明文泄露
---

## 一句话结论

当 Web 应用把明文凭据直接拼进 SQL、并在 SQL 函数里做哈希（如 `MD5('$password')`、`SHA2(...)`）且存在 SQL 注入时，「哈希前」的明文会随语句文本短暂进入运行时会话信息；攻击者用一条 `UNION SELECT ... FROM information_schema.PROCESSLIST WHERE ID != CONNECTION_ID()` 注入，即可跨会话读到其他连接正在执行的 SQL 原文（`INFO` 字段），直接拿走明文密码——不需要破解哈希。成立前提：注入账号能看见目标会话（跨账户需 `PROCESS` 权限），且轮询命中目标语句在 `INFO` 中驻留的瞬态窗口。

## 原理

- **PROCESSLIST 是运行时系统表，不是持久化业务表**：查询 `INFORMATION_SCHEMA.PROCESSLIST` 时，`fill_schema_processlist()`（`sql/sql_show.cc`）创建 `Fill_process_list` 回调，借助 `Global_THD_manager::do_for_all_thd_copy()` 遍历所有会话的 `THD`，逐一做安全上下文检查后把会话当前状态填成记录。`INFO` 列（第 7 个字段）先 `LOCK_thd_query` 加锁，再取该会话 `THD::query()` 返回的 `m_query_string` 常量引用，默认只展示 `PROCESS_LIST_INFO_WIDTH`（文中源码注释为 100）个字符。
- **SQL 文本的生命周期是瞬态的**：客户端发来 SQL 后，`alloc_query()` 把网络包里的语句复制到 `THD` 内存池并经 `THD::set_query()` 写入 `m_query_string`；语句进入 `stage_cleaning_up` 时 `THD::reset_query()` 清空该成员、`set_command(COM_SLEEP)`，连接空闲时 `COMMAND=Sleep`、`INFO=NULL`。所以 `INFO` 只在“解析→优化→执行→清理”的窗口内有内容，它既不是历史记录，也不会因连接仍在而保留。
- **为什么哈希挡不住明文**：持久层只存哈希值并不等于明文不外露——只要哈希是作为 SQL 表达式执行的（例如 `INSERT ... VALUES ('$user', MD5('$password'))`，或登录查询 `password_hash = MD5('$password')`），明文字符串就作为语句文本进入 `m_query_string`，从而在窗口内出现在 `PROCESSLIST.INFO` 里。攻击者截获的是语句文本原文，与数据库里存的是 MD5、SHA2 还是加盐哈希无关。
- **跨会话可见性取决于权限**：`fill_schema_processlist()` 用 `check_access(PROCESS_ACL)` 决定过滤集——有 `PROCESS` 权限时不按用户过滤、可遍历所有会话；没有时以查询发起者的 `priv_user` 与目标会话的 `user()` 比较，只保留同名账号会话。实验中未授权的独立监控账号看不到他人会话（`COUNT(*)=0`），授予 `PROCESS` 后可见；`performance_schema` 则需要 `SELECT` 权限。文中把 `PROCESS` 权限列为跨会话截获的硬前提。
- **攻击链**：应用层 SQL 注入（可 UNION 回显）→ `UNION SELECT` 读 `information_schema.PROCESSLIST.INFO` → 用 `LIKE` 过滤目标表语句（如 `INSERT INTO users%` + `%MD5(%`）→ 从命中的语句文本里正则取出明文密码。Web 应用常见的“多个 Web 用户共用同一个数据库业务账号”架构（文中实验即如此）意味着同一条注入路径同时能看到所有 Web 用户的会话。
- **为什么高频轮询能命中**：实测单条普通注册 INSERT 的 `INFO` 驻留窗口约 10ms 量级（远大于纯执行时间几毫秒），8 线程 HTTP 轮询平均约 2ms 一轮时，对 50 次注册的捕获率实测 90%–94%。
- **UNION 语法要点**：`INFO` 是 utf8mb4 文本，与注入点原查询其他列的排序规则不一致时 `UNION` 会报 `Illegal mix of collations`，需 `COLLATE utf8_general_ci`；列数要与原 `SELECT id, username, password_hash FROM ...` 对齐（`1, INFO, 'x'`）；`ID != CONNECTION_ID()` 排除自己这条连接；`INFO LIKE 'INSERT INTO level4_users%'` 不带前导 `%`，避免以 `SELECT` 开头的轮询语句自身匹配。

## 触发条件

- 目标为 MySQL（文中实验/源码分析版本为 5.7.26；其他版本需另行确认 PROCESSLIST 实现与 INFO 截断差异）。
- 应用存在结果可回显的 SQL 注入（UNION 注入，或能把子查询塞进表达式的位置）；不要求数据库写权限。
- 应用把明文凭据直接传给 SQL 函数做哈希（`MD5('$password')` 等），或 SQL 文本中本就含明文凭据（明文密码列、重置 token 等）。
- 注入所用数据库账号对目标会话可见：持有 `PROCESS` 权限（跨账户）；无该权限且与目标会话不同用户时会被过滤。
- 受害者会周期性触发带明文的语句（注册、登录、改密），且攻击者的轮询能与其执行窗口重叠。
- 登录/注册成功分支不会导致 CSRF token 频繁失效，或脚本能每轮重新取 token。

## 利用步骤

1. 找注入点并判断哈希位置：登录/注册 SQL 形如 `... WHERE username = '$u' AND password_hash = MD5('$p')`，即用户明文出现在 SQL 函数参数里；此时无需爆破哈希。
2. 确认可 UNION 回显：对齐原查询列数（`id, username, password_hash` 三列），第 2 列放 `INFO`，用 `COLLATE utf8_general_ci` 统一排序规则。
3. 构造跨会话读取注入（填在用户名或密码字段）：
   `' UNION SELECT 1, INFO COLLATE utf8_general_ci, 'x' COLLATE utf8_general_ci FROM information_schema.PROCESSLIST WHERE ID != CONNECTION_ID() AND INFO LIKE 'INSERT INTO level4_users%' AND INFO LIKE '%MD5(%' LIMIT 1 -- `
   - 3 列对齐；`ID != CONNECTION_ID()` 排除自身；
   - `LIKE` 锚定目标表的插入语句且以 `MD5(` 过滤出含明文的语句；
   - `-- ` 注释掉原 SQL 剩余部分。
4. 让页面把第 2 列回显出来（如登录成功分支把该列当用户名显示）；若该列类型为 `VARCHAR(32)` 造成截断，用 `CAST(INFO AS CHAR(n))` 或 `LEFT(INFO,n)` 控制显示长度。
5. 多线程高频轮询同一条注入（文中 8 线程、平均约 2ms 一轮），同时让受害者侧持续产生注册/登录流量。
6. 若命中的登录成功分支 `session_regenerate_id()` 并重置 CSRF，命中的这一轮之后本地 token 失效，需重新 GET 页面拿新 token 再继续，否则后续轮询 400。
7. 从命中的 `INFO` 文本中提取：正则 `VALUES \('([^']+)'` 取用户名，或直接匹配 `MD5\('([^']+)'\)` 拿明文密码；同一语句会被重复命中，按用户名去重后统计 50 次请求的捕获率。
8. 复核：确认抓到的语句确为受害者会话（`ID != CONNECTION_ID()` 已排除自己；必要时用不同账号/连接 ID 做对照实验）。

## PoC

```http
# 原语句：SELECT id, username, password_hash FROM level4_users
#           WHERE username = '$username' AND password_hash = MD5('$password') LIMIT 1
POST /index.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

csrf=<token>&action=login&username=' UNION SELECT 1, INFO COLLATE utf8_general_ci, 'x' COLLATE utf8_general_ci FROM information_schema.PROCESSLIST WHERE ID != CONNECTION_ID() AND INFO LIKE 'INSERT INTO level4_users%' AND INFO LIKE '%MD5(%' LIMIT 1 -- &password=x
```

命中时第 2 列会回显他人正在执行的语句原文，例如：

```text
INSERT INTO level4_users (username, password_hash) VALUES ('snoop_victim_1798060784_012', MD5('SuperSecret123!')) ...
```

同时让受害者侧并发注册（固定密码 `SuperSecret123!`、每次不同用户名），8 线程轮询 50 次注册：文中实测 attempts 937–1621 次、去重后捕获 45–47 个用户名，捕获率 90%–94%。未在本机复跑。

## 变体与关联

- [[web-generic-sqli-mysql-benchmark-single-statement-processlist-poll-loop]]：同一截获目标的单语句变体——用 `BENCHMARK` + 用户变量 `@snoop` 在一条注入 SQL 内循环轮询，一次请求覆盖窗口，不依赖 PHP 并发。
- [[web-generic-sqli-mysql-clause-position-injection-matrix]]：同用 `PROCESSLIST.INFO`，但目的是还原“自己当前语句”辅助盲注，不跨会话、不窃取明文，链路不同。
- [[web-generic-sqli-mysql8-caching-sha2-authentication-string-hashcat]]：对持久化在 `mysql.user` 的哈希做离线爆破；本卡走运行时明文，无需破哈希。
- [[web-generic-sqli-mssql-dmv-current-query-read]]：MSSQL 侧同属“运行时监控视图暴露当前 SQL 文本”的思路（`sys.dm_exec_requests` + `dm_exec_sql_text`），但用于还原自己注入语句的完整文本，不跨会话、不截获明文；原论文另称在 SQL Server、Oracle、PostgreSQL 上也做过 PoC，具体视图与语法需另行确认。
- 变体：命中语句不限于 `INSERT ... MD5(`，任何在 SQL 文本中出现明文的语句都可（`UPDATE ... SET token='...'`、`PASSWORD('...')`、`SHA2('...',256)`）；`LIKE` 条件可按目标语句前缀调整，如 `INFO LIKE '%'password_hash = MD5(%'`。
- 无回显时可把 `INFO` 塞进报错/时间盲注外带（如 `extractvalue(1,concat(0x7e,INFO))` 或布尔时间比较），但要注意截断长度与逐字取出成本。
- 边界：明文在 SQL 窗口内是瞬态的（空闲即 `NULL`），必须有并发轮询；若应用在 PHP 等应用层先算完哈希再以参数绑定传入 SQL，语句里只有哈希，本手法无效；若注入账号无 `PROCESS` 且与目标会话不同用户，跨会话可见性被过滤（实验 `COUNT(*)=0`）；源码中无 `PROCESS` 时仅按用户名相等过滤，同名账号会话在源码层面仍可能可见，但未在独立实验中验证，按原实验结论以 `PROCESS` 权限为前提；`INFO` 有长度截断（所引 5.7 源码默认 100），长语句需靠 `LIKE` 定位前缀或在循环中多次拼接。

## 检测与防御

- **根治注入**：全部使用参数化查询/预编译语句，禁止把用户输入拼进 SQL。
- **不在 SQL 里哈希**：在应用层用 bcrypt/argon2 等算法对密码做哈希后参数化写入；登录查询只按用户名取行，由应用层校验哈希；明文凭据不要出现在 SQL 文本中。
- **最小权限**：Web 业务数据库账号不授予 `PROCESS` 权限，也不授予 `performance_schema` 的 `SELECT`；按应用/业务拆分独立低权限账号（多租户用户不共用同一数据库账号可缩小可见范围）。
- **数据库侧检测**：审计/慢日志中对 `information_schema.PROCESSLIST`、`performance_schema` 的查询、含 `UNION`、`CONNECTION_ID()` 的异常 SQL；非 DBA 来源的连接访问 PROCESSLIST。
- **Web 侧检测**：同一来源对登录/注册接口的高频请求（毫秒级轮询）；参数中带 `UNION`、`PROCESSLIST`、`COLLATE`、`CONNECTION_ID` 等关键词；响应中出现异常 SQL 文本。
- **加固**：对高权限账号启用审计；WAF 关键词拦截只能辅助，绕开方式多，核心仍是参数化与最小权限。
