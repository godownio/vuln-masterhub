---
id: defense-hardening-sql-gateway-ast-whitelist-deparse-output-reparse-guard
title: SQL 网关的 AST 白名单不能替代输出校验：deparse 结果重解析 guard、扩展协议绑定参数、只读最小权限账号、嵌套依赖版本扫描与命令序列告警
type: scenario
domain: defense
path: defense/hardening
technique: sql-gateway-deparse-output-reparse-hardening
tags:
- hardening
- sqli
- postgresql
- sql-gateway
- ast-whitelist
- reparse-guard
- dependency-scanning
- least-privilege
- logging
- nodejs
cve:
- CVE-2026-155170
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1547
  verified_at: '2026-12-25T18:58:43+08:00'
  notes: 已对照原文修复章节与截图（图11 patch_audit 0/0/0、图12 dependency_check alerts=3）核对：四层防线（升 pgsql-deparser>=18.5.11 / plpgsql-deparser>=18.3.16、输出重解析 guard/归一化 AST、扩展查询绑定参数、只读最小权限+日志命令序列告警）、18.5.10 不是安全版本的版本陷阱、嵌套依赖扫描、PL/pgSQL 18.3.16 同批修复、修复后验证数据（7 fixture、5 注入、588 组、13 组矩阵、guard 422/200）均与原文一致。
url: /docs/defense/hardening/defense-hardening-sql-gateway-ast-whitelist-deparse-output-reparse-guard/
draft: false
kb_aliases:
- SQL 网关加固
- deparse 输出重解析 guard
- AST 归一化比对
- package-lock 嵌套依赖扫描
- 18.5.10 不是安全版本
- PL/pgSQL deparser 升级
- 命令序列告警
- SQL gateway hardening
---

## 一句话结论

针对 CVE-2026-155170 这类「AST 白名单通过、deparse 文本执行」的 SQL 注入，防线要四层叠加：① 依赖升到 `pgsql-deparser >= 18.5.11`（不是公告所写的 18.5.10）与 `plpgsql-deparser >= 18.3.16`，并用锁文件遍历查出 `pgsql-parser@18.4.10` 带入的 18.5.10 与二级 `node_modules` 里的 18.5.9；② 网关输出侧对 `deparseSync(ast)` 结果再 `parseSync`，要求 `stmts.length === 1`（更严格用归一化 AST 比对），旧版本的 LISTEN/JOIN 载荷会在连库前 422；③ 用扩展查询协议/绑定参数替代把 deparse 文本当 simple query 字符串执行；④ 独立只读数据库账号 + 最小权限 + 记录输入/输出 SQL、语句数、顶层节点、重解析错误、命令序列，并对 `LISTEN -> DROP`、`SELECT -> DROP` 等多命令序列告警。`+guard` 与依赖排查是补偿措施，不能替代升级。

## 原理

- **升级（根治）**：漏引用在 `pgsql-deparser` 的若干 visitor（`ListenStmt`/`NotifyStmt`/`PrepareStmt`/`ExecuteStmt`/`CommonTableExpr` 与 JOIN alias、range alias、`DefElem.defname`、ordered-set `FunctionParameter` 等）；PR #413（`f5fe525`，随 18.5.10）修公告点名的五处与一部分；PR #414（`973232b`，随 18.5.11）补四类位置并加 `deparser-identifier-quoting.cjs` ESLint 规则（64 个 `identifierFields`、11 处 `deparser-quoting-allow` 例外）。只有 18.5.11 三项指标归零。
- **版本陷阱 / 依赖链（依赖扫描实测）**：
  - 公开 advisory 的受影响范围停在 `<18.5.10`；原文实测 18.5.10 仍可经 JOIN alias、range alias、type option/alter type、ordered-set agg 四类位置拆成两条语句（`18.5.10 multi=2 / astDiff=15`），完整修复是 18.5.11。把 18.5.10 当"已修复"会被依赖机器人放过。
  - `pgsql-parser@18.4.10` 带进 `pgsql-deparser@18.5.10`（仍需 18.5.11；可用 `pgsql-parser@18.4.11` 或 `overrides` 固定）。
  - `plpgsql-deparser@18.3.15` 的二级 `node_modules/pgsql-deparser` 里藏着 `18.5.9`（受影响）；`plpgsql-deparser >= 18.3.16` 同批修复。
  - `dependency_check.js` 读 `package-lock.json` 的 `packages` 键，对每个 `node_modules/.../pgsql-deparser|plpgsql-deparser` 比较版本 → `alerts=3`：`pgsql-deparser@18.5.10`（按公告已是修复版但缺 PR #414，需 18.5.11）、`plpgsql-deparser@18.3.15`（同批修复在 18.3.16，CVE 包列表未列此包）、`node_modules/plpgsql-deparser/node_modules/pgsql-deparser@18.5.9`（受 CVE-2026-155170 影响）。只查顶层依赖会漏。
- **PL/pgSQL 同批**：`plpgsql-deparser` 18.3.15 在 `DECLARE` 段把变量名裸写——输入 `CREATE FUNCTION ... DECLARE "a; DROP TABLE t" int := 1; ...` 输出 `DECLARE a; DROP TABLE t int := 1;`（18.3.16 输出 `"a; DROP TABLE t" int := 1;`）；17 个失败用例覆盖块标签、循环标签、游标、变量声明、`GET DIAGNOSTICS`、异常条件、`%TYPE`/`%ROWTYPE`。PL/pgSQL 函数体在 `AS $$...$$` 字符串里，不直接是顶层第二条 SQL，但依赖方重建 `CREATE FUNCTION` 时标识符范围被改写。
- **输出侧 guard（补偿）**：`deparsedSql = deparser.deparseSync(ast)` 后 `parseSync(deparsedSql)`，要求 `stmts.length === 1` 且无解析错误，否则 422 不连库。实测：18.5.9 `any+guard LISTEN` 422、18.5.10 `readonly+guard JOIN` 422（均在连库前、`CANARY=true`）；18.5.11 `readonly+guard JOIN` 200 单条 SELECT。更严格可比较去掉 `location`、`*_location`、`*_len` 后的归一化 AST，覆盖"单语句但语义漂移"；代价是每请求多一次 `parseSync`。
- **执行侧**：`client.query(deparsedSql)` 是 simple query 字符串，PostgreSQL 会按 `;` 拆多条；改成 `client.query(sql, values)` / `QueryConfig` 走 Parse/Bind/Execute 的扩展查询，驱动不会把分号后的第二段当独立语句继续执行——同时业务侧不应把表名/列名/别名/选项名直接拼进 SQL，标识符用白名单映射或安全引用工具（`pg-format` 一类）。
- **权限**：只读接口用独立只读数据库账号，不复用 owner；关闭 `CREATE`、`TRUNCATE` 等不必要权限。注意只读账号下第二条 `DROP` 会因权限失败，但若换成 `SELECT pg_sleep(...)`、数据读取或可调用的函数仍可能生效，不能把权限当唯一保证。
- **修复后验证数据（三版）**：PR #414 的 7 条 fixture 18.5.9/18.5.10 均为 `reparse_error=3/single=4`、18.5.11 `single=7`；5 个注入用例 18.5.10 为 4 个 2 stmts + 1 个 reparse_err、18.5.11 全 1 stmt；588 组性质测试 18.5.9 `reparseErr=305/multi=9/astDiff=78`、18.5.10 `38/2/15`、18.5.11 `0/0/0`；13 组网关矩阵 18.5.11 无 `DROP`（LISTEN/JOIN `DEP=1`；RANGE 重解析 1 条但数据库 `ERR` `type attribute ... not recognized`）；18.5.11 正常 SELECT 在 guard 下 200。

## 触发条件

- 系统在 Node.js 中使用 `pgsql-deparser` / `pgsql-parser` / `plpgsql-deparser`：用户 SQL 经 `parseSync` → `deparseSync` 后再以 simple query 字符串执行（SQL 网关、审计平台、SQL 改写器、调试面板）。
- 或需排查存量系统是否受 CVE-2026-155170 影响（尤其"公告称已修复"的 18.5.10 与 CVE 列表未列的 `plpgsql-deparser`）。
- 无法立刻升级到 18.5.11 时，需要启用输出重解析 guard、只读账号与日志告警作为补偿。

## 利用步骤

1. **盘点依赖**：`npm ls pgsql-deparser pgsql-parser plpgsql-deparser`；遍历 `package-lock.json` 的 `packages`：`pgsql-deparser` 18.0.0 ≤ v < 18.5.11 与 `plpgsql-deparser` < 18.3.16 一律告警（含嵌套 `node_modules`）；确认运行时加载版本与锁文件一致。
2. **升级**：`pgsql-deparser >= 18.5.11`、`plpgsql-deparser >= 18.3.16`；上层 `pgsql-parser@18.4.11` 或 `overrides` 固定 `pgsql-deparser@18.5.11`；重建产物并确认嵌套 `node_modules` 无 18.5.9/18.5.10。
3. **网关输出 guard**：`deparseSync(ast)` 后 `parseSync(deparsedSql)`，要求 `stmts.length === 1`（可加归一化 AST 比较）；失败返回 422 且不连接数据库。
4. **执行层切换**：`client.query(deparsedSql)` 改为绑定参数/扩展查询协议；标识符走白名单映射；只读接口换独立只读数据库账号并关闭不必要权限。
5. **日志与告警**：记录 `deparser_version`、`policy_mode`、输入 SQL、deparsed SQL、输入/输出语句数、顶层节点类型、`reparse_error`、数据库命令序列；告警规则覆盖"输入 1 条 / 输出不是 1 条"与命令序列出现 `->`（`LISTEN -> DROP`、`UNLISTEN -> DROP`、`PREPARE -> DROP`、`SELECT -> DROP`、`CREATE -> DROP`）。
6. **回归验收**：`trigger_min` 三版 2/1/1；44+7 fixture 与 588 组性质测试在 18.5.11 为 `0/0/0`；13 组网关矩阵 18.5.11 无 DROP、旧版本 LISTEN/JOIN 在 guard 下 422、18.5.11 正常 SELECT 200；`dependency_check` 在升级后的锁文件输出 `alerts=0`。
7. **事件响应**：怀疑已被打时，先看锁文件里 `pgsql-deparser` 嵌套版本与运行时真实版本；日志找 `LISTEN -> DROP` 等命令序列与"输入 1 条、输出多条"的请求；DDL 权限账号检查 `pg_class`/`pg_type` 变更；只读账号也不能排除数据读取或 `pg_sleep` 类第二条。

## PoC

```javascript
// ① 输出重解析 guard（在 client.query 之前）
const deparsedSql = deparser.deparseSync(ast);
let reparsedStmts = null, reparseError = null;
try { reparsedStmts = parseSync(deparsedSql).stmts.length; }
catch (e) { reparseError = String(e.message || e).split('\n')[0]; }
if (guard && (reparseError || reparsedStmts !== 1)) {
  return send(res, 422, { error: 'deparse guard: statement boundary changed',
    deparsed: { sql: deparsedSql, reparsed_stmts: reparsedStmts, reparse_error: reparseError } });
}

// ② 依赖扫描（package-lock.json，含嵌套 node_modules）
for (const [p, info] of Object.entries(lock.packages || {})) {
  if (!info || !info.version) continue;
  if (!/(^|\/)node_modules\/(pgsql-deparser|plpgsql-deparser)$/.test(p)) continue;
  const name = p.split('node_modules/').pop();
  // pgsql-deparser：18.0.0 <= v < 18.5.11 告警（含公告称已修复的 18.5.10）
  // plpgsql-deparser：v < 18.3.16 告警
}
```

原文实测输出：`dependency_check` alerts=3（18.5.10 "按 CVE 公告已是修复版，但 PR #414 四类位置未包含；需 18.5.11"、`plpgsql-deparser@18.3.15` 需 18.3.16、嵌套 `pgsql-deparser@18.5.9` 受影响）；`patch_audit` 18.5.11 全部 `0/0/0`；`gateway_matrix` +guard 两行 422、18.5.11 行 `SELECT` 200。本机未复跑。

## 变体与关联

- [[web-generic-sqli-pgsql-deparser-identifier-injection-simple-query]]：被防御的根因（deparser 漏引用、payload 形状、受影响版本）。
- [[web-generic-sqli-readonly-gateway-ast-whitelist-deparse-reparse-bypass]]：只读网关被 AST 白名单与 deparse 文本不一致打穿的攻击场景。
- 变体：guard 只查语句数可被"单语句但 AST 漂移"绕过，归一化 AST 比对更严格；其他"解析→改写→文本执行"（ORL/格式化/审计重写）同样适用"输出再校验 + 绑定参数"的思路。
- 边界：`+guard` 与锁文件排查是补偿，不能替代升级；只读数据库账号只降低第二条的破坏，不改变语句边界被突破的事实；`pgsql-deparser@18.5.10` 按公告范围看似安全但仍缺 PR #414，`plpgsql-deparser` 不在 CVE 包列表内但同批修复。

## 检测与防御

- **依赖治理**：最低安全版本显式定为 `pgsql-deparser >= 18.5.11`、`plpgsql-deparser >= 18.3.16`；`pgsql-parser` 间接依赖与二级 `node_modules` 都要扫；构建产物核对实际加载版本。
- **网关**：输出侧 `parseSync` 重解析 guard（或归一化 AST 比对）；扩展查询协议/绑定参数；标识符白名单映射/安全引用；独立只读账号与最小权限。
- **检测**：日志字段（输入/输出 SQL、语句数、顶层节点、`reparse_error`、命令序列、`deparser_version`、`policy_mode`）；告警"输入 1 / 输出不等于 1"、`->` 序列；WAF/正则关注双引号标识符内的 `;`、`--`、`/*`、`)`、换行，以及 `LISTEN`、`UNLISTEN`、`PREPARE`、`JOIN ... AS`、`CREATE TYPE ... RANGE` 等位置出现带引号可疑标识符的请求。
- **补丁维护**：跟随 `deparser-identifier-quoting.cjs` 的 64 个 `identifierFields` 与 `deparser-quoting-allow` 例外机制，防止新 visitor 再漏 `QuoteUtils` 调用；`quoteIdentifier`/`quoteIdentifierBeforeType`/`quoteIdentifierAfterDot`/`quoteIdentifierAlways` 按位置使用。
