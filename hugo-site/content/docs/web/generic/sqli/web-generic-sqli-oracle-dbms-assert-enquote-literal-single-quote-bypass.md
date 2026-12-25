---
id: web-generic-sqli-oracle-dbms-assert-enquote-literal-single-quote-bypass
title: Oracle 应用用 dbms_assert.enquote_literal 防注入时的旧版绕过：常规 ' or 1=1 报 ORA-06502，改在字段传单个 ' 得 ORA-00917 即可判定并脱离引号上下文
type: scenario
domain: web
path: web/generic/sqli
technique: oracle-dbms-assert-enquote-literal-single-quote-bypass
tags:
- sqli
- oracle
- dbms-assert
- enquote-literal
- bypass
- plsql
- code-audit
- error-based
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-20T23:34:23+08:00'
  notes: 已对照原文与19张图片核对：mod_owa+Oracle XE 11.2.0.2 指纹（图2/3/8）、常规 payload 得 ORA-06502（图16，已修正原误标图15）、p_email 单引号得 ORA-00917（图17）、ZAP 只报 XSS 与 sqlmap 报 not injectable（图10-14）均与原文一致；原文只称旧版 dbms_assert.enquote_literal 未给版本号，未设 affected_versions。top 候选均为其它 Oracle/DB 注入技巧，非同一条链。未实测。
url: /docs/web/generic/sqli/web-generic-sqli-oracle-dbms-assert-enquote-literal-single-quote-bypass/
draft: false
kb_aliases:
- dbms_assert 绕过
- enquote_literal 绕过
- Oracle dbms_assert 单引号
- ORA-06502 ORA-00917
- dbms_assert.enquote_literal bug
- Oracle PL/SQL 注入绕过
---

## 一句话结论

Oracle 的 PL/SQL Web 应用（原文为 Apache + mod_owa + Oracle XE 11.2.0.2，包 `portal.pkg_service_requests`）用 `dbms_assert.enquote_literal` 给参数加引号防注入。旧版 `dbms_assert.enquote_literal` 可被绕过：常规 payload `' or 1=1` 被拦成 `ORA-06502: PL/SQL: numeric or value error`，但在字段里只传一个 `'` 时返回变成 `ORA-00917: missing comma`——说明引号已脱离字符串字面量上下文，注入点成立。随后用 `--` 注释与 `)` 闭合可把 INSERT 注入打到 `,USER)--` 拿回数据库用户名。

## 原理

- **目标形态**：Oracle XE（`v$version` 显示 Oracle Database 11g Express Edition Release 11.2.0.2.0 - 64bit Production 等，图 3）；Apache 2.4.6 + mod_owa 2.11.4（`/pls/public/portal.modowa_info` 与响应头 `Server: Apache/2.4.6 () mod_owa 2.11.4`，图 2、8）；PL/SQL 包 `portal.pkg_service_requests` 的 `add_request` / `get_requests`（AJAX GET `/pls/public/portal.pkg_service_requests.add_request?p_request_type=…&p_requestor=…&p_email=…&p_description=…`）。
- **防护**：参数经 `dbms_assert.enquote_literal` 处理（原文说上一篇文章讨论了旧版 `dbms_assert.enquote_literal` 的 bug，可让攻击者绕过 SQL 注入保护）。
- **常规 payload 被拦**：`p_description=BATMAN' or 1=1` → `ORA-06502: PL/SQL: numeric or value error`（图 16）。
- **绕过**：把一个单引号 `'` 传给 `p_email`（`p_email='&p_description=BATMAN`）→ 服务器回 `ORA-00917: missing comma`（图 17）。错误从 PL/SQL 数值/值错误变成 INSERT 的 SQL 语法错误，说明单引号已逃出引号上下文，注入路径成立。
- **检测（判定）思路**：对比两种请求的 Oracle 错误——`ORA-06502` = 被 dbms_assert 拦下；`ORA-00917` = 绕过成功。原文的自动扫描器都没打出来：OWASP ZAP 只报 XSS，sqlmap 识别出 Oracle 但 “all tested parameters appear to be not injectable”（图 10、12–14）。
- 绕过后的注入点在 INSERT 语句中：没有结果集回显，需要手工按 Oracle 报错推进（见关联卡）。

## 触发条件

- 应用用 Oracle PL/SQL（mod_owa/mod_plsql 等）且用旧版 `dbms_assert.enquote_literal` 做 SQL 注入防护。
- 可控参数被拼进 SQL 字符串（原文为 INSERT 语句的 VALUE）。
- 目标把 Oracle 错误回显在响应里（用于识别绕过与后续手工构造）。

## 利用步骤

1. 指纹：`/pls/public/portal.modowa_info` 之类页面暴露 mod_owa；URL 形如 `/pls/public/portal.pkg_service_requests.add_request?...`；可查时 `select * from v$version` 确认 Oracle 版本。
2. 试探：`p_description=BATMAN' or 1=1` → 收到 `ORA-06502: PL/SQL: numeric or value error`，确认受 dbms_assert 保护。
3. 绕过：在某个字段位置只传单个 `'`（原文放 `p_email='`），其余保持正常 → 得 `ORA-00917: missing comma`，证明已脱出引号上下文、注入成立。
4. 转入 INSERT 注入手工构造：`p_email='` + `p_description=,USER)--` 等（见关联卡）。
5. 自动工具（sqlmap/ZAP）在此例没能识别，需手工试。

## PoC

```bash
# 常规 payload 被 dbms_assert 拦（ORA-06502）
curl "http://<target>/pls/public/portal.pkg_service_requests.add_request?p_request_type=Message&p_requestor=Batman&p_email=not.bruce@waynetech.com&p_description=BATMAN'%20or%201=1"

# 绕过：p_email 里只放一个单引号 → ORA-00917 missing comma
curl "http://<target>/pls/public/portal.pkg_service_requests.add_request?p_request_type=Message&p_requestor=Batman&p_email='&p_description=BATMAN"
```

## 变体与关联

- 后续利用（同文章）：[[web-generic-sqli-oracle-insert-statement-error-guided-builtin-user-sysdate]]。
- 相关 Oracle 卡：[[web-generic-sqli-oracle-error-functions-compendium]]、[[pentest-recon-oracle-injection-version-user-privilege-enumeration]]、[[web-generic-sqli-db-fingerprint-oracle-mysql-mssql]]。
- 边界：仅旧版 `dbms_assert.enquote_literal` 受影响——原文未列具体版本号（只称“旧版本”，测试环境为 Oracle XE 11.2.0.2）；新版 enquote_literal 会把 `'` 正确转义成 `''`。
- 变体：其它经 dbms_assert 包装的参数（p_request_type、p_requestor、p_description）同理；错误码差异也可用来判断补丁是否生效。

## 检测与防御

- 修复：升级 Oracle / 使用修复后的 dbms_assert；不要用 dbms_assert 拼接 SQL，改用绑定变量（EXECUTE IMMEDIATE … USING、预处理）。
- 检测：请求参数为单个 `'`；同一接口错误码从 ORA-06502 变 ORA-00917/ORA-01756/ORA-00936；应用不应把 Oracle 错误原样回显。
