---
id: web-generic-sqli-select-parameterized-update-insert-unparameterized-time-blind
title: SELECT 参数点全部参数化不代表安全：转测 UPDATE/INSERT 参数点，资料修改处 UPDATE 拼接致 MSSQL WAITFOR 时间盲注
type: scenario
domain: web
path: web/generic/sqli
technique: select-parameterized-update-insert-unparameterized-time-blind
tags:
- sqli
- mssql
- time-based
- update
- insert
- parameterized-query
- orm
- filter-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1272
  verified_at: '2026-12-14T20:29:15+08:00'
  notes: 已对照原文与全部17张图核对：SELECT参数点全fuzz不可注入转测UPDATE/INSERT、邮箱修改处time-based盲注（mailaddress闭合+WAITFOR DELAY）、前端邮箱格式校验绕过、sqlmap确认stacked queries与DBA权限、源码证实UPDATE未参数化，均与原文图02-06一致；PoC请求与图03一致；原文无组件受影响版本（Windows Server 2008 R2+MSSQL 2008仅为环境），未设versions；dedup top候选为具体产品/子句级注入或已知技巧，非同链；PoC未本机复跑。
url: /docs/web/generic/sqli/web-generic-sqli-select-parameterized-update-insert-unparameterized-time-blind/
draft: false
kb_aliases:
- SELECT 防住转 UPDATE
- 写语句未参数化
- 更新接口时间盲注
- 邮箱修改处注入
- UPDATE 拼接 WAITFOR
- 统一查询只覆盖 SELECT
---

## 一句话结论

当对全站 SELECT 参数点 fuzz 均不可注入、可推测后台使用了统一参数化查询或 ORM 时，不应停止测试：参数化通常是按语句实现的，UPDATE/INSERT 等写语句可能仍由另一套拼接代码生成；把目标转向资料修改（邮箱、手机号等）的 UPDATE 参数点，绕过仅存在于前端的格式校验，即可测出 MSSQL `WAITFOR DELAY` 时间盲注，源码审计也常证实该 UPDATE 未参数化。

## 原理

- **参数化覆盖不完整**：不少项目只把读接口（SELECT）统一收敛到参数化查询/ORM，写接口（UPDATE/INSERT）由手写 SQL 或另一套 helper 拼接；同一个功能里“查得到、改不了”与“改得了、查不了”并存，SELECT 全安全不能推出写语句安全。
- **写接口的输入路径更长**：资料修改类接口接收表单字段后往往直接拼进 `UPDATE ... SET email='<输入>' WHERE id=...`；字符串值位置用 `'` 闭合即可注入。
- **前端校验不构成防护**：邮箱/手机号格式校验通常只在前端 JS 或 `type=email` 上做，直接改请求（Burp/脚本）即可提交任意内容；服务端未做二次校验时注入成立。
- **MSSQL 时间盲注**：闭合原字符串后追加 `;WAITFOR DELAY '0:0:5'--`，查询执行多等 5 秒；通过响应时间判断条件真假，无需回显，也不受 UPDATE 不返回结果集影响。sqlmap 可识别为 stacked queries 并自动跑时间盲注。
- **为什么优先转 UPDATE/INSERT**：写语句常带业务字段白名单之外的原始输入（如备注、邮箱、昵称），且日志/回显少，开发者更容易漏掉参数化。

## 触发条件

- 已确认多个 SELECT 参数点不可注入（参数化或 ORM），但站点存在资料修改、注册、评论等写操作接口。
- 写接口把用户输入字符串拼接进 UPDATE/INSERT（服务端无参数化、无转义）。
- 前端存在格式校验但服务端不校验，或校验可被直接绕过的请求绕过。
- 数据库为 MSSQL（`WAITFOR DELAY`）或支持等价时间函数（MySQL `SLEEP`、PostgreSQL `pg_sleep`）。
- 可观察响应时间差异；堆叠语句需访问层允许多语句（sqlmap 报告 stacked queries 即满足）。

## 利用步骤

1. 全量 fuzz SELECT 参数点确认均无注入，记录“读接口已参数化”的结论。
2. 枚举写操作接口：个人资料修改（邮箱/手机/昵称）、注册、评论、地址簿等，逐个抓包。
3. 对格式受限字段（如邮箱）直接改请求提交注入载荷，绕开前端校验。
4. 用时间载荷确认：`known@a.cn';WAITFOR DELAY '0:0:5'--`，对比正常请求与注入请求的响应时间。
5. sqlmap 固化利用：指定 `--dbms=mssql` 走时间盲注，确认堆叠语句、当前用户与 DBA 权限。
6. 有 DBA/sysadmin 权限时升级：`xp_cmdshell` 执行命令或写文件；结合源码确认该 UPDATE 未参数化。

## PoC

```http
GET /mail.ashx?type=TboxMail&r=<随机数>&mailaddress=sssss%40a.cn%27%3BWAITFOR%20DELAY%20%270%3A0%3A5%27-- HTTP/1.1
Host: target
```

```text
原始 SQL 形如：UPDATE T_User SET MailAddress='<mailaddress>' WHERE ...
注入后：      UPDATE T_User SET MailAddress='sssss@a.cn';WAITFOR DELAY '0:0:5'--' WHERE ...
```

```bash
sqlmap -r request.txt --dbms=mssql --technique=T --current-user --is-dba
```

## 变体与关联

- 同一思路适用于 INSERT（注册、留言）与 DELETE（批量删除）参数点；INSERT 值列表用 `'` 闭合后追加表达式，见 [[web-generic-sqli-php-insert-helper-value-timeblind]]。
- UPDATE SET 位置也可追加额外赋值批量改写字段，见 [[web-generic-sqli-update-set-clause-extra-assignment]]；同字段重复赋值时后者生效，见 [[web-generic-sqli-mysql-update-duplicate-assignment-subquery]]。
- 子句定位与各数据库时间盲注构造见 [[web-generic-sqli-mysql-clause-position-injection-matrix]]、[[web-generic-sqli-mssql-waitfor-quote-reuse-like-length-limit]]。
- 边界：写接口全部参数化、服务端严格校验字段格式、访问层不允许多语句且无其他求值通道（报错/布尔）时，时间盲注不成立。

## 检测与防御

- 检测：UPDATE/INSERT 语句中出现 `WAITFOR DELAY`、`SLEEP(`、`pg_sleep`；同一接口响应时间周期性出现 5 秒级差异；资料修改请求中出现引号/分号/注释符。
- 防御：所有语句类型统一参数化（预编译绑定），不要只覆盖 SELECT；字段格式在服务端做白名单校验；数据库账号最小权限（非 DBA、无 xp_cmdshell）；审计写接口的异常语法错误与延时查询。
