---
id: web-generic-sqli-login-failure-log-insert-error-readback
title: 登录失败日志 INSERT 未转义：主查询转义之外的第二注入面，DB 错误经 getErrorMsg 日志函数回显
type: scenario
domain: web
path: web/generic/sqli
technique: login-failure-log-insert-error-message-readback
tags:
- sqli
- insert
- mysql
- php
- error-based
- log-readback
- code-audit
- auth
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1227
  verified_at: '2026-12-14T07:17:45+08:00'
  notes: 已对照原文全文与10张图片核对；图02确认失败分支INSERT写user_logs直接拼接username与password，且DB查询后用getErrorMsg读回错误，图03响应含Invalid Query、Query String、Query Log与near子句，卡内PoC与截图一致；数据取数原文用sqlmap完成，卡内已如实区分；未在本机复跑
url: /docs/web/generic/sqli/web-generic-sqli-login-failure-log-insert-error-readback/
draft: false
kb_aliases:
- 认证失败日志注入
- user_logs INSERT 注入
- getErrorMsg 错误回显
- 错误日志读回
- 登录框第二注入面
- 失败分支未转义
---

## 一句话结论

登录认证的主查询对引号做了转义，看似无法报错注入；但认证失败分支写 `user_logs` 的 `INSERT` 直接拼接 POST 的 username/password，查询失败后应用又用 `getErrorMsg()` 把最后一条 SQL 错误（含完整 Query String、Query Log 与 MySQL `near '...'` 子句）读回登录响应——失败路径上的这个第二注入面因此具备可见的错误回显，可用来确认闭合方式、观察数据库对 payload 的解析，并在错误文本中承载报错函数的结果。

## 原理

- **同一功能两个 sink**：认证流程里，登录校验的 `SELECT ... WHERE usr_account='...' AND usr_passwd='...'` 对输入做了转义/参数化；但登录失败后写日志的 `INSERT INTO user_logs SET usr_id='...', usr_account='".$_POST['username']."', usr_passwd='".$_POST['password']."' ...` 是直接拼接的。只测主查询会得出"引号被转义、无法注入"的结论，失败分支才是未转义的注入点。
- **错误被日志函数读回**：`$DB->query($sql)` 失败后，应用把这条失败查询/错误记入日志，随后 `$_HTML['error_str'] = $Auth->getErrorMsg();` 把最后一条错误 `SELECT` 出来渲染到页面。响应中可见 `Invalid Query`、`Query String:`、`Query Log:` 与 `You have an error in your SQL syntax ... near '...'` 等内容。
- **为什么能取数**：MySQL 报错注入函数（`extractvalue`/`updatexml`/类型转换错误）在表达式位置求值时，会把子查询结果拼进错误文本（如 `XPATH syntax error: '~data'`）；应用既然回显数据库错误，这条错误文本就是一条带内回显通道。把函数放进 `INSERT ... SET col=<expr>` 中被求值的列值位置即可；若只做 `UNION ALL SELECT` 这类语法错误，回显的只是 query 文本本身。
- **为什么本例先看到盲注**：未闭合时返回的"详细 MySQL 报错"里单引号被转义，报错注入用不上，因此先用 sqlmap 盲注跑表/字段；源码到手后发现失败日志分支未转义、且错误可被读回，才把该分支当作回显注入面。
- **价值**：登录框类入口往往主查询防护较好，失败日志、审计日志、风控日志等"旁路写入"容易遗漏转义；错误回显函数（getErrorMsg、last_error、日志表读回）会把失败 SQL 重新带回攻击者可见的响应里。

## 触发条件

- 认证失败分支存在日志写入（INSERT/UPDATE），且把 username/password 等 POST 值直接拼进 SQL（未转义/未参数化）。
- 应用能把最后一条 SQL 错误读回并显示在响应中（直接渲染错误页，或经 `getErrorMsg()` 一类函数从日志/错误表读回）。
- 数据库为 MySQL 等支持报错注入函数的类型（若错误文本已回显，也可仅用其确认闭合与结构）。
- 注入请求能触发失败分支（错误的账号/密码即可）。

## 利用步骤

1. 登录框先做常规测试：单引号/未闭合观察报错；若主查询转义，记录但不要止步。
2. 抓包观察响应里是否出现数据库错误文本（Query String、near 子句、错误码）；出现即说明存在错误回显通道。
3. 审计源码或根据报错推断失败分支的 INSERT 语句结构：哪些列来自 POST、字符串字面量如何拼接、尾部还有什么固定内容。
4. 在未转义的 username 中闭合单引号，把报错函数放进 INSERT 的表达式位置（如 `usr_id=extractvalue(1,concat(0x7e,(select ...)))` 一类），或先提交 `aa'` 观察 near 子句确认闭合。
5. 用错误文本回显读取库名、表名、字段名与数据；若回显受限，退回 sqlmap 盲注（原文即用 sqlmap 完成取数）。
6. 拿到账号口令后登录，继续后续上传/后台利用。

## PoC

```http
POST /admin/index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<sess>

username=aa' UNION ALL SELECT CONCAT(0x7e,(select group_concat(usr_account,usr_passwd) from users))-- -&password=x
```

```text
响应（原文实测形态，敏感内容已省略）：
Invalid Query
Query String: INSERT INTO `user_logs` SET usr_id = '', usr_account = 'aa' UNION ALL SELECT CONCAT(0x7e,(select ...))-- -', usr_passwd='x', ...
Query Log: SELECT * FROM users WHERE usr_account = 'aa' UNION ALL SELECT CONCAT(0x7e,(select ...))-- -' ...
You have an error in your SQL syntax; ... near 'UNION ALL SELECT CONCAT(0x7e,(select ...))-- -' at line 3
```

上面的 UNION 形态触发的是语法错误、只回显 query 文本；要读取数据需把函数放到被求值的表达式位置（`extractvalue`/`updatexml`/类型转换），让错误文本携带子查询结果，再复用同一回显通道。

## 变体与关联

- **回读通道不同**：本例错误文本经日志函数读回；若注入值被写进业务可见字段再在列表页显示，见 `[[web-generic-sqli-insert-visible-field-function-readback]]`（写字段回读）。
- **通用报错注入手法**：`[[web-generic-sqli-error-based-extraction]]`（updatexml/extractvalue/类型转换错误回显）。
- **其它旁路日志 sink**：登录日志、操作审计、风控/失败计数等失败路径写入，均可能像本例一样遗漏转义；审计时按"所有拼接 SQL 的分支"而非只按主查询排查。
- **边界**：错误被统一屏蔽、日志函数只记固定文案不记 query、INSERT 使用参数化、或失败分支不落库时，该通道不成立。

## 检测与防御

- 防御：所有 SQL（含日志、审计、失败计数）统一参数化/预处理，禁止字符串拼接 POST 值；错误信息不返回给客户端，服务端只记录错误码与定位信息，日志表不存完整失败 SQL 原文。
- 检测：登录接口 username/password 出现引号、`extractvalue`、`updatexml`、`select`、`concat`、`--` 等片段；响应中出现 `Invalid Query`、`near '...'`、完整 SQL 语句；日志表中出现非业务 SQL 文本。
- 加固：数据库账号最小权限（本例非 root）；关闭详细数据库错误回显；WAF 只作辅助，不能替代转义与参数化。
