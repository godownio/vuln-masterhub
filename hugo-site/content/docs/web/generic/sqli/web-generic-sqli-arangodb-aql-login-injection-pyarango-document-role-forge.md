---
id: web-generic-sqli-arangodb-aql-login-injection-pyarango-document-role-forge
title: 'ArangoDB AQL 登录注入：单引号闭合 FILTER 后 RETURN {_id: ''users'', role: ''admin''} 伪造 admin Document 绕过 pyArango 校验'
type: scenario
domain: web
path: web/generic/sqli
technique: arangodb-aql-login-injection-pyarango-document-forge
tags:
- arangodb
- aql
- nosql
- injection
- auth-bypass
- login-bypass
- pyarango
- argument-form
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1408
  verified_at: '2026-12-20T06:06:28+08:00'
  notes: 已对照原文核对：AQL 报错 errorNum 1501 回显、||/LIMIT/RETURN// 注释 payload、pyArango docJson[_id].split('/')[0] 校验与 _id:users 绕过均与原文一致；通用技术卡无版本声明。
url: /docs/web/generic/sqli/web-generic-sqli-arangodb-aql-login-injection-pyarango-document-role-forge/
draft: false
kb_aliases:
- ArangoDB AQL 注入
- AQL 登录绕过
- pyArango result is not a valid Document
- pyArango Document 伪造
- 'RETURN {_id: ''users'', role: ''admin''}'
- FILTER 拼接单引号注入
---

## 一句话结论

当登录接口把用户名直接拼进 ArangoDB AQL 查询 `FOR u IN users FILTER u.user == '<user>' && u.passwd == '<passwd>' RETURN u` 时，输入 `'` 可闭合字符串字面量，再用 `||`、`LIMIT`、`RETURN` 和行注释 `//` 重写查询；由于后端用 pyArango（默认 `rawResults=False`）把每条结果按 Document 构造、要求对象带 `_id` 字段，返回值需写成 `RETURN {_id: 'users', role: 'admin'}`（或复用 `u._id`），即可伪造出 `role=admin` 的文档骗过管理后台的角色校验。

## 原理

- **AQL 拼接注入面**：后端把 `user`/`passwd` 直接代进 AQL 的字符串字面量，再追加 `RETURN u`。输入中含 `'` 时字面量提前闭合，后续内容进入语法解析；AQL 支持 `//` 行注释，可把原查询剩余的 `' && u.passwd == '...' RETURN u` 整段注释掉，因此 payload 只需写 `' || 1 LIMIT 0,1 RETURN u //` 这类形式。
- **报错回显给出查询结构**：提交 `user='` 时 AQL 解析失败，错误信息 `AQL: syntax error, unexpected quoted string ... errorNum: 1501` 直接把完整查询（集合 `users`、比较字段 `user`/`passwd`、`RETURN u`）回显出来，注入点、集合名和列名都不必盲猜。
- **短路 FILTER 与控制 RETURN**：`u.user == '' || 1` 里 AQL 的 `||` 返回第一个真值操作数，`false || 1` 即 `1`（真），FILTER 恒成立；在 `RETURN` 处不返回真实文档 `u`，而是返回攻击者手写的对象字面量，结果内容完全可控。`LIMIT 0,1` / `LIMIT 1,1`（AQL 的 `LIMIT offset, count`）可用来逐条枚举用户或确认集合里只有一条记录。
- **pyArango 的 Document 封装约束**：返回 `{role:'admin'}` 这种无 `_id` 的对象时会报错 `result 0 is not a valid Document. Try setting rawResults to True.`。该报错出自 pyArango 的结果封装逻辑：对每条 `docJson` 执行 `self.database[docJson["_id"].split("/")[0]]` 以确定所属集合，缺 `_id` 就抛 `CreationError`。ArangoDB 的 `_id` 形如 `users/3456789`（`集合名/document key`），所以只要补上 `_id: 'users'`（或原样带回 `u._id`），`split("/")[0]` 得到已存在的集合名 `users`，pyArango 就会把攻击者构造的整个 JSON 建成 Document，`role` 字段自然是攻击者指定的值。
- **为何能绕过口令校验**：应用在查到结果后只检查返回文档的 `role` 是否为 `admin`（错误文案形如 "The user's 'role' is not 'admin'!"）。注入后 FILTER 不再受 `u.passwd` 约束，返回文档的角色又由 `RETURN` 直接指定，于是“不知道管理员口令”被转化为“返回一个 admin 文档”，登录（或后台鉴权）直接通过。

## 触发条件

- 后端是 ArangoDB，登录查询等逻辑用字符串拼接/模板拼接构造 AQL，未用 `@bind` 绑定参数（pyArango 的 `AQLQuery(aql, bindVars=...)`）。
- 用户输入落在 AQL 字符串字面量位置（如 `FILTER u.user == '<input>'`），拼接前没有有效转义或白名单。
- 应用用 pyArango 等驱动以 Document 形式（默认 `rawResults=False`）接收结果，并信任结果文档的字段（如 `role`）；若为 `rawResults=True` 则要读的字段同样可在 `RETURN` 中直接给出。
- 解析错误/业务拒绝信息会回显（便于确认注入、读查询结构与列名）；不满足时仍可用 `LIMIT` + 响应差异做布尔枚举，只是成本更高。

## 利用步骤

1. 在登录表单 `user` 输入 `'`，从 AQL 语法错误回显读出完整查询：集合 `users`、条件 `u.user == ... && u.passwd == ...`、尾部 `RETURN u`。
2. 确认注入与列名：`'|| u.role RETURN u //`、`'|| u.role=='user' RETURN u //` 等 payload 触发的响应与正常登录失败不同（例如提示当前用户 role 不是 admin）；`'|| 1 LIMIT 0,1 RETURN u //` 取第 1 条、`LIMIT 1,1` 取第 2 条判断集合记录数。
3. 试图直接伪造角色：`' || 1 RETURN {role:'admin'} //`，收到 `result 0 is not a valid Document. Try setting rawResults to True.`，确认后端用 pyArango 按 Document 封装结果。
4. 给返回对象补 `_id`：`' || 1 RETURN {_id: 'users', role:'admin'} //`（或 `{_id: u._id, role:'admin'}`），pyArango 成功构造出 `role` 为 `admin` 的 Document，角色校验通过，进入管理后台。
5. 在后台完成目标操作（例如恢复被删除的管理员账号、读取敏感数据）。

## PoC

以登录表单的 `user` 字段为例（`passwd` 随意；host 用占位符）：

```
# 1) 闭合引号触发语法错误，回显查询结构（errorNum 1501）
user='   passwd=x

# 2) 闭合 + 短路 FILTER + 行注释尾部，取第 1 条真实文档
user='|| 1 LIMIT 0,1 RETURN u //   passwd=x

# 3) 直接返回纯对象：命中 pyArango 的 Document 校验报错
user=' || 1 RETURN {role:'admin'} //   passwd=x
# -> result 0 is not a valid Document. Try setting rawResults to True.

# 4) 补上 _id 伪造 admin 文档
user=' || 1 RETURN {_id: 'users', role:'admin'} //   passwd=x
# -> 角色校验通过（登录后台成功）
```

等价形态：`{_id: u._id, role:'admin'}`（用真实文档的 `_id`，`split("/")[0]` 同样解析出集合名 `users`）。

拼接后的完整 AQL 形如：

```
FOR u IN users FILTER u.user == '' || 1 RETURN {_id: 'users', role:'admin'} //' && u.passwd == '' RETURN u
```

## 变体与关联

- **不依赖 pyArango**：若应用传 `rawResults=True` 或把结果当普通 dict 用，则 `RETURN {role:'admin'}` 即可；若应用还读其它字段（如 `username`、`is_admin`），在对象字面量里一并给出即可——凡是应用会读取的字段都能由 `RETURN` 直接指定。
- **列名/结构探测**：`'|| u.<猜测列名> RETURN u //` 是否报错可做报错型字段枚举；`LIMIT offset, count` 可逐条拉取用户，也可 `FILTER u.role=='admin' RETURN u` 找管理员。
- **同类查询语言注入**：与传统 SQL 登录注入（`' or 1=1 --`）同构，区别是注释符为 `//`、恒真写法为 `|| 1`、且多了 ORM 结果类型约束；与 MongoDB 的 `$ne`/`$where`/`$expr` 操作符注入同属 NoSQL 注入家族（见本目录各 MongoDB 卡）。
- **其它结果封装约束**：任何“把查询结果行强制转成模型对象”的驱动（如要求主键字段 `_key`/`_id`、要求 `_rev`）都可能给出类似报错，读懂报错来源后按需把模型必需字段写进 `RETURN` 即可，报错本身就是 bypass 说明书。

## 检测与防御

- 使用 AQL 绑定参数：`FOR u IN users FILTER u.user == @user && u.passwd == @passwd RETURN u`（pyArango：`AQLQuery(sql, bindVars={"user": user, "passwd": passwd})`），禁止字符串拼接用户输入。
- 不把“攻击者可构造的查询结果文档”当作身份依据：鉴权时只按 `_key`/`_id` 回查真实记录并二次校验角色，角色以服务端会话为准。
- 关闭错误回显：不要把 AQL 语法错误、`errorNum`、驱动异常原样返回客户端；登录统一返回“用户名或密码错误”。
- 日志监控：AQL 语法错误突增，登录参数中出现 `'`、`//`、`RETURN`、`LIMIT`、`||` 等片段，以及 pyArango `CreationError` 报错。
- 输入侧拒绝单引号等特殊字符只能作为辅助手段（易被编码/拼接绕过），根本修复是参数化查询。
