---
id: web-nodejs-express-json-username-array-in-clause-user-enumeration
title: Node.js Express JSON 登录接口 username 传数组：Array.toString 拼进 SQL IN() 按 id 枚举用户，错误响应泄露 .replace 调用与内部 API 请求
type: scenario
domain: web
path: web/nodejs
technique: express-json-username-array-sql-in-enumeration
tags:
- nodejs
- express
- json
- type-confusion
- array
- sql-in
- user-enumeration
- error-leak
- info-leak
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1389
  verified_at: '2026-12-19T17:18:14+08:00'
  notes: 已对照原文核对：username 传数组 [0]/[0,1,2,...] 进 SQL IN() 按下标枚举、[[]] 触发 MySQL 语法报错、{} 触发 val.replace is not a function、内部 API 错误响应含 Basic 凭据（super.adm:secretpassword）均与原文一致；厂商已匿名 REDACTED，无 URL/文章ID/赛事名泄漏；无 CVE；未验证点：原文称 username/password 有正则校验故未做经典 SQLi，本卡仅覆盖枚举与泄露。
url: /docs/web/nodejs/web-nodejs-express-json-username-array-in-clause-user-enumeration/
draft: false
kb_aliases:
- Express JSON username 数组
- username 数组 IN() 枚举用户
- '{"username":[0]} 登录'
- username 数组下标 枚举用户
- val.replace is not a function
- SQL IN () 报错泄露
---

## 一句话结论

Node.js/Express 登录接口 `POST /api/auth/login` 接收 JSON `{"username","password"}`，服务端把 `username` 当字符串用（内部调用 `.replace(...)` 并拼接 SQL）：把 `username` 传成 JSON 数组时，`[0]`、`[0,1,2,30,50,100]` 会被 JS 的 `Array.toString()` 拼成逗号串落进 SQL 的 `IN (...)` 构造，从而按数据库主键下标枚举有效用户；嵌套数组 `[[]]` 拼出空 `IN ()` 触发 MySQL 语法报错，错误响应还会带出应用向内部 API 发出的认证请求（含 Basic 头 base64 凭据）。

## 原理

- Express 的 `body-parser.json()` 把请求体解析为任意 JSON 类型，`username` 可以是字符串、数组、对象，代码未做 `typeof` 校验。
- 错误消息 `User with login [bl4de] was not found.` 把用户名放在方括号里回显；改传 `{"username":[]}` 回显 `User with login [] was not found.`，说明该值按数组语义被转成字符串。传 `{"username":{}}` 得到 `val.replace is not a function`——代码对 `username` 调了 `.replace(...)`，而对象没有这个方法。
- 传 `{"username":[[]]}` 得到 MySQL 报错 `ER_PARSE_ERROR: ... near ') OR \`Person\`.\`REDACTED_ID\` IN ()) LIMIT 1'`——证明 username 被拼进形如 `... IN (...)` 的 SQL 子句；`[[]]` 经 `toString()`/`join(',')` 变成空串，于是产生 `IN ()` 语法错误。
- 传 `{"username":[0]}`：数组转成 `0`，`IN (0)` 命中主键/用户 id=0 的记录，应用拿该用户继续后续密码校验并向内部 API 发请求；错误响应把这次内部请求原样带回：`Request {"port":21110,"path":"/REDACTED? ApiKey=REDACTED","headers":{"Authorization":"Basic c3VwZXIuYWRtOnNlY3JldHBhc3N3b3Jk"},"host":"api-global.REDACTED"} Response {"faultcode":"ERR_ACCESS_DENIED",...}`——Base64 解出 `super.adm:secretpassword`（`super.adm` 是应用解析出的 id=0 用户，密码来自攻击者请求）。
- 传 `{"username":[0,1,2,30,50,100]}`：数组 join 成 `0,1,2,30,50,100` 进入 `IN (...)`，每个存在的 id 都对应一个有效用户，响应随之变化，可按下标/主键枚举用户（作者由此又发现两个用户）。
- 边界：原文称 username/password 有正则校验，构造带不允许特殊字符的 payload 会触发语法错误，因此未继续做经典 SQL 注入；这条路是"类型混淆触发的 IN() 枚举 + 报错信息泄露"。

## 触发条件

- Node.js/Express 应用，登录接口用 JSON body 接收 username/password，不校验 `username` 是否为 string。
- 后端把 username 拼进 SQL（如 `IN (...)`）并调用字符串方法（`.replace`）。
- 错误消息原样返回给客户端（含内部 API 调用详情、数据库报错）。
- 用户表主键/索引可按下标猜测（自增 id）。

## 利用步骤

1. 正常发 JSON 登录，观察错误消息 `User with login [x] was not found.` 的方括号回显格式。
2. 发 `{"username":[]}`（回显 `[]`）、`{"username":{}}`（`val.replace is not a function`），确认类型混淆与代码路径。
3. 发 `{"username":[[]]}` 触发 `IN ()` SQL 报错，确认拼接点与列名。
4. 发 `{"username":[0]}` 命中 id=0 用户；再用 `[0,1,2,30,50,100]` 批量试下标，按响应差异枚举有效用户（发现 super.adm 等）。
5. 从错误响应 `Authorization: Basic ...` 解出内部 API 使用的用户名与本次请求的密码（`super.adm:secretpassword`），得到内部 API 端口（21110）与主机线索。

## PoC

```http
POST /api/auth/login HTTP/1.1
Content-Type: application/json;charset=UTF-8

{"username":{},"password":"secretpassword"}
# => {"result":"val.replace is not a function","resultCode":500,"type":"error"}

{"username":[[]],"password":"secretpassword"}
# => {"result":"ER_PARSE_ERROR: You have an error in your SQL syntax; ... near ') OR `Person`.`REDACTED_ID` IN ()) LIMIT 1' at line 1","resultCode":409,"type":"error"}

{"username":[0],"password":"secretpassword"}
# => 401；result 带出内部 API 请求（Basic c3VwZXIuYWRtOnNlY3JldHBhc3N3b3Jk = super.adm:secretpassword, port 21110, ERR_ACCESS_DENIED）

{"username":[0,1,2,30,50,100],"password":"secretpassword"}
# => IN() 命中有效下标，响应变化，可枚举用户
```

## 变体与关联

- 同一登录接口的后续 bypass：[[web-nodejs-express-json-password-boolean-true-auth-bypass]]（拿到有效下标后 password 传 `true` 越过口令校验）。
- 同类 JS 类型混淆（Express/qs）：[[web-nodejs-express-array-concat-hash-login-bypass]]、[[web-nodejs-auth-checkcode-array-tolowercase-exception-swallow]]、[[web-nodejs-express-query-param-object-array-type-confusion-traversal]]、[[web-nodejs-express-object-tostring-md5-equal-bypass]]、[[web-nodejs-express-duplicate-query-array-json-parse-bypass]]。
- 变体：`username` 传对象可探测代码对字符串方法的调用；数组元素可为任意数字主键；`{"username":[0,1,2,...]}` 相当于把 IN 列表交给攻击者。
- 边界：后端做严格类型校验（`typeof username === 'string'`）、参数化查询、或错误信息不回显时，本链不成立。

## 检测与防御

- schema 层（ajv/Joi）强制 `username`/`password` 为 string，进入业务前做 `typeof` 校验。
- 参数化查询 / ORM 绑定，不要把用户值拼进 SQL 的 `IN (...)` 子句。
- 错误响应统一化，不返回内部 API 请求与数据库报错。
- 监测：username 为数组/对象的登录请求；同一来源对登录接口大量不同下标的尝试。
