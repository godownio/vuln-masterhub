---
id: web-generic-sqli-mongodb-json-login-ne-operator-bypass
title: JSON 登录接口 MongoDB 操作符注入：username=admin 且 password={"$ne":"1"} 令查询恒真命中任意用户绕过登录
type: scenario
domain: web
path: web/generic/sqli
technique: mongodb-json-login-ne-operator-bypass
tags:
- web
- nosql
- mongodb
- sqli
- login-bypass
- json
- express
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1350
  verified_at: '2026-12-17T07:15:26+08:00'
  notes: '已对照原文与5张截图核对：Login App 的 JSON 登录 POST /login（Content-Type application/json;charset=UTF-8、X-Powered-By: Express）、响应 Welcome: bob!、payload {"username":"admin","password":{"$ne":"1"}} 与原文一致；原文未写受影响版本，未设；无 CVE；无比赛名/flag 原文值。'
url: /docs/web/generic/sqli/web-generic-sqli-mongodb-json-login-ne-operator-bypass/
draft: false
kb_aliases:
- MongoDB 登录绕过
- NoSQL 注入登录
- $ne 登录绕过
- JSON 登录接口 NoSQL 注入
- Mongo $ne bypass
---

## 一句话结论

登录接口以 JSON 体提交 `{"username": ..., "password": ...}`（Express 解析）且后端把 `req.body` 字段直接当 MongoDB 查询值时，把 password 的值从字符串改成对象 `{"$ne":"1"}` 即可把「密码等于某值」变成「密码不等于 1」的操作符查询，命中任意（如 admin）用户完成登录绕过。

## 原理

- **JSON 体可携带对象**：前端表单用 XHR 发送 `Content-Type: application/json;charset=UTF-8` 的 `{"username":"...","password":"..."}`。JSON 解析后 password 可以是字符串，也可以是嵌套对象——把值改成 `{"$ne":"1"}` 就能把 MongoDB 操作符带进查询。
- **MongoDB 操作符语义**：MongoDB 查询文档中 `{"password": {"$ne": "1"}}` 表示「password 字段不等于 "1"」，几乎所有记录都满足；若后端写成 `db.users.findOne({username: req.body.username, password: req.body.password})`，则 password 为 `{"$ne":"1"}` 时 `username='admin' AND password!='1'` 命中 admin 记录 → 登录成功。
- **Express 特征**：响应头 `X-Powered-By: Express` 表明 Node.js/Express；Express 的 `body-parser` 会原样把 JSON 对象放进 `req.body`，对象型参数不会被拒绝——正是 NoSQL 操作符注入的温床。
- **为什么成立**：应用把用户可控的 JSON 值当作查询「值」而不是强制成字符串；MongoDB 驱动把对象按查询操作符解释。若代码是 `{"username": username, "password": password}` 且 username 也接受对象，还可 `{"$ne":...}` 或 `$gt`/`$regex` 做盲注。
- **识别线索**：抓包看到 JSON 格式的登录请求、响应头有 Express；响应可能显示命中用户（示例 `"Welcome: bob!"`）。

## 触发条件

- 登录接口使用 JSON 请求体并直接传给 MongoDB 查询（无类型校验/转字符串）。
- 后端为 Node.js/Express（或其它把 JSON 对象透传给 Mongo 驱动的实现）。
- MongoDB 查询形如 `findOne({username: ..., password: ...})`。

## 利用步骤

1. 登录框随便输入，抓包看请求：`Content-Type: application/json;charset=UTF-8`，请求体 `{"username":"admin","password":"..."}`。
2. 把 password 的值替换为对象 `{"$ne":"1"}`，username 用已知存在的用户（如 admin）。
3. 重放请求，响应变为登录成功（或回显欢迎/flag）。
4. 若无回显，可试 `{"$gt":""}`、`{"$regex":"^a"}` 等操作符做盲注。

## PoC

```http
POST /login HTTP/1.1
Host: target
Content-Type: application/json;charset=UTF-8
X-Requested-With: XMLHttpRequest

{"username":"admin","password":{"$ne":"1"}}
```

```text
HTTP/1.1 200 OK
X-Powered-By: Express
Content-Type: text/html; charset=utf-8

"Welcome: bob!"
```

## 变体与关联

- **PHP 数组参数形态**：`username[$ne]=1&password[$ne]=1` 走 PHP 数组解析：[[web-generic-sqli-php-array-parameter-mongodb-operator-injection]]。
- **JSON 嵌套对象 $regex 前缀盲注**：[[web-nodejs-mongodb-json-operator-injection-prefix-oracle]]。
- **JSON 操作符改业务条件**：MongoDB 优惠券 `$ne` 注入：[[web-generic-sqli-mongodb-coupon-json-operator-bypass]]。
- **$where/$expr 等服务端 JS 执行**：[[web-generic-sqli-mongodb-where-javascript-injection]]、[[web-generic-sqli-mongodb-expr-function-json-injection-blind]]。

## 检测与防御

- 对登录输入做严格类型校验：用户名/密码必须是字符串（拒绝对象/数组）。
- 使用 Mongoose Schema 或手写 `typeof === 'string'` 校验；查询前把值强转字符串。
- 禁止把用户对象直接展开进查询条件（避免 `$` 开头的 key 进入查询）。
- 审计：搜 `findOne({...req.body...})`、`$where`、直接拼 `req.body` 的 Mongo 查询。
