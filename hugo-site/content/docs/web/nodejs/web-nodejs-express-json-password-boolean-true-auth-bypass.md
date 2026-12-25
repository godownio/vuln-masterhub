---
id: web-nodejs-express-json-password-boolean-true-auth-bypass
title: Node.js Express JSON 登录接口 password 传布尔 true 绕过口令校验：false/null/0 被视为缺参，true 通过第一因素进入 PIN 校验
type: scenario
domain: web
path: web/nodejs
technique: express-json-password-boolean-true-auth-bypass
tags:
- nodejs
- express
- json
- type-confusion
- boolean
- auth-bypass
- password
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1389
  verified_at: '2026-12-19T17:18:16+08:00'
  notes: 已对照原文核对：password false/null/0 → Please provide credentials（500），true → Given pin is not valid.（401，越过口令因素进入 PIN）均与原文一致；根因源码未公开，卡内已明确标注为推断且 confidence=low；未完成完整登录（第三因素 PIN 阻断），原文称厂商已修复；无 URL/文章ID/赛事名泄漏；无 CVE。
url: /docs/web/nodejs/web-nodejs-express-json-password-boolean-true-auth-bypass/
draft: false
kb_aliases:
- JSON 布尔密码绕过
- password true 绕过
- Express 登录 password 传 true
- 口令校验类型混淆
- Given pin is not valid
---

## 一句话结论

同一个 Express JSON 登录接口对 `password` 依赖 JavaScript 真值判断：`false`/`null`/`0` 等 falsy 值被当作“未提供凭据”（`Please provide credentials`），而传 JSON 布尔 `true`（truthy、非字符串）会通过口令校验——`{"username":[0],"password":true}` 的响应从“密码错误（内部 API ERR_ACCESS_DENIED）”变为 `Given pin is not valid.`，说明已越过口令因素进入下一步 PIN 验证；作者称该认证绕过后被厂商修复，但因第三因素 PIN 未完成完整登录。

## 原理

- 观测链路（原文未附服务端源码）：
  - `{"username":[0],"password":"secretpassword"}` → 401，响应带出内部 API 的 `ERR_ACCESS_DENIED`（口令错误）；
  - `{"username":[0],"password":false}`（以及 `null`、`0`）→ 500 `Please provide credentials`，说明服务端用 `if (!password)` 一类的真值判断把 falsy 值当成未提供；
  - `{"username":[0],"password":true}` → 401 `Given pin is not valid.`，说明 `true` 过了缺参检查后又被当作口令校验通过，流程走到第三因素 PIN。
- 为什么成立（推断，confidence low）：`true` 是 truthy，能过 `!password` 的缺参检查；随后任何假设 password 为字符串的校验（如 `password.toLowerCase()`、`Buffer.from(password)`、正则 `.test(password)` 或与字符串比较）对布尔值的处理都可能出异常或走 fail-open 分支，跳过口令比对；也不排除代码里存在对 `password === true` 的特殊分支。确切根因需对照目标源码确认（可参考 [[web-nodejs-auth-checkcode-array-tolowercase-exception-swallow]] 的异常吞噬 fail-open 模式）。
- 前提：要先让 username 解析到一个有效用户——原文用 username 数组 `[0]`（DB 主键 0，用户 `super.adm`），见 [[web-nodejs-express-json-username-array-in-clause-user-enumeration]]。
- 影响边界：被确认并修复的是越过口令因素（security control bypass）；账号还有第三因素 PIN，因此未达成完整登录。

## 触发条件

- Node.js/Express JSON 登录接口，password 字段未做类型校验（接受任意 JSON 类型）。
- 口令校验逻辑对 truthy 非字符串值不健壮（异常被吞 / 类型比较失效 / 缺类型检查）。
- 能把 username 解析到一个有效用户（如数组下标 `[0]`）。
- 账号没有后续因素时可完成登录；本例有 PIN，止步于越过多因素认证的第一因素。

## 利用步骤

1. 用正常口令观察错误响应（内部 API `ERR_ACCESS_DENIED`）。
2. password 换成 `false`/`null`/`0`：返回 `Please provide credentials`，确认服务端用 truthiness 判空。
3. 换成 `true`：响应变为 `Given pin is not valid.`，确认已越过口令校验进入 PIN 阶段。
4. 若目标无 PIN 等后续因素，即可凭此绕过口令直接登录；本例有 PIN，止步于此（漏洞仍被确认修复）。

## PoC

```http
POST /api/auth/login HTTP/1.1
Content-Type: application/json;charset=UTF-8

{"username":[0],"password":false}
# => {"result":"Please provide credentials","resultCode":500,"type":"error"}

{"username":[0],"password":null}
# => 同上
{"username":[0],"password":0}
# => 同上

{"username":[0],"password":true}
# => {"result":"Given pin is not valid.","resultCode":401,"type":"error"}
```

## 变体与关联

- 同文章前置步骤：[[web-nodejs-express-json-username-array-in-clause-user-enumeration]]（username 数组进 SQL `IN()` 枚举用户、错误响应泄露内部 API）。
- JSON/JS 类型混淆家族：[[web-nodejs-express-array-concat-hash-login-bypass]]、[[web-nodejs-auth-checkcode-array-tolowercase-exception-swallow]]（异常被吞 fail-open）、[[web-generic-auth-password-array-bypass-rate-limit]]。
- 变体：password 传数组/对象，观察是否抛 `.toLowerCase is not a function`、`Buffer.from` TypeError 等并被吞掉；传数字观察 `==` 比较与 schema 校验结果。
- 边界：后端对 password 做 `typeof === 'string'` 校验或直接拒绝非字符串时不成立；有后续 MFA/PIN 时只能越过第一因素。

## 检测与防御

- schema 层（ajv/Joi）强制 `username`/`password` 为 string；进入字符串方法前做 `typeof` 校验。
- 不用 JS truthiness 判“是否提供凭据”（`if (!password)`），改用 `typeof password !== 'string' || password === ''`。
- 口令校验异常一律 fail-closed（拒绝并记录），不要空 catch 后继续。
- 日志告警：password 为非字符串类型的登录请求。
