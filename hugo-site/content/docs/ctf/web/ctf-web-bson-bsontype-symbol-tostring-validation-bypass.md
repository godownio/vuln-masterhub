---
id: ctf-web-bson-bsontype-symbol-tostring-validation-bypass
title: 'BSON _bsontype: Symbol 对象伪造绕过正则白名单：校验层 toString 得 [object Object] 通过，js-bson 按 _bsontype 序列化成 Symbol 后后端 toString 得真实表达式'
type: scenario
domain: ctf
path: ctf/web
technique: bson-bsontype-symbol-tostring-validation-bypass
tags:
- ctf
- web
- bson
- bsontype
- symbol
- js-bson
- validation-bypass
- nodejs
- tostring
- regex-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T04:43:52+08:00'
  notes: 已对照原文与图03/04核对：ExpressionValidator 用 value.toString() 取串做正则白名单、该版正则去掉圆括号、[object Object] 恰好匹配白名单、js-bson 按 value['_bsontype'] 分派把对象序列化为 Symbol、反序列化后 toString 得 value 真实表达式，触发条件与 PoC 均与原文一致；未本机复跑。
url: /docs/ctf/web/ctf-web-bson-bsontype-symbol-tostring-validation-bypass/
draft: false
kb_aliases:
- _bsontype Symbol 绕过正则
- BSON Symbol 伪造
- '[object Object] 过白名单'
- bson 序列化 类型混淆 校验绕过
- js-bson _bsontype 鸭子类型
- toString 前后不一致 绕过
---

## 一句话结论

当 Node 前端把 DTO 用 js-bson 序列化后交给后端求值、校验器又用 `value.toString()` 做字符白名单时，把 `expression` 传成 `{"value":"<真实表达式>","_bsontype":"Symbol"}` 对象即可：校验时对象 `toString()` 得到 `[object Object]`（只有字母/方括号/空格，落在白名单字符集内，能绕过"不允许括号"的正则），而 js-bson 序列化器按 `value['_bsontype']` 字段分派类型、把该对象序列化为 BSON Symbol，后端 BSON 反序列化后 `Symbol.toString()` 返回其 `value` 字段——真实表达式（可含括号等被禁字符）就送进后端执行了。

## 原理

- **校验器用的是 `value.toString()`**：`ExpressionValidator.validate(value, args)` 里 `const str = value ? value.toString() : '';`，再做长度与正则白名单判断（此变体白名单去掉了括号：`/^[0-9a-z\[\]\+\-\*\/ \t]+$/i`）。TypeScript 的 `expression: string` 类型在运行时被擦除，请求体可以给 `expression` 传对象。
- **`[object Object]` 恰好在白名单里**：普通对象的 `toString()` 返回 `[object Object]`，字符只有字母、`[`、`]`、空格——都落在白名单正则的允许集合内，所以对象能通过校验（本变体的关键点：括号被禁，而 `[object Object]` 没有圆括号）。
- **js-bson 序列化按 `_bsontype` 而不是 instanceof 判断类型**：mongodb/js-bson 的 `serializer.js` 用 `value['_bsontype'] === 'Binary' / 'Symbol' / 'DBRef' ...` 分派各类型的序列化分支。给对象带 `_bsontype: "Symbol"` 就会被当成 BSON Symbol 序列化。
- **前后两次 toString 结果不同**：校验阶段看到的是 JS 普通对象的 `[object Object]`；经过 `bson.serialize()` 发给后端并 `bson.deserialize()` 之后，该值变成 BSON 的 Symbol 对象，`Symbol.toString()` 返回其 `value` 字段（即攻击者填的真实表达式）。同一份 JSON 在两个阶段的"字符串化"结果不一致，正则校验形同虚设。
- **结果**：绕开"禁括号 / 字符白名单 / 长度"限制，把任意表达式（含括号、引号等）注入多后端表达式求值器；配合一致性裁决可做布尔盲注读 flag（见关联卡）。

## 触发条件

- 请求字段经过 js-bson 序列化（如 `bson.serialize(model)`）并在服务端 BSON 反序列化（`bson.deserialize`）后被当作字符串使用。
- 校验器用 `value.toString()`（显式或隐式）取字符串做白名单/长度校验，而不是强制 `typeof value === 'string'`。
- 白名单字符集接受 `[object Object]` 的全部字符（字母、`[`、`]`、空格等）。
- 请求体可由攻击者构造对象（JSON body 或 BSON body）。

## 利用步骤

1. 确认表达式经 BSON 从前端转到后端，且校验用的是 `value.toString()`。
2. 先发普通对象 `{"expression":{"x":1},"isVip":true}` 观察是否被识别为 `[object Object]` 通过校验。
3. 带上 `_bsontype: "Symbol"` 与 `value` 字段发送：`{"expression":{"value":"1+1","_bsontype":"Symbol"},"isVip":true}`，确认后端把它当作字符串 `1+1` 求值。
4. 把 `value` 换成完整 payload（可含圆括号等被正则禁止的字符）执行。

## PoC

```http
POST /calculate HTTP/1.1
Content-Type: application/json

{"expression":{"value":"1+1","_bsontype":"Symbol"},"isVip":true}
```

（原文即用此结构：校验层 `value.toString()` = `[object Object]` 过正则，BSON 往返后 `Symbol.toString()` = `1+1`。）

## 变体与关联

- **同源（同一 js-bson `_bsontype` 分派缺陷）**：[[web-nodejs-mongodb-bson-unknown-bsontype-empty-query-takeover]]——那里用不存在的 `_bsontype` 让字段不被序列化、`findOne({})` 命中首个用户；本条是已知类型 `Symbol` + `value`，利用其 `toString()` 返回 `value` 做校验绕过，利用链与危害不同。
- **关联**：[[ctf-web-multi-backend-polyglot-bigint-comment-blind-oracle]]（同一计算器的多后端一致性盲注 oracle）、[[web-nodejs-class-validator-proto-key-validation-skip]]（同类 class-validator 校验绕过）。
- **变体**：js-bson 还按 `_bsontype` 分派 Binary / DBRef 等其他类型，原文只验证了 Symbol。
- **边界**：校验强制 `typeof === 'string'` / `@IsString()`，或传输改成纯 JSON（服务端不用 bson.deserialize）时失效。

## 检测与防御

- 校验层强制类型（`@IsString()` / `typeof value === 'string'`），拒绝对象型输入；DTO 开 `whitelist`/`forbidNonWhitelisted`。
- 不要信任 js-bson 的 `_bsontype` 鸭子类型：用 `instanceof` 或内建类型检查，避免让攻击者输入序列化被解释成 BSON 特殊类型；跨服务传输优先纯 JSON。
- 检测：请求体出现 `_bsontype` 键；校验日志里出现 `[object Object]` 通过；expression 为对象且后续进入求值。
