---
id: web-nodejs-array-key-blacklist-bypass-config-leak
title: 权限黑名单只做 includes 严格比较：rights 传数组 ["n"] 绕过，config[数组] 经 ToPropertyKey 取出敏感配置
type: scenario
domain: web
path: web/nodejs
technique: array-key-blacklist-bypass-propertykey-coercion
tags:
- nodejs
- javascript
- type-juggling
- array
- blacklist-bypass
- property-key
- coercion
- authz
- info-leak
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:10:22+08:00'
  notes: 已对照原文源码与截图核对；数组元素绕过 includes 黑名单、config[数组] 经 ToPropertyKey 取键泄露 n 与原文一致；updateUser 需管理员身份，链上由大小写折叠登录取得；未在本机复跑
url: /docs/web/nodejs/web-nodejs-array-key-blacklist-bypass-config-leak/
draft: false
kb_aliases:
- 数组绕过权限黑名单
- 数组作为属性键
- ToPropertyKey 绕过
- rights 数组绕过
- config[数组]
- JS 键强制转换
---

## 一句话结论

当权限校验用 `blacklist.includes(element)` 逐个比较字符串、而后续用 `config[element]` 以用户提供的元素做属性访问时，提交 `rights: [["n"]]` 可以同时通过校验并读出敏感配置：`includes` 用严格相等，数组不等于字符串 `"n"`；而 `config[["n"]]` 的属性键会先做 ToPropertyKey/ToString，单元素数组被转成 `"n"`，于是拿到被黑名单禁止的配置项。

## 原理

- `Array.prototype.includes` 使用 SameValueZero（对字符串/数组等价于严格相等）：`["n"]` 与 `"n"` 不相等，黑名单检查因此返回通过。
- JavaScript 属性访问 `obj[key]` 对非字符串 key 执行 ToPropertyKey：先 ToPrimitive（数组默认调用 `toString`），再转成字符串。单元素数组 `["n"].toString() === "n"`，所以 `config[["n"]]` 等价于 `config["n"]`；多层嵌套 `[[["n"]]]` 同样折叠成 `"n"`。
- 权限保存逻辑 `user.rights.concat(rights).filter(onlyUnique)` 会把数组元素原样存进权限列表；`onlyUnique` 用 `indexOf` 去重，同样按引用比较，不会把数组元素与已有的字符串 `"n"` 合并或剔除。
- 读取接口形如 `user.rights.map(i => ({ name: i, value: config[i] }))`：`i` 是数组时仍能读出 `config.n`，并随响应返回，形成敏感配置泄露。
- 为什么成立：检查视图把元素当“值”做严格比较，执行视图把元素当“键”做字符串化；两个视图对数组的类型转换不一致。它与参数类型混淆（HPP、qs 数组）同属“检查与使用解析不一致”，只是发生在对象键访问层。

## 触发条件

- 权限/配置黑名单用 `includes`/`indexOf`/`===` 比较用户提供的数组元素，未强制元素为字符串；
- 后续把同一元素用于对象属性访问、配置读取或字典查找（`obj[element]`）；
- 攻击者能控制 rights/roles 数组的内容与嵌套结构（如 JSON body）；
- 敏感键名已知（本例黑名单本身暴露了 `p`、`n`、`port` 是敏感键）。

## 利用步骤

1. 找到把用户提交数组元素与黑名单比较、随后又用作对象键的代码路径。
2. 确认黑名单比较是严格相等（includes/indexOf/===），数组不会被转成字符串。
3. 提交嵌套数组元素，如 `rights: [["n"]]`；外层数组长度大于 0 且每个元素都是数组，`includes` 检查通过。
4. 保存后调用读取接口（如 `/serverInfo`），服务端用 `config[["n"]]` 取值，数组被 ToString 成 `"n"`，返回敏感配置。
5. 用泄露的密钥/参数继续后续链（如构造管理员 token 或签名）。

## PoC

```js
// 校验代码
function checkRights(arr) {
  const blacklist = ["p", "n", "port"];
  for (const element of arr) if (blacklist.includes(element)) return false;
  return true;
}
checkRights([["n"]]);   // true —— ["n"] !== "n"
```

```js
// 使用代码
const config = { n: 123456789n };
config[["n"]];          // 123456789n —— ToPropertyKey(["n"]) === "n"
```

```http
POST /updateUser HTTP/1.1
Host: target
Content-Type: application/json
Authorization: Bearer <admin token>

{"color":"0xDEDBEE","rights":[["n"]]}
```

```http
GET /serverInfo HTTP/1.1
Host: target
Authorization: Bearer <admin token>
```

响应 info 中出现 `name: ["n"]`、`value: <config.n>`。

## 变体与关联

- 嵌套层级任意：`[[["n"]]]` 同样 ToString 为 `"n"`；其它可被 JSON 表达且 ToString 结果可控的结构（如空数组、数字、布尔）也可用于制造“检查值 ≠ 键值”。
- 同类不一致还包括：黑名单比较原值、业务用 `String(x)` 归一化后查表；HPP/重复参数让不同层取到不同值；大小写/编码归一化差异。
- 关联：[[web-nodejs-express-array-concat-hash-login-bypass]]（数组 toString 拼接绕过登录哈希）、[[web-nodejs-express-duplicate-query-array-json-parse-bypass]]（数组 ToString 绕过文本过滤）、[[web-generic-auth-hpp-duplicate-param-auth-data-mismatch]]（参数取值不一致）。
- 边界：若黑名单对元素先做 `String()`/`typeof` 校验、或使用 JSON 序列化后的字符串比较、或属性访问前强制字符串化并再次校验，则失效。

## 检测与防御

- 防御：对 roles/rights 元素强制类型与白名单（`typeof x === 'string'` + 正则 + 允许集合）；配置对象用 `Object.create(null)`/Map 存储，并在 `String(key)` 前做类型校验；黑名单与使用必须基于同一归一化视图。
- 检测：请求体 rights/roles 中出现数组/对象嵌套元素；配置读取接口返回的 name 字段为非字符串；同一用户权限列表出现异常结构。
- 审计：搜索 `includes(`/`indexOf(` 与 `obj[element]` 出现在同一数据流上的代码。
