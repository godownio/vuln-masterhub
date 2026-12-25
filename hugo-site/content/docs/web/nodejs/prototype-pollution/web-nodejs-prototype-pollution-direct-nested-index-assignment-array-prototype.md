---
id: web-nodejs-prototype-pollution-direct-nested-index-assignment-array-prototype
title: 应用自写二维下标赋值原型链污染：matrix[row][col]=data 且 row/col 可控，row='__proto__' 写 Array.prototype，所有数组实例继承 admintoken
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: prototype-pollution-direct-nested-index-assignment
tags:
- nodejs
- javascript
- prototype-pollution
- array-prototype
- index-assignment
- auth-bypass
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:11:50+08:00'
  notes: 已对照原文核对：matrix[client.row][client.col]=client.data、row/col/data 来自网页 JSON 参数、user 与 matrix 同为 Array、md5(querytoken)==md5(user.admintoken) 校验与 b["__proto__"]["admintoken"] 控制台演示一致；row="__proto__" 的最终 payload 原文称可由此构造而未明写，卡内据演示推得并标注 confidence medium；比赛名/作者/源码链接未入卡；未实测。
url: /docs/web/nodejs/prototype-pollution/web-nodejs-prototype-pollution-direct-nested-index-assignment-array-prototype/
draft: false
kb_aliases:
- matrix[row][col] 原型链污染
- 二维下标赋值原型污染
- row __proto__ col admintoken
- 数组实例继承污染属性
- 自写下标赋值 sink
- obj[key1][key2]=value 原型污染
---

## 一句话结论

当应用把用户提交的 row/col/data 直接写成 `matrix[row][col] = data` 这类二维下标赋值时，传入 `row="__proto__"`、`col="admintoken"`、`data=<值>` 会把值写进 `matrix` 的原型（`matrix` 是数组时即 `Array.prototype`），之后所有数组实例（如 `user`）都沿原型链继承 `admintoken`；若校验逻辑读 `user.admintoken`（例：要求 md5(querytoken) 与 md5(user.admintoken) 相同），即可用污染值通过。

## 原理

- **`__proto__` 是对象的原型访问器**：`matrix["__proto__"]` 就是 `matrix` 的原型对象；`matrix` 为数组时是 `Array.prototype`，为普通对象时是 `Object.prototype`。再对它的属性赋值 `matrix["__proto__"]["admintoken"] = data` 等于 `Array.prototype.admintoken = data`。
- **共享原型**：所有数组实例（`[]`、`new Array`）都继承 `Array.prototype`，所以即使 `user` 从未被直接赋值，`user.admintoken` 也能读到污染值；`in` 运算符和直接属性读取都会沿原型链查找。
- **这里的 `__proto__` 是用户传入的值而不是 JSON 键**：`row` 来自请求参数，直接字符串 `"__proto__"` 就能作下标，不需要 `JSON.parse` 保留自有键那一套前提。
- **前提**：应用对 row/col 不做白名单或类型校验（本例 row、col 来自网页 JSON 参数 `{"row":1,"col":"1","data":"X"}`）；同理 `row="constructor"`、`col="prototype"` 等路径观感上也值得尝试。
- **下游危害**：所有「读取未定义自有属性」的地方都会拿到污染值——鉴权字段（admintoken、isAdmin、login）、配置项、模板选项等。本例的校验是 `md5(querytoken) == md5(user.admintoken)`，把 admintoken 设成自己掌握的值、querytoken 传同一个值即可满足。
- **原文控制台演示**：`b=[]; b["__proto__"]["admintoken"]="ccda"; a=[]; a.admintoken` 返回 `"ccda"`——证明数组之间共享污染属性。

## 触发条件

- 服务端存在形如 `obj[userKey1][userKey2] = userValue` 的下标赋值，key 与 value 都来自请求；
- `obj` 为数组或普通对象，能沿 `__proto__` 走到共享原型；
- 后续业务代码读取某「实例上未定义」的属性做权限/校验判断，且不会用 `hasOwnProperty` 拦截。

## 利用步骤

1. 在源码里找形如 `matrix[row][col] = data` 的赋值，确认 row/col/data 来自请求（本例为网页 JSON 参数）。
2. 构造污染请求：`{"row":"__proto__","col":"<目标属性>","data":"<目标值>"}`。
3. 发送后值写入 `Array.prototype`（或 `Object.prototype`），所有实例继承。
4. 按业务校验构造后续请求：本例要求 md5(querytoken) 与 md5(user.admintoken) 相同——把 admintoken 设成已知值 `T`，再让 querytoken 也等于 `T`（或取 md5 碰撞）。
5. 验证响应（flag/越权结果）。

## PoC

```javascript
// 服务端漏洞 sink 示意
matrix[req.body.row][req.body.col] = req.body.data;

// 污染请求
// {"row":"__proto__","col":"admintoken","data":"myvalue"}

// 之后任意数组实例（如 user）：
user.admintoken            // -> "myvalue"（继承自 Array.prototype）
```

说明：仅用于授权测试/竞赛环境。

## 变体与关联

- 关联 [[web-nodejs-prototype-pollution-merge-json-parse]]：递归 merge 函数把 `__proto__` 关键进原型；本卡是应用自己写的双层下标赋值，无须 merge 库。
- 关联 [[web-nodejs-prototype-pollution-set-value-admin-property-check-bypass]]：set-value 点号路径（`constructor.prototype.x`）污染；本卡是方括号下标 `["__proto__"]["x"]`。
- 关联 [[web-nodejs-prototype-pollution-qs-inherited-ip-validation-bypass-command-injection]]：`ping[__proto__][ip]` 由 qs 解析写入 Object.prototype 并绕过 `Object.keys` 校验；本卡是应用直接做下标赋值。
- 关联 [[web-nodejs-prototype-pollution-inherited-auth-flag-bypass]]：下游同为「未定义鉴权字段继承真值」。
- 变体：`row="constructor"` 再走 `prototype`；`col` 用 `__proto__` 时 `matrix[row]["__proto__"]` 取到原型对象后再改其属性；多层下标（`a[b][c][d]`）同理。
- 边界：键做了白名单/数字校验、或用 `Object.create(null)`/`Map`、`hasOwnProperty` 校验时会失效。

## 检测与防御

- 检测：请求参数出现 `__proto__`、`constructor`、`prototype` 作为下标值；对象原型被修改（`Object.prototype` 属性异常增多）；业务读取到不应存在的字段。
- 防御：键使用白名单或强制类型（如 parseInt）；用 `Object.create(null)`/`Map` 存储用户键；`Object.freeze(Object.prototype)` / `Object.freeze(Array.prototype)`；校验用 `Object.prototype.hasOwnProperty.call(obj, k)`；升级相关库并在解析层剥离 `__proto__`/`constructor`/`prototype`。
