---
id: web-nodejs-prototype-pollution-express-validator-sanitizer-lodash-set-path-bypass
title: express-validator 6.6.0 + lodash<4.17.17 原型链污染：sanitizer 用 _.set 写回 req[body]，畸形键 `[""].__proto__["x"]` 绕过同名键阻断并用嵌套对象控制写入值
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: express-validator-sanitizer-lodash-set-prototype-pollution
tags:
- nodejs
- express
- express-validator
- lodash
- prototype-pollution
- sanitizer
- web
cve: []
severity: high
confidence: high
affected_versions: lodash < 4.17.17（原文测试环境 express-validator 6.6.0 + lodash 4.17.16）
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V967
  verified_at: '2026-11-20T07:14:48+08:00'
  notes: 已对照原文全文与关键图19/25/28/29/30/31核对：select-fields expandPath 的 segments.reduce 重建（含 . 的段包成 ["..."]，图19）、expandField 的 _.get 取值语句（图25）、lodash _baseGet castPath 取值（图28/29）、path ['a','__proto__','test'] 取到 testvalue（图30）、最终 Object.__proto__.test='testvalue'（图31）均与卡一致；比赛 payload 与原文一致。affected_versions 按原文明确 lodash<4.17.17 设置（express-validator 6.6.0 为原文测试环境）。dedup 因索引未含本卡自身未命中（未跑 index），已用 grep 确认知识库无其它 express-validator 卡，top 候选 qs/set-value/library-sinks 等均为不同链。未复现。
url: /docs/web/nodejs/prototype-pollution/web-nodejs-prototype-pollution-express-validator-sanitizer-lodash-set-path-bypass/
draft: false
kb_aliases:
- express-validator 原型链污染
- body('*').trim 污染
- select-fields _.set 污染
- lodash.set 4.17.17 以下
- 畸形键绕过同名键
- Express 请求体原型污染
---

## 一句话结论

express-validator 的 sanitizer（如 `body('*').trim()`）在 select-fields 阶段把请求键重建成路径 `path`，再用 `_.set(req[location], path, newValue)` 写回；当依赖 `lodash < 4.17.17` 时 `_.set` 可污染原型。直接传 `{"__proto__[test]":"123 "}` 会失败；把键写成 `"].__proto__["test` 使路径变为 `[""].__proto__["test"]`（castPath 后 `['','__proto__','test']`）即可绕过同名键阻断，再构造 `"a":{"__proto__":{"test":"<值>"}}` 让 `_.get` 取到受控值，最终把 `<值>` 写进 `Object.prototype`（原文演示 `Object.prototype.test='testvalue'`，比赛题中污染 `info.system_open` 通过登录分支读 flag）。

## 原理

- **sanitizer 流程**：`body('*').trim()` → `check.js` 创建 middleware/runner → `SanitizersImpl` 把每个过滤器经 `addStandardSanitization` 包成 `Sanitization` context-item，`builder.addItem` 压入 `context.stack` → `ContextRunnerImpl.run()` 遍历 `context.stack` 逐个执行 `run`。
- **路径重建**：`select-fields.js` 的 `expandField/expandPath` 用 `segments.reduce` 把键重建成路径字符串：键段中含 `.` 时包成 `["<段>"]`，纯数字时写 `[<段>]`，否则按 `.` 连接。因此键 `"].__proto__["test` → `[""].__proto__["test"]`；键 `a"].__proto__["test` → `["a"].__proto__["test"]`，`castPath` 后分别为 `['','__proto__','test']` 与 `['a','__proto__','test']`。
- **取值**：`const value = path === '' ? req[location] : _.get(req[location], path);` → sanitizer 处理后得到 `newValue`；`_.set(req[location], path, newValue)` 写回。
- **为什么直接 `__proto__[test]` 失败**：原文实测，`_.set` 的目标对象（`req.body`）中存在与路径同名的字面键时污染不生效；改用带引号的畸形键后，路径首段变为空字符串（或 `a`），与原字面键不再同名，`_.set` 会在路径上新建中间对象，再经 `__proto__` 取到 `Object.prototype` 并把最后一个键写上去。
- **为什么第一次污染是空值**：畸形键处理后的路径在 body 中不存在，`_.get` 返回 `undefined`，`Sanitization.run` 里 `toString()` 后变成空字符串，于是原型属性被写成 `''`。
- **如何控制写入值**：同时提供 `"a":{"__proto__":{"test":"testvalue"}}`，并对畸形键 `a"].__proto__["test` 走 `_.get(body, ['a','__proto__','test'])`——JSON.parse 会为 `a` 创建名为 `__proto__` 的自有数据属性，按路径逐层取值可取到攻击者提供的 `testvalue`，从而让写入原型的值可控。
- **版本条件**：express-validator 依赖的 lodash 最低为 4.17.15，lodash 在 4.17.17 以下存在 `_.set` 相关原型链污染；`npm install` 即会告警。

## 触发条件

- 使用 express-validator（原文 6.6.0）且解析 JSON/urlencoded 请求体（`express.json()` / `express.urlencoded({extended:true})`）。
- 应用对请求体做了通配 sanitizer（如 `body('*').trim()`），使任意键都进入 select-fields 路径重建与 `_.set` 写回。
- 依赖的 lodash < 4.17.17。
- 应用存在依赖原型属性判断的敏感逻辑（如 `info.system_open == "yes"` 才读 flag）。

## 利用步骤

1. 确认入口存在通配 sanitizer，且 `npm ls lodash` 版本 < 4.17.17。
2. 用畸形键尝试污染并观察：直接 `{"__proto__[test]":"123 "}` 通常不生效；`{"\"].__proto__[\"test":"123 "}` 会把 `Object.prototype.test` 写成空串（验证污染可达）。
3. 控制写入值：发送 `{"a":{"__proto__":{"test":"testvalue"}},"a\"].__proto__[\"test":222}`，`_.get` 取到 `testvalue`，最终 `Object.prototype.test === 'testvalue'`。
4. 把目标属性换为业务判断字段（如 `system_open`），配合正常字段通过校验，触发依赖原型值的分支。

## PoC

```json
{"a": {"__proto__": {"test": "testvalue"}}, "a\"].__proto__[\"test": 222}
```

```json
{"password": "D0g3_Yes!!!", "a": {"__proto__": {"system_open": "yes"}}, "a\"].__proto__[\"system_open": "yes"}
```

说明：第一条用于验证任意属性污染（`Object.prototype.test` 变为 `testvalue`）；第二条是比赛题中污染 `info.system_open` 通过 `system_open == "yes"` 判断读取 flag 的形态。键内引号在 JSON 中需转义。

## 变体与关联

- [[web-nodejs-prototype-pollution-library-sinks]]：lodash.set/merge/zipObjectDeep 等 sink 清单与版本，本卡是其“express-validator 应用层触发链 + 路径重建绕过”的具体实例。
- [[web-nodejs-prototype-pollution-lodash-ejs-escapefunction-rce]]：lodash 污染后的另一个落点（EJS escapeFunction）可将污染升级为 RCE。
- [[web-nodejs-prototype-pollution-set-value-admin-property-check-bypass]]：同类“污染原型使业务判断恒真”的利用思路。
- 变体：`_.get` 侧的取值控制也可用其它已存在的对象路径（不限于 `a`）；若目标使用 `body('field')` 精确字段而非通配，需要该字段名可控或存在用户可控的嵌套键处理。

## 检测与防御

- 检测：请求体中出现 `__proto__`、`constructor`、`prototype` 或含 `"].__proto__[` 等畸形键；`Object.prototype` 出现业务无关属性；express-validator 调用后 `req.body` 结构异常。
- 防御：升级 lodash ≥ 4.17.17 与 express-validator；对请求键做白名单/拒绝 `__proto__`/`constructor` 段；使用 `Object.create(null)` 或冻结 `Object.prototype`；不要把通配 sanitizer 用作全量键处理。
