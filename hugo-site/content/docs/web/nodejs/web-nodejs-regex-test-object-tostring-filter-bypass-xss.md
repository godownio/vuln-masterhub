---
id: web-nodejs-regex-test-object-tostring-filter-bypass-xss
title: Express JSON 传数组/对象让 /[<>]/ 正则过滤失效：RegExp.test(对象) 按 [object Object] 判定，存库转字符串后还原存储型 XSS
type: scenario
domain: web
path: web/nodejs
technique: regex-test-object-tostring-json-array-filter-bypass
tags:
- nodejs
- express
- json
- filter-bypass
- type-juggling
- tostring
- regex
- xss
- stored-xss
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:47:04+08:00'
  notes: '已对照原文全文与图03核对：title/content 对 < > 过滤、传字典（对象）即可绕过、控制台 /[<>]/.test({"a":"<"}) → false（图03）、express 表单提交只能传数组、需 Content-Type: application/json、示例 {"title":"a","content":["a",[{"w":"<a>zzm</a>"}]]}、入库转可打印字符串 payload 不受影响、最终 exp 闭合 script 并引入 base 标签（后续 javascripts/notes.js 读 /admin/flag），均与原文一致。未验证点：未复跑题目；原文的 CSP/base 绕过部分按团队判重已 reject 不另建卡，本卡仅在步骤/关联提及。dedup 候选（Express 对象 ToString 系列、bson Symbol）均 related/new 非同链。'
url: /docs/web/nodejs/web-nodejs-regex-test-object-tostring-filter-bypass-xss/
draft: false
kb_aliases:
- 正则 test 对象绕过
- '[object Object] 绕过字符过滤'
- JSON 数组绕过 XSS 过滤
- title content 传对象绕过
- Content-Type application/json 过滤绕过
- JS 类型混淆 绕过黑名单
---

## 一句话结论

Express 笔记服务的服务端用类似 `/[<>]/.test(title)` 的黑名单拒绝 `<>`：当字段来自 `application/json` 请求体、是数组或对象时，`RegExp.test` 会先把它 ToString 成 `[object Object]`（或数组元素拼接）→ 不含 `<>` → 过滤放行；存库时对象又被转成可打印字符串，`<a>...` 等 HTML 原样保留，在页面渲染时成为存储型 XSS。

## 原理

- **JS 隐式 ToString**：`RegExp.prototype.test(obj)` 把参数转成字符串再匹配。普通对象 → `"[object Object]"`，没有 `<`/`>` → 正则不匹配，`test` 返回 false（文章控制台验证：`/[<>]/.test({'a':'<'})` → `false`）。
- **Express body parser 的类型面**：urlencoded 表单只能产出字符串/数组；`Content-Type: application/json` 可以产出任意嵌套对象/数组（`content: ["a",[{"w":"<a>zzm</a>"}]]`）。
- **入库时还原**：文章说明"存入数据库时会将字典转化为可打印字符串形式，payload 不会受到影响"——对象被序列化/拼接成字符串后，嵌套结构里的 `<a>zzm</a>` 依然存在，渲染时被当成 HTML 输出。
- 所以"服务端有字符黑名单"不等于安全：过滤针对的是字符串语义，输入却给了另一种类型。

## 触发条件

- 服务端过滤直接对用户可控字段做 `regex.test(x)`/`x.match(...)`/`x.includes('<')`，未先做类型校验或 `String(x)`。
- 请求可发 JSON（Express json middleware 启用），字段能传数组/对象。
- 存库或渲染时对象会被转成字符串且输出未转义。

## 利用步骤

1. 读源码/测试确认 title、content 等字段有 `<>` 黑名单过滤（正常字符串含 `<` 会被拒）。
2. 改用 `Content-Type: application/json` 提交嵌套数组/对象，payload 放在对象值里。
3. 服务端 `test(对象)` 得到 false，过滤放行；入库转字符串后 payload 保留。
4. 页面渲染时注入的 HTML/脚本执行（若还有 CSP，再配合 base 标签等绕过）。

## PoC

```json
{"title":"a","content":["a",[{"w":"<a>zzm</a>"}]],"_csrf":"zEZvdIw1-6MDIMRPH3de_9mqEP_UygALE6t0"}
```

```javascript
// 控制台验证过滤对对象失效
/[<>]/.test({'a': '<'})   // false
```

## 变体与关联

- 变体：同一类"对象 ToString 绕过"还有对象拼进哈希比较（`web-nodejs-express-object-tostring-md5-equal-bypass`）、JSON 同名参数数组拼接（`web-nodejs-express-duplicate-query-array-json-parse-bypass`）、BSON Symbol 的 toString 不一致（`ctf-web-bson-bsontype-symbol-tostring-validation-bypass`）；本卡的落点是字符黑名单 + 存储型 XSS。
- 关联：[[web-generic-xss-csp-nonce-base-uri-relative-script]]（XSS 之后再借 `<base>` 绕 CSP 加载外域脚本）。
- 边界：服务端若先 `String(x)`/`JSON.stringify(x)` 再过滤、或校验字段必须是 string，则绕过不成立；数组元素的 toString 取决于元素类型，嵌套对象最稳。

## 检测与防御

- 防御：过滤前做类型校验（`typeof x === 'string'`）与字段 schema；再对 `JSON.stringify(x)`/`String(x)` 后匹配；输出按上下文转义（HTML entity）；关键页面加 CSP 且设 `base-uri 'none'`。
- 检测：API 请求字段出现与 schema 不符的数组/对象嵌套；告警并记录。
- 响应：检查已有存量数据中是否已被写入 HTML/脚本。
