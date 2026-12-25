---
id: web-nodejs-prototype-pollution-dotted-key-command-table-lookup-exec
title: 点号路径 KV 接口污染 Object.prototype 后任意键查命令表：/execute 以用户键读取白名单对象命中继承属性即 execSync
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: dotted-key-proto-pollution-command-table-dynamic-lookup-exec
tags:
- nodejs
- prototype-pollution
- child-process
- execsync
- kv-store
- command-table
- rce
- express
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:30:44+08:00'
  notes: 已对照原文源码与图04/05核对：/set 点号逐段建对象，__proto__.qwe 写入 Object.prototype(本地调试 store[text] 成功、图04 返回OK)；/execute?cmd=qwe 的 cmds[key] 沿原型链命中继承属性并 execSync(图05 回显flag)；PoC 与原文一致，标题/别名/正文无比赛名与flag值，未设版本。与 for-in 枚举卡 sink 形态确不同，dedup 推荐 new 成立。
url: /docs/web/nodejs/prototype-pollution/web-nodejs-prototype-pollution-dotted-key-command-table-lookup-exec/
draft: false
kb_aliases:
- __proto__.qwe 污染命令表
- 任意键查表命中继承属性
- KV store 原型链污染
- cmds[key] execSync
- 点号拆分 KV 污染
- 动态键查表原型链
---

## 一句话结论

当 Express 的 KV 存储接口把 `key` 按 `.` 拆段逐级建对象并赋值时，`__proto__.qwe` 这类键会沿 `__proto__` 走到 `Object.prototype` 并把值写上去；随后 `/execute?cmd=<键>` 用用户提供的键去一个普通对象命令表里做 `cmds[key]` 动态查表，查表会沿原型链找到被污染的继承属性（其值为攻击者命令），直接传给 `execSync` 执行即 RCE。

## 原理

- **污染入口**：`/set` 路由对 `key.split('.')` 逐段执行 `if (!current[key]) current[key] = {}; current = current[key];`，最后一段赋值。传入 `key="__proto__.qwe"` 时，第一段 `__proto__` 读取 `store` 的原型（`Object.prototype`），最后一段把 `value` 写到 `Object.prototype.qwe` 上。
- **动态查表 sink**：`cmds` 是普通对象字面量（`{getsource:..., test:...}`），原型同样是 `Object.prototype`。`/execute` 路由执行 `const key = req.query.cmd; const cmd = cmds[key]; execSync(cmd)`。当 `cmd=qwe` 时，`cmds.qwe` 自身不存在，但原型链上存在被污染的 `qwe`，于是 `cmds[key]` 返回攻击者写入的命令字符串。
- **为什么成立**：JavaScript 属性读取对普通对象会沿原型链查找（`in` 与直接取值都会命中继承属性）；`execSync` 对传入字符串不做命令与参数区分，整串交给 shell；污染与执行发生在同一 Node 进程（Express 单进程）。
- **与 for-in 枚举型污染的区别**：本卡不依赖遍历命令表，而是攻击者主动用一个“白名单里不存在的键”去查表，靠原型链兜底命中；即使代码用 `Object.keys`/自有属性过滤遍历，只要存在“用户键直接查表”的 sink 仍然会命中。
- **边界**：若命令表用 `Object.create(null)`、`Map`、或查表前做 `Object.prototype.hasOwnProperty.call(cmds, key)` 校验，攻击失效；若 KV 写入拒绝 `__proto__`/`constructor`/`prototype` 段，或使用 `Map` 存储，污染入口失效；`execSync` 换成参数化 `spawn` 且不过 shell 时影响降低。

## 触发条件

- Node.js/Express 应用存在“按点号路径写嵌套对象”的 KV 接口（键名用户可控），且未屏蔽 `__proto__`/`constructor`/`prototype` 段。
- 存在用用户提供的键对普通对象做动态查表、并把结果交给 `execSync`/`exec`/`spawn(shell)` 的端点。
- 污染与执行在同一进程内，两个接口都可从外部访问。

## 利用步骤

1. `POST /set`，JSON 体 `{"key":"__proto__.qwe","value":"cat /f*"}`；服务端返回 OK，表示已写入 `Object.prototype.qwe`。
2. `GET /execute?cmd=qwe`；`cmds["qwe"]` 沿原型链取到命令字符串，`execSync` 执行。
3. 用 `ls / -alh`、`cat /*flag*` 等命令探测与取文件；需要观察回显时端点已把 `execSync().toString()` 返回。

## PoC

```bash
# 1) 污染 Object.prototype.qwe（点号路径逐段建对象）
curl -s -X POST http://target/set -H 'Content-Type: application/json' \
     -d '{"key":"__proto__.qwe","value":"cat /f*"}'
# {"message":"OK"}

# 2) 用不存在的键 qwe 查命令表，命中继承属性
curl -s 'http://target/execute?cmd=qwe'
```

## 变体与关联

- 同目录既有卡 [[web-nodejs-prototype-pollution-forin-inherited-command-exec]]：该卡依赖 `for...in` 枚举继承键后执行；本卡是“用户任意键动态查表”，二者 sink 形态与修复方式不同（前者需要枚举过滤，后者必须做自有属性校验/原型空对象）。
- 污染入口的库/写法变体见 [[web-nodejs-prototype-pollution-library-sinks]]（merge/lodash.set/undefsafe 等）；点号路径手写赋值的入口与其同源。
- 通用修复思路参考 [[web-nodejs-prototype-pollution-merge-json-parse]]、[[web-nodejs-prototype-pollution-filter-bypass]]。
- 边界：`Object.create(null)`/`Map`、hasOwnProperty 校验、屏蔽危险键段时会失效。

## 检测与防御

- **检测**：请求体出现 `__proto__`/`constructor`/`prototype` 键；`/execute` 等端点用查询参数键查表并伴随 `execSync`；进程内 `Object.prototype` 出现非预期可枚举键导致其它对象行为异常。
- **修复**：KV 写入拒绝危险键段或改用 `Map`；命令表用 `Object.create(null)` 建立；动态查表前用 `Object.prototype.hasOwnProperty.call(cmds, key)` 校验自有属性；`execSync` 改为固定命令映射 + `spawn` 参数数组，避免把查表结果当 shell 命令。
