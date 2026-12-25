---
id: ctf-web-express-query-param-object-tostring-catch-flag
title: Express 查询参数对象化触发 catch：username[toString] 使字符串拼接抛 TypeError，错误分支 sendFile 返回 flag
type: scenario
domain: ctf
path: ctf/web
technique: express-qs-object-tostring-typeerror-catch-flag
tags:
- ctf
- web
- nodejs
- express
- js
- qs
- typeerror
- parameter-pollution
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1038
  verified_at: '2026-12-10T10:34:29+08:00'
  notes: 已对照原文与全部19图核对；Javascript Puzzle源码与qs括号参数对象化→ToPrimitive TypeError→catch sendFile(flag.txt)推导正确，卡中说明toString为不可调用值符合JS规范；未读图已由本次补读（图13-15等为Art Contest，与本卡无关）
url: /docs/ctf/web/ctf-web-express-query-param-object-tostring-catch-flag/
draft: false
kb_aliases:
- Javascript Puzzle
- Javascript Puzzle
- qs 括号参数对象化
- toString 非函数 TypeError
- catch 分支泄 flag
- 参数污染触发异常
---

## 一句话结论

当 Express 应用把 `req.query.username` 直接用于字符串拼接、并在 `catch` 里返回敏感文件（flag）时，攻击者用 qs 括号语法 `?username[toString]=x` 把 `username` 从字符串变成"自带字符串型 toString 属性的对象"；`'Hello ' + username` 做 ToPrimitive 时 `toString` 不可调用、`valueOf` 返回对象，抛出 `TypeError: Cannot convert object to primitive value`，被 `catch` 捕获后执行 `res.sendFile(flag.txt)`，从而不依赖任何注入拿到 flag。

## 原理

- **漏洞代码形态**：路由 `app.get('/', ...)` 中 `const username = req.query.username || 'Guest'; const output = 'Hello ' + username; res.send(output);`，`catch (error) { res.sendFile(__dirname + '/flag.txt') }`——把"任意异常"当作读取 flag 的入口。
- **qs 括号语法把参数变成对象**：Express 4 默认 `query parser` 为 extended（使用 `qs` 库），`?username[toString]=x` 解析为 `req.query.username = { toString: 'x' }`（普通对象，自有属性 `toString` 是字符串而非函数）。
- **字符串拼接的 ToPrimitive 流程**：`'Hello ' + username` 对对象执行 ToPrimitive（hint=default）：先 `GetMethod(obj, "toString")`，得到字符串 `'x'` 不可调用，跳过；再 `GetMethod(obj, "valueOf")`，继承的 `Object.prototype.valueOf` 返回对象本身，不是原始值；两步都失败 → 抛 `TypeError: Cannot convert object to primitive value`。
- **为什么能拿 flag**：该 TypeError 在 `try` 块内抛出，`catch` 无条件 `sendFile` flag；异常路径与正常输出共用同一路由，攻击面只是参数类型的可控性。
- **边界**：若 `username` 被强制 `String()`、模板字符串 `${}`（同样 ToPrimitive 但可由 Symbol.toPrimitive 控制）、或 catch 只返回错误信息，则无效；若 Express 配置 `query parser: 'simple'`（不解析括号）或使用了自定义 parser，也不会对象化。

## 触发条件

- Express（默认 extended query parser/qs）应用，路由从 `req.query` 取值后直接进行字符串拼接或其它需要原始值的运算。
- `catch` 中存放敏感操作（返回 flag 文件、管理功能、调试信息）。
- 攻击者可发送任意查询串（`?username[toString]=...`）。
- 目标未对 `req.query` 值做类型校验/白名单。

## 利用步骤

1. 阅读源码，确认 `try` 内对 query 参数做拼接、`catch` 返回 flag 文件。
2. 构造 `GET /?username[toString]=x`（也可试 `username[valueOf]=x`、`username[toString][x]=1` 等变体；具体取决于 qs 解析结果使属性为不可调用值）。
3. 观察响应：拼接抛 TypeError 进入 catch，返回 `flag.txt` 内容（原文截图 `Hello` 正常、报错路径返回 flag）。

## PoC

```http
GET /?username[toString]=x HTTP/1.1
Host: target
```

```javascript
// 服务端等价代码
const username = req.query.username || 'Guest';
try {
  const output = 'Hello ' + username;   // username = { toString: 'x' } -> TypeError
  res.send(output);
} catch (error) {
  res.sendFile(__dirname + '/flag.txt'); // 任意异常即返回 flag
}
```

## 变体与关联

- 变体：`username[valueOf]=x`（自有 valueOf 非函数）、`username[Symbol.toPrimitive]`（qs 无法直接设置 Symbol）；把参数换成 `req.query[name]` 在数组/对象场景下的其他隐式转换（`Number(...)`、`parseInt`、`JSON.parse` 前的拼接）。
- 关联：原型链污染/参数污染类（qs 嵌套对象）在 Node.js 侧的经典议题；本卡不是污染原型，而是利用「类型混淆 + 异常分支」。
- 与 catch-as-feature 类逻辑缺陷同族：错误处理分支若承担敏感功能，任何可触发的异常都是"认证"。
- 同类 CTF 题（Javascript Puzzle）以最小代码展示该点；实际应用中应关注 Express 路由中 `req.query`/`req.body` 的类型假设。

## 检测与防御

- 代码：对 `req.query` 值做 `typeof === 'string'` 校验或 `String()` 归一化；不要把 flag/敏感操作放在 catch；使用模板字符串时同样校验类型。
- 配置：Express `app.set('query parser', 'simple')` 或自定义严格 parser，禁止括号对象化。
- 测试：安全测试中用 `?param[toString]=x`、`?param[valueOf]=x`、`?param[]=x` 探测类型混淆导致的异常/行为差异。
- 监控：同一路由大量异常/400 响应与 flag 文件读取行为的关联告警。
