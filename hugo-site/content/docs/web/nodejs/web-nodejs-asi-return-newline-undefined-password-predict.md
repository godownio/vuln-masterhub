---
id: web-nodejs-asi-return-newline-undefined-password-predict
title: Node.js 自动分号插入陷阱：return 后换行让随机口令函数返回 undefined，登录口令退化为常量 undefined1337 可静态预测
type: scenario
domain: web
path: web/nodejs
technique: js-asi-return-newline-undefined-password-predict
tags:
- nodejs
- javascript
- asi
- return-undefined
- predictable-password
- auth-bypass
- source-audit
- logic-flaw
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1408
  verified_at: '2026-12-20T06:06:31+08:00'
  notes: 已对照原文核对：generatePart1 return 后换行经 ASI 返回 undefined、generatePart2 JSFuck 常量 1337、_0x86d1 十六进制混淆 randomBytes/hex 均与原文一致；通用技术卡无版本声明。
url: /docs/web/nodejs/web-nodejs-asi-return-newline-undefined-password-predict/
draft: false
kb_aliases:
- JS 自动分号插入 ASI
- return 换行返回 undefined
- generatePart1 undefined
- undefined1337
- 随机口令失效
- Node.js 密码可预测
---

## 一句话结论

Node.js 登录服务把口令写成 `generatePart1() + generatePart2()`，其中 `generatePart1()` 的 `return` 后换了行——JavaScript 的自动分号插入（ASI）会把 `return` 当成独立语句，函数恒返回 `undefined`；而 `generatePart2()` 只是用 `!+[]` 布尔转数技巧硬编码出 `"1337"`，于是每次请求的“随机口令”都等于常量 `undefined + "1337" = "undefined1337"`，读源码即可静态算出 `?passwd=undefined1337` 通过 `==` 校验。

## 原理

- **ASI 的受限产生式**：JavaScript 规定 `return`（以及 `throw`、`break`、`continue`、后缀 `++/--`）与其后的表达式之间不允许出现换行，换行处自动补分号。`function generatePart1() { return\n { x: crypto.randomBytes(8) }[x].toString('hex'); }` 被解析为 `return;` 加一段永远执行不到的死代码，`generatePart1()` 永远返回 `undefined`。
- **拼接结果恒定**：`passwd = generatePart1() + generatePart2()`，`undefined + "1337"` 经字符串拼接强制转换得到 `"undefined1337"`；所有请求得到同一口令，随机性（熵）为 0。
- **`generatePart2()` 不是随机的**：`[+!+[]]+[!+[]+!+[]+!+[]]+[!+[]+!+[]+!+[]]+[!+[]+!+[]+!+[]+!+[]+!+[]+!+[]+!+[]]` 中 `+[]`→0、`!0`→true、`+true`→1，`true+true+true`→3，`true+...+true`（7 个）→7；数组被字符串化后拼接成 `"1337"`。这是 JS 混淆里常见的数字常量写法，在 Node REPL 求值即得 `"1337"`，不含任何随机源。
- **干扰项**：源码里 `_0x86d1=["\x68\x65\x78","\x72\x61\x6E\x64\x6F\x6D\x42\x79\x74\x65\x73"]` 只是把 `"hex"`、`"randomBytes"` 做十六进制字符串混淆；真正调用 `crypto.randomBytes(8)` 的位置在 `return` 之后的死代码里，根本不执行。表面“有密码学随机”，实际一次也没跑到。
- **为什么攻击成立**：登录比较是 `passwd == url_content.query.passwd` 的字符串比较，攻击者只需提交服务端算出的常量。一个换行就让开发者的本意（每次生成 8 字节随机 hex）完全失效，属于“随机性被逻辑缺陷抹掉”的可预测凭证问题。

## 触发条件

- Node.js 服务端登录/鉴权源码可审计（开源、泄露或可从仓库/前端推断）；
- 口令、令牌或验证码生成函数里存在 `return` 后换行的写法（或 `throw`/`break`/`++` 等可被 ASI 破坏的受限产生式），使生成结果恒为 `undefined`、`NaN` 等固定值；
- 生成结果退化为可静态推导的常量（如 `undefined` 与固定字符串拼接），且登录接口拿它和用户提交值做宽松比较；
- 服务端没有额外的一次性 token / 数据库校验等兜底。

## 利用步骤

1. 通读登录服务源码：发现 `generatePart1()` 的 `return` 与对象字面量之间隔着换行，且 `passwd = generatePart1() + generatePart2()` 后才与 `query.passwd` 比较。
2. 本地复现 ASI 行为（用 Node 写同构函数求值，或按规范推理）：`generatePart1()` 返回 `undefined`。
3. 求值 `generatePart2()` 得到 `"1337"`；确认 `undefined + "1337" === "undefined1337"`。
4. 请求登录接口：`GET /?passwd=undefined1337`，`passwd == query.passwd` 成立，响应返回目标文件（如 `flag.txt`）内容。

## PoC

```js
// 本地 Node 复现
function generatePart1() {
  return
    { x: require('crypto').randomBytes(8) }[x].toString('hex');
}
function generatePart2() {
  return [+!+[]]+[!+[]+!+[]+!+[]]+[!+[]+!+[]+!+[]]+[!+[]+!+[]+!+[]+!+[]+!+[]+!+[]+!+[]];
}
console.log(generatePart1());                    // undefined
console.log(generatePart2());                    // "1337"
console.log(generatePart1() + generatePart2());  // "undefined1337"
```

```
GET /?passwd=undefined1337 HTTP/1.1
Host: target
```

（原文附演示：`document.write(test()); document.write(test1());` 输出两个 `undefined`，其中 `return` 后换行 / `return;` 均返回 undefined。）

## 变体与关联

- **同族 ASI 陷阱**：`return` 后接以 `(`、`[`、`+`、`-`、`/` 开头的新行会把表达式与下一行连起来改变语义；`throw` 后换行、`break`/`continue` 后换行、后缀 `++/--` 后换行同样会被 ASI 截断。
- **同类“随机性失效”场景**：`crypto.randomBytes`/`Math.random` 结果被丢弃、固定种子或时间戳种子使口令/令牌可预测，均让凭证熵归零；可对照 web/generic/auth 中“随机数/口令可预测”“弱随机种子”类卡片与 web/nodejs 下相关登录绕过卡。
- **混淆常量识别**：`[+!+[]]`、`!+[]+!+[]` 这类 JSFuck 风格数字构造只是常量，逆向时直接复制到控制台求值，不要误当运行时计算。
- **同级写法**：`return` 后接 `({...})` 必须同行；把对象字面量包在括号里且与 `return` 同行才能返回对象——写成 `return {...}` 同行不带括号则会被解析为代码块/标签语句而得到 `undefined`，这是另一种常见口径。

## 检测与防御

- 代码审阅/SAST 检查 `return` 后换行：ESLint `semi`、`no-unreachable` 能报出 `return` 后的死代码；Prettier 等格式化工具会把 ASI 敏感写法显式化。
- 口令生成函数要有单元测试断言返回值满足预期（类型为字符串、长度/字符集正确、非 `undefined`），并在拼接前显式校验 `typeof part === 'string'`，否则直接抛错。
- 避免 `passwd` 这类未声明全局变量的隐式赋值；登录比较使用严格比较并先校验输入类型/长度。
- 监控：同一口令在多源 IP 秒级成功登录，或请求参数中出现 `undefined`、`NaN` 等异常字面量。
