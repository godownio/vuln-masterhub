---
id: web-generic-xss-js-global-object-bracket-property-comment-concat-bypass
title: XSS 过滤器绕过：用 self/window/top/parent 全局对象方括号属性访问替代 document.cookie 点号写法，穿插注释与拼接/十六进制转义绕过关键字黑名单
type: scenario
domain: web
path: web/generic/xss
technique: xss-filter-js-global-object-bracket-comment-concat-bypass
tags:
- xss
- waf-bypass
- javascript
- global-variable
- bracket-notation
- hex-escape
- comments
- blacklist
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1308
  verified_at: '2026-12-15T21:04:52+08:00'
  notes: 已对照原文与17张图核对：过滤对照表（document.cookie 等 block，window[document][cookie] 等 pass）、注释穿插 lab solved（asd';self[/*foo*/"alert"/*bar*/](...)）、拼接与十六进制转义（self["\x61\x6c\x65\x72\x74"] 弹窗、hex lab solved）、eval+atob 动态插 script；未复跑。
url: /docs/web/generic/xss/web-generic-xss-js-global-object-bracket-property-comment-concat-bypass/
draft: false
kb_aliases:
- JavaScript 全局变量绕过 XSS 过滤器
- self['alert'] 方括号访问
- window["document"]["cookie"]
- 注释拆分绕过 XSS 过滤
- 十六进制转义绕过 alert
- 字符串拼接绕过 XSS WAF
- global variable xss filter bypass
---

## 一句话结论

反射/存储型 XSS 的注入点在 JavaScript 字符串或 JS 代码上下文时，过滤器常以正则封禁 `document.cookie`、`alert()` 等字面量（示例 `/document[^\.]*.[^\.]*cookie/`）。浏览器里 `self`/`window`/`this`/`top`/`parent`/`frames` 都指向全局作用域，属性与函数都能用方括号下标访问：`window["document"]["cookie"]`、`self["alert"](...)`、`self["ale"+"rt"]`、`self["\x61\x6c\x65\x72\x74"]`，还能在 token 间插注释 `(/* this is a comment */self/* foo */)[/*bar*/"alert"/**/]("yo")`——源码不出现被禁的连续字面量与 `document.cookie` 点号写法，运行时行为与 `alert(document.cookie)` 完全等价，可直接打穿过滤并在反射型 XSS 靶场通关。

## 原理

- **全局对象别名**：浏览器中未限定的全局标识符解析到 window；`Window.self` 只读属性以 WindowProxy 返回窗口自身（Window 上下文 `self === window.self`，Worker 上下文解析为 `WorkerGlobalScope.self`）；`window`、非 strict 下的 `this`、`top`、`parent`、`frames` 同样可触达全局与 document。原文列出的入口：`self`、`_self`、`this`、`top`、`parent`、`frames`（外加 `window`）。
- **方括号属性访问与点号等价**：`obj.document` ≡ `obj["document"]`，`obj.alert(...)` ≡ `obj["alert"](...)`。黑名单正则按字面连续匹配：`document.cookie` 被拦，但 `window["document"]["cookie"]` 中 document 与 cookie 被引号+方括号隔开、`.` 也不出现，正则不命中（对照表：document.cookie / document%20.%20cookie / document/*foo*/./*bar*/cookie 都被 block；window["document"]["cookie"]、window["alert"](window["document"]["cookie"])、self[/*foo*/"alert"](self[document/*bar*/["cookie"]]) 都是 pass）。
- **注释穿插**：JS 词法允许在 token 间任意插 `/*...*/`，`self/* foo */[...]`、`(/* this is a comment */self/* foo */)[/*bar*/"alert"/**/]("yo")` 等价于 `self["alert"]("yo")`，可打断连续字面量或让正则失配。
- **字符串拼接与十六进制转义**：`"ale"+"rt"`、`"doc"+"ument"` 运行时得到原串；小于 256 的字符可用 `\xHH` 转义（`\x61\x6c\x65\x72\x74` = alert，`console.log("\x68\x65\x6c\x6c\x6f\x2c\x20\x77\x6f\x72\x6c\x64\x21")` 输出 hello, world!）。`self["\x61\x6c\x65\x72\x74"]("foo")` 弹窗 foo；lab 通过载荷 `asd';self["\x61\x6c\x65\x72\x74"](self["\x64\x6f\x63\x75\x6d\x65\x6e\x74"]["\x63\x6f\x6f\x6b\x69\x65"])//`。
- **为什么成立**：过滤器在源码层按字符/正则匹配，JS 引擎在运行期按语义求值；全局别名、方括号、注释、拼接、转义都是语法等价形式，字面黑名单无法枚举。

## 触发条件

- 用户输入反射或存储进 JS 上下文（如 `var message = 'Hello '+name;` 的引号字符串内或代码位），可闭合字符串（`';`）并接 JS 语句。
- 过滤/防火墙用正则或字符串黑名单封禁关键字或点号写法（如 `document.cookie`、`alert`、`/document[^\.]*.[^\.]*cookie/`），却不过滤 `[` `]`、引号、注释、反斜杠等构造手段，也没做上下文输出编码。
- 浏览器全局环境可用（任何页面均有 window/self/document）；目标函数存在（alert、fetch 等）。

## 利用步骤

1. 探过滤：提交 `document.cookie` 看是否被拦；试 `window["document"]["cookie"]` 看方括号+全局对象写法能否通过。
2. 闭合注入点字符串：`asd';<payload>//`。
3. 构造等价调用：`self["alert"](self["document"]["cookie"])`；若 alert/document 字面量被拦，改 `self["ale"+"rt"]` 或 `self["\x61\x6c\x65\x72\x74"]`。
4. 需要拆分 token 时插入 `/* */` 注释。
5. 提交请求（如 `?search=asd';self["\x61...\x74"](self["\x64...\x65"])//`）验证弹窗，换成实际 cookie 外带。

## PoC

```text
?search=asd';self[/*foo*/"alert"](self[/*foo*/"document"]["cookie"]);//
?search=asd';self["\x61\x6c\x65\x72\x74"](self["\x64\x6f\x63\x75\x6d\x65\x6e\x74"]["\x63\x6f\x6f\x6b\x69\x65"])//
```

```js
console.log("\x68\x65\x6c\x6c\x6f\x2c\x20\x77\x6f\x72\x6c\x64\x21")   // hello, world!
(/* this is a comment */self/* foo */)[/*bar*/"alert"/**/]("yo")       // alert("yo")
```

## 变体与关联

- 免函数名调用的续篇（Object.keys 索引 / jQuery globalEval、getScript / eval+atob）见 [[web-generic-xss-js-no-function-name-object-keys-self-index-jquery-globaleval-getscript]]。
- JS 关键字字符串构造（服务端 JS eval / WAF 场景）见 [[web-nodejs-js-keyword-regex-string-construction-bypass]]；XSS WAF 运行时函数名构造向量见 [[web-generic-xss-runtime-function-name-construction-vectors]]。
- 变体：全局别名可任意替换（window/top/frames/this）；引号被禁时可从 location.hash/window.name 取值或 String.fromCharCode 构造；无括号黑名单可用 tagged template/反射（库内相关卡）。

## 检测与防御

- 根因防御：用户输入不要拼进 JS 字符串/代码——用 `json_encode`（转义引号与 `<`）输出，或放进 data- 属性由模板传值读取；HTML 输出做上下文感知编码。
- 黑名单不能当安全边界：不要按 `document.cookie` 等字面量做过滤；用 CSP（禁 unsafe-inline/eval）与 HttpOnly cookie 兜底。
- 检测：请求参数含 `self[`、`window[`、`top[`、`["document"]`、token 间 `/* */` 注释、`\x61` 等十六进制转义长串、字符串拼接拆关键字；结合 CSP 违规上报。
