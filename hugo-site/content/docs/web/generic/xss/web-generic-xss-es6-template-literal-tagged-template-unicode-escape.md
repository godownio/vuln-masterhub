---
id: web-generic-xss-es6-template-literal-tagged-template-unicode-escape
title: ES6 模板字符串 XSS payload 三连改写：反引号代替引号 → 标签模板 alert`A` 去圆括号 → \u 码点转义隐藏关键字，字符串上下文用 ${} 插补
type: scenario
domain: web
path: web/generic/xss
technique: xss-es6-template-literal-tagged-template-unicode-escape
tags:
- xss
- filter-bypass
- template-literal
- tagged-template
- unicode-escape
- javascript
- payload
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1541
  verified_at: '2026-12-22T16:39:06+08:00'
  notes: 已对照原文核对：三连改写与 ${} 插补、dedup 边界（与既有标签模板黑名单卡触发条件与 PoC 不同）均成立；原文称在 Chrome/Firefox/Edge 测试可执行，未本地复现
url: /docs/web/generic/xss/web-generic-xss-es6-template-literal-tagged-template-unicode-escape/
draft: false
kb_aliases:
- ES6 模板字符串 XSS
- 模板字符串 XSS payload
- 标签模板 XSS payload
- 反引号 XSS payload
- 无括号 XSS payload
- 反引号 alert 调用
- Unicode 码点转义隐藏 alert
- 表达式插补 XSS payload
- ES6 新 XSS payload
---

## 一句话结论

当 XSS 过滤器按旧语法黑名单拦截引号（`'` `"`）、圆括号 `()` 与 `alert` 等关键字时，可以用 ES6 模板字符串把 `alert('A')` 逐步改写成不含这些字符的等价 payload：先用反引号代替引号得到 `` alert(`A`) ``，再用带标签的模板字符串（tagged template）把 `alert` 当标签写成 `` alert`A` ``（去掉圆括号），最后用 ECMAScript 标识符的 `\uXXXX` 码点转义把 `alert` 写成 `\u0061\u006c\u0065\u0072\u0074`，得到 `` \u0061\u006c\u0065\u0072\u0074`A` ``；若 payload 需嵌进字符串上下文，再在外层套模板表达式插补 `${...}`，如 `` `${alert`A`}` `` 或 `` `${\u0061\u006c\u0065\u0072\u0074`A`}` ``。

## 原理

- **反引号字符串**：ES6 模板字面量（template literal）用反引号 `` ` `` 作字符串定界符，与单/双引号等价。`` alert(`A`) `` 与 `alert('A')` 语义相同，过滤只针对 `'`/`"` 时可直接替换。
- **带标签的模板字符串（tagged template）**：语法 `` tag`...` `` 会被求值为调用 `tag(templateObject, ...substitutions)`，其中 templateObject 是含字符串片段的数组。于是把函数名直接放在反引号前写成 `` alert`A` ``，等价于 `alert(['A'])`，`alert` 收到模板数组（字符串化后为 `A`）并弹出，全程不出现圆括号。同理任意接受字符串/数组参数的函数名都能这样无括号调用（如 `setTimeout`、`Function`）。
- **Unicode 码点转义隐藏关键字**：ECMAScript 允许在标识符中使用 `\uXXXX` 转义（`\u0061`=a、`\u006c`=l、`\u0065`=e、`\u0072`=r、`\u0074`=t），词法分析阶段先还原转义再按标识符处理，因此 `\u0061\u006c\u0065\u0072\u0074` 与 `alert` 是同一个标识符。payload 里不再出现字面量 `alert`，可绕过关键字黑名单。注意 `\u` 转义只能用于标识符/字符串/正则/模板字面量内部，不能用来拼标点或数字。
- **表达式插补 `${}`**：模板字符串中的 `${expression}` 在求值模板时执行表达式。当 payload 要放在字符串/函数参数位置（例如 `console.log('...')` 的参数，或被引号/反引号包成文本的上下文）时，直接写 `` alert`A` `` 只会成为文本；写成 `` `${alert`A`}` `` 或 `` `${\u0061\u006c\u0065\u0072\u0074`A`}` `` 即在外层模板求值时触发，原文示例 `` console.log(`${alert`A`}`) `` 也会弹出。
- **为什么是新绕过面**：传统变形（`String.fromCharCode` 拼关键字、URL 编码括号、`alert(/1/)` 用正则字面量代替引号）已被过滤器研究得较透；模板字符串与标签模板是 ES6 新语法，按旧语法枚举字符/关键字的黑名单往往没有覆盖反引号、标识符后紧跟反引号的调用形式以及 `\u` 转义标识符。
- 原文称该 payload 在当时的 Chrome、Firefox、Edge 最新版本中均可执行；前提是输入可控并落在 JS 可执行上下文（事件处理器属性、内联 `<script>`、`javascript:` URL 等），且页面无 CSP 禁止内联脚本。IE 不支持模板字符串。

## 触发条件

- 输入点可控并进入 JavaScript 执行上下文（HTML 事件属性、内联 `<script>`、`javascript:` URL 等），服务端未做上下文感知的输出编码；
- 过滤器是基于字符/关键字的黑名单，拦截 `'` `"`、`(` `)` 和 `alert` 等关键字，但未覆盖反引号、标签模板调用语法与 `\u` 转义；
- 目标浏览器支持 ES6 模板字符串（Chrome/Firefox/Edge 等现代浏览器；IE 不支持）。

## 利用步骤

1. 探测过滤：分别提交带 `'`/`"`、`()`、`alert` 的 payload，确认哪些字符或关键字被删/被拦。
2. 引号被拦 → 用反引号模板字面量：`` alert(`A`) ``。
3. 圆括号被拦 → 函数名当标签、去掉括号：`` alert`A` ``。
4. 关键字被拦 → 把标识符逐字符写成 `\uXXXX`：`` \u0061\u006c\u0065\u0072\u0074`A` ``（此时 payload 已不含引号、括号与 `alert` 字面量）。
5. 注入点在字符串上下文（payload 会被引号/反引号包成文本或作为函数参数字符串）→ 用表达式插补包一层：`` `${alert`A`}` `` 或 `` `${\u0061\u006c\u0065\u0072\u0074`A`}` ``；`` console.log(`${alert`A`}`) `` 亦可弹出。
6. 在目标浏览器验证弹窗（授权测试范围内）。

## PoC

```javascript
// 起点
alert('A')

// 1) 反引号代替引号（避开 ' " 过滤）
alert(`A`)

// 2) 标签模板调用，去掉圆括号（避开 ( ) 过滤）
alert`A`

// 3) \uXXXX 码点转义标识符，隐藏 alert 关键字（无引号、无括号、无 alert 字面量）
\u0061\u006c\u0065\u0072\u0074`A`

// 4) 字符串上下文：模板表达式插补
`${alert`A`}`
`${\u0061\u006c\u0065\u0072\u0074`A`}`
console.log(`${alert`A`}`)
```

## 变体与关联

- 标签模板替代括号的系统化利用（setTimeout/Function/atob/location.replace/open、极端字符黑名单）：[[web-generic-xss-tagged-template-blacklist-bypass]]
- 反引号替代引号（含属性值省略引号）：[[web-generic-xss-quote-filter-backtick-unquoted-attr]]
- `\u` 转义的作用域边界（只能用于标识符/字符串/正则/模板字面量，不能拼标点或数字）：[[web-generic-xss-js-unicode-escape-scope-identifier-string-only]]
- 属性反射 + 冷门事件 onauxClick + 反引号 `` alert`...` ``：[[web-generic-xss-attribute-reflection-onauxclick-backtick-bypass]]
- JS 上下文注入与模板字符串 `${}` 插槽：[[web-generic-xss-javascript-context-injection]]
- 其他编码绕过（HTML 实体、\x、八进制、String.fromCharCode、atob）：[[web-generic-xss-encoding-bypass-entity-unicode-hex-octal-base64]]
- 原文提到的传统变形：`String.fromCharCode(97,...)` 避关键字、URL 编码括号 `alert%281%29`、正则字面量 `alert(/1/)` 避引号。

## 检测与防御

- 检测：请求/响应中出现反引号、标识符紧跟反引号的标签模板写法、`\u00xx` 形式的 Unicode 转义序列、`${` 插补；WAF 应先对 `\u` 转义与反引号做归一化解码再匹配关键字，并把「标识符 + 反引号」列为可疑模式。
- 防御：按上下文输出编码（HTML 实体、JS 字符串转义 / JSON 编码），不要依赖字符/关键字黑名单；CSP 禁用内联脚本与 `javascript:` URL；对用户输入做白名单与长度限制；前端启用 Trusted Types。
