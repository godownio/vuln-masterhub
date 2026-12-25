---
id: web-generic-xss-parenthesis-filter-throw-onerror-eval
title: XSS 过滤圆括号绕过：window.onerror=eval + throw 抛异常执行，\x28/\x29 十六进制转义避免字面括号（svg onload）
type: scenario
domain: web
path: web/generic/xss
technique: xss-parenthesis-filter-throw-onerror-eval
tags:
- xss
- filter-bypass
- parenthesis
- throw
- window-onerror
- javascript
- hex-escape
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T13:03:24+08:00'
  notes: '已对照原文『过滤括号』核对：payload <svg/onload="window.onerror=eval;throw''=alert\x281\x29'';"> 与原文一致，\x28/\x29 为括号的 JS 十六进制转义。修正：原稿称 eval(''=alert(1)'') 中前置 = 是合法表达式开头有误（单独 eval(''=alert(1)'') 为语法错误），已改为浏览器传入 onerror 的消息带前缀（如 Chrome 的 Uncaught =alert(1)），整条 Uncaught = alert(1) 是合法赋值表达式才被 eval 执行；knowledge 与 staging 草稿已同步。dedup 复核：top related javascript-url-char-filter-throw-onerror-tostring 为 javascript: URL 上下文 throw/**/onerror=alert,1337 + toString 链，本卡为 svg onload 下 onerror=eval + throw 代码串，payload 不同，保留；无 URL/来源。'
url: /docs/web/generic/xss/web-generic-xss-parenthesis-filter-throw-onerror-eval/
draft: false
kb_aliases:
- XSS 过滤括号
- XSS 无括号弹窗 throw onerror
- window.onerror=eval 无括号调用
- throw 绕过括号过滤
- \x28\x29 绕过括号
---

## 一句话结论

当 XSS 过滤器删掉圆括号 `()` 而无法写 `alert(1)` 时，先设 `window.onerror = eval`，再 `throw` 一个字符串：`<svg/onload="window.onerror=eval;throw'=alert\x281\x29';">`——抛出的 `=alert(1)` 作为异常消息传给 `window.onerror` 即被 `eval` 执行；其中 `\x28`/`\x29` 是 `(` `)` 的 JS 十六进制转义，源码里不出现字面括号。

## 原理

- `throw'字符串'` 抛出异常时，浏览器调用 `window.onerror(message, source, lineno, ...)`，第一个参数就是异常消息字符串。
- 把 `window.onerror` 先赋值为 `eval`，异常消息字符串就被 `eval` 当 JS 代码执行——不写 `alert(1)` 这种 `函数(...)` 形式也能执行代码。
- 需要 `(`/`)` 时用 JS 字符串里的十六进制转义 `\x28` / `\x29` 表示，它们在词法阶段解码为括号字符，源码无字面括号。
- 原文 payload 里 `throw'=alert\x281\x29'` 抛出的字符串是 `=alert(1)`；浏览器传给 `window.onerror` 的异常消息带前缀（如 Chrome 的 `Uncaught =alert(1)`），前置 `=` 让整条消息成为合法赋值表达式 `Uncaught = alert(1)`（非严格模式下对未声明变量赋值）而被 `eval` 执行出 `alert(1)`——单独的 `eval('=alert(1)')` 本身是语法错误。外层用 `<svg/onload=...>` 自动触发。

## 触发条件

- 输入进入 HTML 属性/JS 上下文，未做上下文输出编码；
- 过滤规则删除/拒绝 `(` 与 `)`（可同时删别的字符），但保留引号、`throw`、`window.onerror`、`eval` 等；
- CSP 未禁止内联事件处理器与 `eval`（`script-src` 不含 `unsafe-eval` 时 eval 会被拦）。

## 利用步骤

1. 试探过滤是否删 `()`：提交 `alert(1)` 看输出。
2. 构造：把 `window.onerror` 设为 `eval`，用 `throw` 抛出要执行的代码字符串（前置 `=` 等合法表达式前缀），括号用 `\x28`/`\x29` 代替。
3. 放进能自动触发的事件属性：`<svg/onload="window.onerror=eval;throw'=alert\x281\x29';">`。
4. 在目标浏览器验证执行。

## PoC

```html
<svg/onload="window.onerror=eval;throw'=alert\x281\x29';">
```

## 变体与关联

- javascript 伪协议 URL 字符过滤（throw/**/onerror=alert 无括号调用 + toString 覆写）：`web-generic-xss-javascript-url-char-filter-throw-onerror-tostring`。
- 过滤圆括号的多种无括号弹窗（location.search 索引 / location.hash 注释拼接 / this.name+autofocus / `%2` 编码）：`web-generic-xss-parenthesis-filter-location-search-hash-this-name-alert-bypass`。
- 极端字符黑名单用 ES6 标签模板调用替代圆括号：`web-generic-xss-tagged-template-blacklist-bypass`。
- 编码绕过通用：`web-generic-xss-encoding-bypass-entity-unicode-hex-octal-base64`。

## 检测与防御

- 检测：响应中出现 `window.onerror=eval`、`throw'`、`\x28`/`\x29`、`svg/onload` 组合。
- 防御：上下文输出编码；白名单 sanitizer；CSP 禁 `unsafe-inline` 与 `unsafe-eval`。
