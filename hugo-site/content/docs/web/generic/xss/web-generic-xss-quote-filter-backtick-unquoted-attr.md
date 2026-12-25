---
id: web-generic-xss-quote-filter-backtick-unquoted-attr
title: XSS 引号过滤绕过：HTML 属性值省略引号 / JS 上下文用反引号（模板字面量）替代单双引号
type: scenario
domain: web
path: web/generic/xss
technique: xss-quote-filter-backtick-unquoted-attribute
tags:
- xss
- filter-bypass
- quotes
- backtick
- template-literal
- unquoted-attribute
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T13:03:21+08:00'
  notes: 已对照原文『过滤双引号，单引号』核对：HTML 属性值省略引号 + JS 反引号模板字面量替代单双引号，payload <img src="x" onerror=alert(`xss`);> 与原文一致（onerror 值确实未加引号）。dedup 复核：top related 为 template-literal 吸收未闭合引号 / onauxClick 反引号 / 未加引号属性空格逃逸等专项卡，均非『过滤引号时改无引号属性+反引号』这一组合，保留；无 URL/来源。
url: /docs/web/generic/xss/web-generic-xss-quote-filter-backtick-unquoted-attr/
draft: false
kb_aliases:
- XSS 过滤双引号单引号绕过
- XSS 反引号绕过
- XSS 属性无引号
- 反引号代替引号
- 无引号属性 onerror
---

## 一句话结论

当过滤器删除或转义单双引号时，可改用不需要引号的写法：HTML 标签属性值可以不加引号（原文 payload `<img src="x" onerror=alert(`xss`);>` 的 onerror 值无引号），JS 代码上下文则用反引号（模板字面量）代替单/双引号——反引号字符串 ``alert(`xss`)`` 与 `alert('xss')` 等价；仍不行时再用 HTML 实体/Unicode 等编码绕过（见编码卡）。

## 原理

- HTML 属性值若不含空格、引号、`=`、`<`、`>`、反引号等字符，可以完全省略引号（`onerror=alert(1)` 等价于 `onerror="alert(1)"`），浏览器解析器照样把属性值读出来交给事件处理器。
- JS 中模板字面量（反引号 `` `...` ``）是合法的字符串定界符，字符串内容照样可以是任意文本；当过滤只针对 `'` 和 `"` 时，用反引号即可写出字符串参数。
- 原文示例把两者叠加：`onerror` 属性值不加引号，内部字符串用反引号：`<img src="x" onerror=alert(`xss`);>`。
- 也可用其他编码绕过引号过滤（HTML 实体、Unicode 转义等）。

## 触发条件

- 输入进入 HTML 属性/JS 上下文，未做上下文输出编码；
- 过滤规则只删/只拦 `'`、`"`，不处理反引号与不加引号的属性值；
- 目标浏览器支持模板字面量（现代浏览器）。

## 利用步骤

1. 提交带 `'` / `"` 的 payload，看是否被删除/转义。
2. HTML 属性上下文：把事件处理器值写成不带引号（`onerror=alert(1)`；需要字符串参数时用反引号）。
3. JS 上下文：用反引号字符串替换单双引号（``alert(`xss`)``）。
4. 反引号也被拦时换编码（`&#...;`、`'` 等）。

## PoC

```html
<img src="x" onerror=alert(`xss`);>
```

（`onerror` 的值未加引号，字符串用反引号）

## 变体与关联

- 属性反射 XSS + onauxClick + 反引号替代被过滤的圆括号：`web-generic-xss-attribute-reflection-onauxclick-backtick-bypass`。
- 引号/编码绕过（HTML 实体、\u、\x、八进制）：`web-generic-xss-encoding-bypass-entity-unicode-hex-octal-base64`。
- 未加引号属性值回显被空格截断后追加新属性：`web-generic-xss-unquoted-attribute-value-space-breakout-autofocus-onfocus`。
- 单引号属性上下文 htmlspecialchars：`web-generic-xss-htmlspecialchars-single-quote-attribute`。

## 检测与防御

- 检测：响应中出现无引号的 `on*` 属性、反引号字符串。
- 防御：上下文输出编码，属性值统一加引号并转义；白名单 sanitizer；CSP 禁内联事件处理器。
