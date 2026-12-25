---
id: web-generic-xss-wp-kses-bad-protocol-incomplete-entity-colon-bypass
title: 'esc_url/wp_kses_bad_protocol_once 缺分号 HTML 实体绕过：javascript&#58alert(1) 通过 URL 过滤但浏览器解码为 javascript:'
type: scenario
domain: web
path: web/generic/xss
technique: kses-bad-protocol-incomplete-entity-colon-bypass
tags:
- web
- xss
- wordpress
- url-filter
- html-entity
- javascript-scheme
- filter-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:39:38+08:00'
  notes: '已对照原文与图07-08核对：kses.php wp_kses_bad_protocol_once 补丁 preg_replace(''/(&#0*58(?![;0-9])|&#x0*3a(?![;a-f0-9]))/i'',''$1;'',...) 与截图一致；载荷 javascript&#58alert(1); //?: 缺分号数字字符引用通过旧过滤、浏览器解码为冒号，原理与原文一致。原文未明确受影响区间，未设 affected_versions。未验证点：未在 WordPress 实例复现。'
url: /docs/web/generic/xss/web-generic-xss-wp-kses-bad-protocol-incomplete-entity-colon-bypass/
draft: false
kb_aliases:
- esc_url 绕过
- wp_kses_bad_protocol_once
- '&#58 缺分号'
- 不完整 HTML 实体
- javascript 协议过滤绕过
- 数字字符引用省略分号
---

## 一句话结论

`esc_url()` 内部用 `wp_kses_bad_protocol_once()` 判断 URL 协议，后者按字面 `:`、`&#58;`、`&#x3a;`（带分号）切分文本；HTML 数字字符引用允许省略结尾分号（`&#58alert(1)` 中 `&#58` 后是非数字字符，浏览器仍解码为冒号），旧实现识别不出这种不完整实体，于是把 `javascript&#58alert(1);` 当作无协议相对 URL 放行，浏览器渲染 `href` 时解码成 `javascript:alert(1)` 执行脚本——URL 过滤器与浏览器对实体的解析差异构成协议白名单绕过。

## 原理

- **浏览器对数字字符引用的宽松解析**：HTML 规范允许数字字符引用在非数字/非 `;` 字符后省略结尾分号；属性值中 `href="javascript&#58alert(1)"` 的 `&#58` 会被解码为 `:`，得到 `javascript:alert(1)`。
- **过滤器的切分规则过严**：旧版 `wp_kses_bad_protocol_once`（`wp-includes/kses.php`）用 `preg_split( '/:|&#0*58;|&#x0*3a;/i', $string, 2 )` 等规则找"冒号"，只识别字面冒号和**带分号**的实体写法。`javascript&#58alert(1);` 中 `&#58` 没有分号、后面也不是数字，不匹配任何切分模式，整个串被当成没有协议的相对 URL 通过白名单。
- **解码层数差**：过滤发生在服务端、以原始字符串为输入；解码发生在浏览器、按 HTML 规则执行。只要过滤器对实体的识别比浏览器更严格（少识别一种合法写法），就会出现"过滤器看不见协议、浏览器还原协议"的绕过。
- **补丁方式**：5.2.3（changeset 45997）在协议检查前先用 `preg_replace( '/(&#0*58(?![;0-9])|&#x0*3a(?![;a-f0-9]))/i', '$1;', $string )` 给缺分号的冒号实体补上分号，使后续切分能识别。
- 触发面：任何把用户可控 URL 经 `esc_url()`/kses 过滤后输出到 `href`/`src` 等属性、且属性上下文允许 `&` 字符的渲染点。

## 触发条件

- 目标 WordPress（或其他复用 `wp_kses_bad_protocol_once` 的代码）未打补丁，协议识别只认带分号实体。
- 用户可控 URL 经过 `esc_url()` 等过滤后原样输出到链接属性。
- 属性值上下文允许 HTML 实体解码（常规 HTML 属性均满足）。
- 受害者点击该链接。

## 利用步骤

1. 找到经 `esc_url()` 处理、可回显到 `href` 的用户可控参数。
2. 提交 `javascript&#58alert(document.domain); //?:`（或 `javascript&#x3aalert(1)`）：无字面冒号、无带分号实体，过滤器视为相对 URL 放行。
3. 页面输出 `<a href="javascript&#58alert(document.domain); //?:">`；浏览器解码 `&#58` 为 `:`，点击后执行脚本。`//?:` 用于把伪协议 URL 的剩余部分注释掉，避免语法错误。

## PoC

```html
<!-- 输入：javascript&#58alert(1); //?: -->
<!-- 过滤后输出（服务端未识别出协议，原样保留） -->
<a href="javascript&#58alert(1); //?:">链接</a>
<!-- 浏览器解码后等价于 -->
<a href="javascript:alert(1); //?:">链接</a>
```

## 变体与关联

- 变体：`&#x0*3a` 大小写/前导零写法（`&#0058`、`&#X3A`）、其他可省略分号的字符引用位置、命名实体等；凡是"过滤器按正则找协议、浏览器按 HTML 解码"的实现都可能中招。
- 与双重实体编码绕过卡的区别：本卡利用的是**实体语法合法性**（缺分号）而非编码层数；与 filter_var 伪协议卡的区别：本卡是过滤器对实体识别不全，不是过滤器本身允许任意协议。
- 通用防御是先把输入按 HTML 实体规则归一化（补分号/解码）再判断协议，并只允许 http/https 白名单。

## 检测与防御

- 升级到修复后的 WordPress（5.2.3+），或对协议判断前先按 HTML 规范解码/归一化所有字符引用。
- URL 输出统一使用协议白名单（http/https），不依赖黑名单切分。
- 部署 CSP 限制 `javascript:` 伪协议；对 `esc_url` 输出点做 fuzz（缺分号实体、前导零、大小写混合）。
