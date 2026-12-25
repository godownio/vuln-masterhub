---
id: web-generic-xss-html-escape-backslash-js-string-hex-escape-bypass
title: JS 字符串上下文 HTML 转义遗漏反斜杠：`\x3c` 十六进制转义经 JS 解析进 innerHTML 执行
type: scenario
domain: web
path: web/generic/xss
technique: html-escape-miss-backslash-js-string-hex-escape
tags:
- xss
- javascript
- js-string-context
- hex-escape
- html-escape-bypass
- template
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:58:48+08:00'
  notes: 已对照原文 Template 题核对：htmlEscape 转义 < > & " ' 但不转义反斜杠、expandTemplate 填 {name} 进 script 内单引号字符串、\x3cimg src onerror=alert(1)\x3e（32 字符）与 \x3cstyle/onload=alert(1) 变体与图 09 一致；无版本声明；已修正变体里 Unicode 转义写法笔误（改为 \u003c）；原文第二个 payload 末尾空格原因未说明，卡片表述部分写法需保留空格
url: /docs/web/generic/xss/web-generic-xss-html-escape-backslash-js-string-hex-escape-bypass/
draft: false
kb_aliases:
- 模板 HTML 转义 反斜杠 绕过
- \x3c img onerror
- htmlEscape 不转义反斜杠
- JS 字符串上下文 十六进制转义
- expandTemplate XSS
---

## 一句话结论

模板引擎先对输入做 HTML 实体转义（转 `< > & " '`），再把结果填进 `<script>` 内的 JS 单引号字符串（如 `v.innerHTML = '<a href=#>{name}</a>';`）：因为转义列表遗漏了反斜杠，输入 `\x3cimg src onerror=alert(1)\x3e` 不含任何被转义字符，经 JS 引擎把 `\x3c`/`\x3e` 解析成 `<`/`>` 后赋给 `innerHTML`，触发 onerror，实现 XSS。

## 原理

- **转义与执行上下文错位**：`htmlEscape` 只把 `< > & " '` 换成 `&lt; &gt; &amp; &quot; &#39;`。HTML 实体在 raw text 元素 `<script>` 内不会被 HTML 解析器解码，但 `<script>` 内容会被 JS 引擎按 JS 语法解析——JS 字符串字面量支持 `\xHH`、`\uHHHH` 等转义。输入中的反斜杠没被转义，于是模板里的 JS 源码 `'\x3cimg src onerror=alert(1)\x3e'` 在运行时求值成字符串 `<img src onerror=alert(1)>`。
- **落回 HTML 解析**：这个字符串被放进 `v.innerHTML = '<a href=#{name}</a>'` 的 HTML 模板里，`innerHTML` 按 HTML 规则解析出 `<img src onerror=alert(1)>` 元素，`src` 为空/无效即触发 `onerror`。
- **为什么 HTML 实体转义防不住**：实体只在 HTML text/attribute 上下文被解码；这里最终执行的是 JS 转义而非 HTML 实体解码，转义必须按“输出上下文”（HTML 文本 / HTML 属性 / JS 字符串 / URL）分别做。混合上下文里，只做 HTML 转义且未处理反斜杠、引号（JS 字符串元字符）就可被 JS 转义绕过。
- 原文示例中 `expandTemplate` 把 `{name}` 替换为 `htmlEscape(输入)`，输入最终出现在 `<script>` 源码的一行 `v.innerHTML = '<a href=#>{name}</a>';` 中。

## 触发条件

- 用户输入经 HTML 实体转义（未做 JS 字符串转义）后嵌入 `<script>` 内的 JS 字符串字面量，随后该字符串参与 `innerHTML`/`document.write`/HTML 拼接等再解析。
- 转义表未包含反斜杠 `\`（或未对 `'`/`"` 做 JS 转义而 HTML 转义后的实体在 script 内不生效）。
- 页面允许内联脚本，最终 HTML 由 innerHTML 等解析。

## 利用步骤

1. 确认输入被 HTML 实体转义后落在 `<script>` 源码的字符串字面量中（示例：`v.innerHTML = '<a href=#>{name}</a>';`）。
2. 不写任何 `<`、`>`、引号，改用 JS 十六进制转义：`\x3cimg src onerror=alert(1)\x3e`（32 字符）。
3. JS 运行时字符串变为 `<img src onerror=alert(1)>`，赋给 innerHTML 后 onerror 触发 alert(1)。
4. 更短变体：`\x3cstyle/onload=alert(1)`（26 字符，注意部分写法末尾需保留空格与模板配对）。

## PoC

```
# 输入
\x3cimg src onerror=alert(1)\x3e
# 或
\x3cstyle/onload=alert(1)

# 模板中的 JS 源码（运行时）
v.innerHTML = '<a href=#>\x3cimg src onerror=alert(1)\x3e</a>';
// 运行时变成：v.innerHTML = '<a href=#><img src onerror=alert(1)></a>';
```

## 变体与关联

- JS 语境里同样可用的转义：`\u003c`（Unicode 转义，script 源码可用）、八进制 `\74` 等；与之相对，HTML 实体如 `&#60;` 在普通 `<script>` 源码里不会解码（除非解析器处于 script double escaped 状态或换 SVG 等 XML 外部元素）。
- 另一种错位：服务端过滤/转义后又在输出层 `stripcslashes` 反转义 JS 十六进制——属于服务端反转义，和本卡“浏览器 JS 引擎解析模板字符串里的转义”不同。
- 关联：既有卡 web-generic-xss-decode-order-html-url-js-svg-entity（解码顺序与不同上下文转义妙用）。
- 同场景其他链：`document.write`/`eval` 拼接 JS 字符串同理。

## 检测与防御

- 按上下文转义：把用户输入放进 `<script>` 字符串前用 `JSON.stringify` 且转义 `<`/`>`/` /2029`（或干脆不把用户数据写进 script）；不要在 JS 字符串里手拼 HTML。
- HTML 转义函数要包含反斜杠等 JS 元字符并不安全（JS 与 HTML 两边都要正确编码），推荐用成熟的上下文自动转义模板引擎。
- 使用 DOM API（createElement、textContent）而非 innerHTML 拼接；严格 CSP 限制内联脚本/onerror。

