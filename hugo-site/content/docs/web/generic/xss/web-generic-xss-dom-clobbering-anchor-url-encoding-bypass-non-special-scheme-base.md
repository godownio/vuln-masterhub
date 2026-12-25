---
id: web-generic-xss-dom-clobbering-anchor-url-encoding-bypass-non-special-scheme-base
title: DOM Clobbering 锚值 URL 编码绕过：非特殊协议与 base 标签让 href 字符串化保留 <> 等字符
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-anchor-value-url-encoding-bypass
tags:
- web
- xss
- dom-clobbering
- anchor
- url-encoding
- base-tag
- named-property
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:43:59+08:00'
  notes: '已对照原文全文核对：abc: 非特殊协议保留尖括号、Firefox base=a:abc 与 Chrome base href 放值加同名 id 集合 x.xyz 三组 PoC 均与原文一致；浏览器差异边界已注明。'
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-anchor-url-encoding-bypass-non-special-scheme-base/
draft: false
kb_aliases:
- 非特殊协议绕过 URL 编码
- abc 协议 href
- base href 覆盖锚值
- 锚字符串化保留尖括号
- clobber 值编码绕过
---

## 一句话结论

当 clobbered 值需要包含 `<`、`>`、`"` 等会被 URL 序列化编码的字符（例如注入 HTML 片段或闭合属性）时，把锚的 `href` 写成非特殊协议（如 `abc:`、`cid:`）或借 `<base href>` 为相对 href 提供自定义前缀，可让锚的字符串化结果/命名访问值保留这些字符原样，从而把未编码的任意内容喂给目标脚本。

## 原理

- 锚元素的字符串化（`alert(x)`、字符串拼接）返回其 href；但 href 会被 URL 解析器按协议规则序列化。`http:` 等特殊协议会对路径中的 `<`、`>`、`"` 等字符做百分号编码，攻击者写进去的尖括号/引号取出来已变形，无法用于注入 HTML。
- 非特殊协议（如 `abc:`、`cid:`）的 URL 采用 opaque path，序列化时不做这种编码：`<a id=x href="abc:<>">` 的 `alert(x)` 输出 `abc:<>`。
- base 技巧：锚的相对 href 会与文档 base URL 解析合并。Firefox 允许 `<base href=a:abc>` 这类非特殊协议 base，锚 `href="Firefox<>"` 取值保留未编码字符；Chrome 中把想要的字符串放进 `<base href="a://Clobbered<>">`，再让集合中的锚用相对 href（如 `123`），`x.xyz` 解析结果即为 `a://Clobbered<>` 形式的未编码值。
- 该技巧与同名 id 集合/命名属性配合：`x`/`x.xyz` 由注入元素承载，目标脚本读到的就是攻击者控制的未编码字符串，可直接拼进 innerHTML 或属性上下文。

## 触发条件

- HTML 注入点允许 `a` 标签与 `href`，或允许 `base` 标签；过滤未拦 `id`/`name`。
- 目标脚本读取未声明的全局引用（锚字符串化或集合命名访问）并把值拼进 HTML/JS/属性等对编码敏感的 sink。
- 目标浏览器行为与 PoC 一致（不同浏览器对 base/非特殊协议的处理有差异，需实测）。

## 利用步骤

1. 审计脚本，找把全局引用（锚元素或集合成员）字符串化后拼入 HTML 的 sink，确认需要哪些未编码字符（`<>`、引号等）。
2. 首选非特殊协议：`<a id=x href="abc:<payload>">`，使字符串化结果保留 payload。
3. 若需要固定前缀或协议受限，用 base 技巧：Firefox 设 `<base href=a:abc>` 再给锚相对 href；Chrome 把字符串放进 `<base href>`，用同名 id 集合的 `x.xyz` 读取。
4. 触发脚本执行，验证取值为未编码字符串并进入 sink。

## PoC

非特殊协议保留尖括号：

```html
<a id=x href="abc:<>">
<script>
alert(x)  // abc:<>
</script>
```

Firefox base 技巧：

```html
<base href=a:abc><a id=x href="Firefox<>">
<script>
alert(x)  // Firefox<>
</script>
```

Chrome base 技巧（同名 id 集合 + 相对 href）：

```html
<base href="a://Clobbered<>"><a id=x name=x><a id=x name=xyz href=123>
<script>
alert(x.xyz)  // a://Clobbered<>
</script>
```

## 变体与关联

- 协议变体：`abc:`、`cid:` 等非特殊协议均按 opaque path 保留字符；`http:`/`https:` 等特殊协议会编码，不适合。
- 用途变体：保留 `"` 可闭合 HTML 属性（配合 innerHTML 拼接注入事件属性），保留 `<>` 可注入标签；`cid:` 保留双引号即本技巧的一个实例。
- 关联：[[web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection]]（cid: 保留双引号注入 innerHTML）；[[web-generic-xss-dom-clobbering-anchor-url-credentials-username-password]]（锚其他 URL 属性）；[[web-generic-xss-dom-clobbering-window-name-collision]]（命名属性基础）。
- 边界：base 技巧的解析结果与浏览器/URL 解析实现相关，原文按 Firefox/Chrome 分别给出且未覆盖所有版本；confidence 定为 medium，使用前需在目标浏览器验证。

## 检测与防御

- 检测：HTML 中出现非特殊协议 href 或异常 `base` 标签；全局变量解析为 HTMLAnchorElement 且值含未编码特殊字符。
- 防御：变量 `const`/`let` 声明；拼接 HTML 前做类型检查与 HTML 转义；净化禁止 `base` 标签与 `id`/`name` 属性；用 `textContent`/`setAttribute` 替代字符串拼接。
