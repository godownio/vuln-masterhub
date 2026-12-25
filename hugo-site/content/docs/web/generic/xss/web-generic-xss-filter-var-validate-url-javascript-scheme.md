---
id: web-generic-xss-filter-var-validate-url-javascript-scheme
title: filter_var(FILTER_VALIDATE_URL) 只校验 URL 语法并放行 javascript 伪协议，htmlspecialchars 过滤后 href 仍可触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: filter-var-validate-url-javascript-scheme-href-xss
tags:
- php
- xss
- filter-var
- url-validation
- javascript-scheme
- twig
- double-encoding
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:54:44+08:00'
  notes: 已对照原文与图片核对 FILTER_VALIDATE_URL 伪协议与 %250a payload；未实测浏览器执行
url: /docs/web/generic/xss/web-generic-xss-filter-var-validate-url-javascript-scheme/
draft: false
kb_aliases:
- FILTER_VALIDATE_URL 绕过
- filter_var URL XSS
- javascript 伪协议 href
- javascript://comment 换行
- Twig escape 不防协议
---

## 一句话结论

`filter_var($url, FILTER_VALIDATE_URL)` 只判断字符串是否符合 URL 语法，不限制协议；`javascript://comment%0aalert(1)` 这类值能通过校验。若随后只做 `htmlspecialchars`/Twig `escape`（只处理引号和尖括号）就放进 `<a href="{{url}}">`，点击链接即执行 JS。

## 原理

- `FILTER_VALIDATE_URL` 接受任意 scheme（`javascript:`、`data:` 等均在 RFC 3986 语法内），它验证的是「像不像 URL」，不是「协议是否安全」。
- `htmlspecialchars` 默认（`ENT_COMPAT`/`ENT_QUOTES`）只转义 `& < > " '`，对 `javascript:`、`:`、`/` 无影响；Twig 的 `escape` 默认等价于 `htmlspecialchars`。因此属性值里没有需要闭合的引号时，伪协议原样保留。
- `javascript://` 后接的 `//` 是 JS 单行注释；浏览器对 `javascript:` URL 先做百分号解码再执行，`%0a` 解码成换行后注释结束，其后的 `alert(1)` 成为可执行语句。原文用 `%250a` 是因为值在到达浏览器前还会被某一层做一次 URL 解码，最终仍是 `%0a`。
- 边界：对 scheme 做白名单（只允许 http/https）、或使用 `FILTER_VALIDATE_URL` 后再检查 `parse_url($url, PHP_URL_SCHEME)`，即可阻断。

## 触发条件

- 用户可控 URL 经 `FILTER_VALIDATE_URL`（或仅语法校验）后输出到 `href`/`src` 等 URL 属性。
- 输出侧只做 HTML 实体转义，没有协议白名单。
- 受害者点击该链接（或通过 `target`/自动跳转触发）。

## 利用步骤

1. 找到接受 URL、校验通过后回显到链接属性的参数（如 `nextSlide`）。
2. 提交 `javascript://comment%250aalert(1)`，确认校验函数返回真且页面链接为该值。
3. 点击链接，浏览器把 `javascript:` 内容当作脚本执行（弹窗/窃取 Cookie）。

## PoC

```php
$next = filter_var($_GET['nextSlide'], FILTER_VALIDATE_URL); // javascript://... 也能通过
echo '<a href="' . htmlspecialchars($next) . '">Next</a>';
```

```text
?nextSlide=javascript://comment%250aalert(1)
```

## 变体与关联

- 变体：`data:text/html,<script>…</script>`、`vbscript:`（旧 IE）；`javascript:` 后不使用换行时可用 `%0d%0a`、`/* */` 组合。
- 关联：DOM 型 JS 协议导航 sink、`target=_blank` 反连；`esc_url`/白名单协议是标准修复。
- 防御：`parse_url` 取 scheme 后白名单 `http/https`，或使用 `FILTER_VALIDATE_URL` + 正则 `^https?://`；输出侧按属性上下文编码。

## 检测与防御

- 检测：请求参数中出现 `javascript:`、`data:text/html`、`%0a` 等伪协议特征；链接属性值以 `javascript` 开头。
- 防御：协议白名单（只允许 http/https/mailto 等必要项）、拒绝控制字符、输出编码；CSP 限制内联脚本可降低影响。
