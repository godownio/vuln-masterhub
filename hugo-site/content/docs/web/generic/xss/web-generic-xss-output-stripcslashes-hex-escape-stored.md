---
id: web-generic-xss-output-stripcslashes-hex-escape-stored
title: 输出层 stripcslashes 解码 \xHH：输入用十六进制转义写标签绕过入库过滤，输出反转义后成为存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: output-stripcslashes-hex-escape-stored-xss
tags:
- xss
- stored-xss
- php
- stripcslashes
- hex-escape
- output-decoding
- filter-bypass
- cms
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:41:30+08:00'
  notes: 已对照原文核对：\x3cscript\x3ealert(\x221111111\x22)\x3b\x3c/script\x3e payload、decode_slashes→stripcslashes 输出反转义、后台留言列表弹窗与原文及截图一致；PbootCMS 版本原文为 2.0.2 但未标注受影响区间，未设 versions。
url: /docs/web/generic/xss/web-generic-xss-output-stripcslashes-hex-escape-stored/
draft: false
kb_aliases:
- \x3cscript 绕过
- stripcslashes 存储 XSS
- decode_slashes 输出解码
- 十六进制转义标签
- 输出反转义存储型 XSS
- PbootCMS 留言 XSS
---

## 一句话结论

当内容入库前只做 HTML 实体/字符过滤、而输出时经过 `stripcslashes`（或同类反转义）处理时，把 payload 写成 `\x3cscript\x3ealert(\x221111111\x22)\x3b\x3c/script\x3e`：输入里没有任何 `<`、`>`、引号，过滤全部放行；输出时 `stripcslashes` 把 `\x3c`/`\x3e`/`\x22`/`\x3b` 解码成 `<>";`，拼成完整 `<script>` 标签在管理员后台页面执行，形成存储型 XSS。

## 原理

- **stripcslashes 的 C 风格转义**：PHP 的 `stripcslashes()` 会把 `\n`、`\r` 等以及八进制、十六进制描述（`\xHH`）还原成对应字节；`\x3c` → `<`、`\x3e` → `>`、`\x22` → `"`、`\x3b` → `;`。
- **输入过滤看不到标签**：入库时的 HTML 过滤/实体化检查的是字面 `<`、`>`、引号或 `javascript:` 等关键字；`\x3cscript\x3e` 只是反斜杠 + `x` + 数字，不含任何被过滤字符，能完整存库。
- **输出时反转义**：应用在内容输出路径（原文为 PbootCMS 的 `decode_slashes()`，注释写明「内容输出处都会使用」）调用 `stripcslashes`，把存储的转义序列还原为 `<script>...</script>`；解码结果直接进入页面 HTML，没有再次做 HTML 转义。
- **为什么成立**：过滤在输入层按「字符」判定，解码在输出层按「转义序列」还原，两层语义不一致；十六进制转义是「数据」而非「标签」，输入侧天然放行，输出侧却把它变成标签。
- **触发面**：留言/评论等会进入管理员后台列表的用户内容；管理员打开后台页面即触发，可配合会话窃取进一步接管后台（原文即用于获取后台身份再结合模板注入 getshell）。

## 触发条件

- 应用对用户内容入库时做 HTML 过滤/实体化，但输出时调用 `stripcslashes`/`stripslashes` 等反转义函数。
- 被反转义的内容会输出到浏览器 HTML 上下文（尤其是管理员后台页面）。
- 页面无 CSP 阻止内联脚本；内容经过的过滤不拦截 `\x` 字面序列。

## 利用步骤

1. 确认输出链：抓包/源码确认内容输出前经过 `stripcslashes`（如 `decode_slashes`）。
2. 构造十六进制转义 payload：`\x3cscript\x3ealert(\x221111111\x22)\x3b\x3c/script\x3e`。
3. 在留言/评论等输入点提交，内容以转义文本入库。
4. 管理员在后台查看该留言时，输出被解码为 `<script>` 并执行；可用 XSS 窃取管理员会话/发起后台操作，配合模板注入等入口 getshell。

## PoC

```text
留言内容:
\x3cscript\x3ealert(\x221111111\x22)\x3b\x3c/script\x3e

输出解码后:
<script>alert("1111111");</script>
```

原文在 PbootCMS 后台留言列表页面看到弹窗，证明存储型 XSS 成立；`decode_slashes` 位于 `core/function/handle.php`，输出内容时调用。

## 变体与关联

- 变体：`stripcslashes` 同时支持八进制 `\74\145...`，可换用八进制转义；`\x22` 可避免输入引号被过滤。
- 关联：同类「入库转义、输出解码」存储 XSS——[[web-generic-xss-zzcms-siteconfig-sitecount-stripfxg-config-stored]]（`stripfxg` 反转义）、[[web-generic-xss-yxcms-html-in-html-out-decode-stored-xss]]（`html_out` 实体解码）、[[web-generic-xss-jizhicms-article-title-entity-edit-redecode-stored]]。
- 关联：转义/解码顺序类绕过 [[web-generic-xss-decode-order-html-url-js-svg-entity]]、[[web-generic-xss-double-html-entity-decode-before-filter-bypass]]。
- 边界：输出路径不再调用 `stripcslashes`；内容在输出前重新 HTML 转义；CSP 禁止内联脚本且无可绕过的外链源。

## 检测与防御

- 检测：入库内容中出现 `\x3c`、`\x3e`、`\x22` 等十六进制转义序列；输出函数链中存在 `stripcslashes`/`stripslashes` 处理用户数据；后台页面出现来源为留言内容的脚本执行。
- 防御：输出时统一做 HTML 上下文编码（`htmlspecialchars`），不要对用户内容做反转义；输入过滤与输出编码分离，任何入库数据都视为不可信；CSP 限制内联脚本；对留言内容在后台渲染时使用纯文本/安全模板。
