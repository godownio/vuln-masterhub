---
id: web-generic-xss-utf7-encoding-sniffing-filter-bypass
title: UTF-7 编码嗅探 XSS 绕过：页面未声明 charset 时浏览器按 UTF-7 解码，用 +ADw-script+AD4- 编码载荷绕开 < > 字面过滤
type: scenario
domain: web
path: web/generic/xss
technique: utf7-encoding-sniffing-angle-bracket-filter-bypass
tags:
- web
- xss
- utf-7
- encoding
- encoding-sniffing
- charset
- filter-bypass
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1352
  verified_at: '2026-12-17T08:09:16+08:00'
  notes: 已对照原文全文核对：原文在未指定编码时浏览器按编码嗅探解码，过滤 < 或 > 时可用 UTF-7 编码 +ADw-script+AD4-alert (1); +ADw-script+AD4- 绕过；卡片准确还原 UTF-7 来历（RFC 1642 被 RFC 2152 取代、非 Unicode 标准、为 7-bit SMTP 设计）、direct characters 规则与 +ADw-/ +AD4- 编码，并注明原文结尾闭合标签笔误应为 +ADw-/script+AD4-；domain=web 与 path 首段一致；原文无受影响版本区间，未设 affected_versions 正确；无来源 URL/作者/比赛名；dedup 为 new（top related 均为其它编码绕过卡，非同一链）。未验证点：原文为概念性笔记，无具体目标复现，现代浏览器已不支持 HTML UTF-7 解码（卡片已标 confidence=low 与边界）。
url: /docs/web/generic/xss/web-generic-xss-utf7-encoding-sniffing-filter-bypass/
draft: false
kb_aliases:
- UTF-7 XSS
- UTF-7 编码绕过
- 编码嗅探
- Encoding sniffing
- +ADw-script+AD4-
- UTF-7 绕过尖括号过滤
- UTF-7 payload bypass
---

## 一句话结论

当页面没有明确指定字符集（响应 `Content-Type` 不带 charset、页面也无 `meta charset`）时，浏览器会做字符编码嗅探/按内容解码；若页面被按 UTF-7 解码，攻击者把 `<script>` 等标签写成 UTF-7 的 `+ADw-script+AD4-` 形式（纯 ASCII 文本、不含 `<` `>` 字节）即可通过只过滤 `<`/`>` 的后台过滤，浏览器解码后还原为可执行脚本，形成 XSS 绕过。

## 原理

- **UTF-7 是什么**：UTF-7（RFC 1642 提出、后被 RFC 2152 取代，非 Unicode 标准字符集）是为只能传 7 比特字符的 SMTP 等场景设计的 Unicode 到 7-bit US-ASCII 的转换方式。它把字符分两类：direct characters（62 个数字英文字母 + `' ( ) , - . / : ?` 9 个符号）直接以 ASCII 表示；其余字符先转 UTF-16 再转改良 Base64，编码块以 `+` 开头、以非 Base64 字符（常用 `-`）结束；`+` 本身可写作 `+-`。
- **尖括号的 UTF-7 写法**：`<`（U+003C）编码为 `+ADw-`，`>`（U+003E）编码为 `+AD4-`，`/`（U+002F）编码为 `+ALw-`。于是 `<script>alert(1)</script>` 可写成 `+ADw-script+AD4-alert(1)+ADw-/script+AD4-` —— 整串字节里没有任何 `<` 或 `>`。
- **编码嗅探为何让它还原**：浏览器在响应未声明 charset 时会依据内容做编码嗅探（早期 IE 等浏览器支持 UTF-7 解码）；当页面被判定/指定为 UTF-7 时，上述 `+ADw-...` 段会被解码回 `<script>alert(1)</script>` 交由 HTML 解析器执行。
- **绕过成立的原因**：后台过滤针对的是提交/存储的原文（只查 `<`、`>` 等字面字符），而浏览器最终解释的是解码后的文本；过滤与解释之间存在编码差异。攻击者提交的 UTF-7 文本合法通过了过滤，等到浏览器端才变成标签。
- **边界**：现代主流浏览器（Chrome/Firefox/Edge Chromium）已不支持 HTML 中以 UTF-7 解码，本手法主要针对仍支持 UTF-7 的老式浏览器，或服务端明确以 `charset=UTF-7` 输出、且过滤只做字面黑名单的场景；页面明确声明 `charset=utf-8` 时也不成立。

## 触发条件

- 页面未明确指定字符集（无 `Content-Type: ...; charset=...`、无 `meta charset`），浏览器会做编码嗅探；或响应被指定为 UTF-7。
- 浏览器支持按 UTF-7 解码 HTML（老式 IE 等；现代浏览器已不支持）。
- 后端过滤只针对 `<`、`>` 等字面字符的黑名单，未对编码/解码后的内容做正规化或输出编码。
- 攻击者可控的输出会被原样写入响应体。

## 利用步骤

1. 确认目标页面的响应头无 charset、页面也无 `meta charset`，且浏览器（受害者环境）会按 UTF-7 解码。
2. 把原 XSS payload `<script>alert(1)</script>` 转成 UTF-7 片段：`<`→`+ADw-`、`>`→`+AD4-`、`/`→`+ALw-`，得 `+ADw-script+AD4-alert(1)+ADw-/script+AD4-`。
3. 提交该全 ASCII payload：仅含 `+ADw-script+AD4-`，不含 `<`/`>`，绕过只查尖括号的过滤。
4. 受害者浏览器打开反射/存储该内容的页面，按 UTF-7 解码后还原 `<script>alert(1)</script>` 并执行；把 payload 换成窃取 Cookie/发起请求的脚本即可完成利用。

## PoC

原文给出的绕过载荷（注：原文结尾重复写成 `+ADw-script+AD4-`，闭合标签按 UTF-7 规则应为 `+ADw-/script+AD4-`）：

```text
原始 payload：<script>alert(1);</script>
过滤规则：拦截 < 和 >

UTF-7 编码后提交：
+ADw-script+AD4-alert (1); +ADw-/script+AD4-
```

UTF-7 编码要点（便于自行构造）：

```text
direct characters：0-9 a-z A-Z 和 ' ( ) , - . / : ? 直接写
其余字符：UTF-16 → 改良 Base64，块以 + 开头、以 - 结束
< U+003C → +ADw-
> U+003E → +AD4-
/ U+002F → +ALw-
```

## 变体与关联

- 变体：其他被过滤字符（`"`、`'` 等）同样可用 `+xxxx-` 形式编码；整段脚本都可 UTF-7 化。
- 变体：配合 UTF-7 BOM（`+/v8`）或响应头把 charset 改为 UTF-7，可强制浏览器进入 UTF-7 解码（见关联卡）。
- 关联：[[web-generic-cache-poisoning-origin-crlf-ie-edge-utf7-xss]]（Origin CRLF 注入 + 缓存投毒把 charset 改成 UTF-7 的 XSS 链；本卡是没有头注入时靠编码嗅探/未声明 charset 的通用绕过）。
- 关联：[[web-generic-xss-filter-bypass-encoding-obfuscation]]（双写/大小写/空白替代/实体编码等其他过滤绕过）。
- 边界：现代浏览器不再解码 UTF-7；页面明确 `charset=utf-8` 或开启 `X-Content-Type-Options: nosniff` 配合正确 `Content-Type` 时不成立。

## 检测与防御

- 修复：所有 HTML 响应明确 `Content-Type: text/html; charset=utf-8`，页面加 `<meta charset="utf-8">`；不要用纯字面黑名单过滤，应做输出编码或白名单（如只允许安全标签/属性）。
- 加固：过滤前后对输入做编码规范化检测（识别 `+ADw-`、`+AD4-` 等 UTF-7 段）；配 CSP 限制内联脚本；加 `X-Content-Type-Options: nosniff`。
- 检测：请求/存储内容中出现 `+ADw-`、`+AD4-`、`+ALw-` 等 UTF-7 Base64 段特征；页面响应头缺失 charset。
