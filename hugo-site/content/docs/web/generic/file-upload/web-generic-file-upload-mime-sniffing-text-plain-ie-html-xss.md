---
id: web-generic-file-upload-mime-sniffing-text-plain-ie-html-xss
title: MIME 嗅探 XSS（text/plain 仍被嗅探）：老旧 IE 忽略 Content-Type 把上传图片内容里的 <script> 当 HTML 执行
type: scenario
domain: web
path: web/generic/file-upload
technique: mime-sniffing-text-plain-legacy-ie-html-xss
tags:
- web
- file-upload
- mime-sniffing
- xss
- ie
- content-type
- legacy-browser
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1352
  verified_at: '2026-12-17T08:09:19+08:00'
  notes: 已对照原文全文核对：原文称早期浏览器（IE7/6）不只看 Content-Type 还会解析 response 内容，text/plain 返回 <script>alert(1);</script> 会被当 text/html 执行；攻击者把 XSS 语句写进图片内容上传到共享网站，老旧浏览器违背 Content-Type 做 HTML 解析；缓解为资源服务器与主站不同域名。卡片原理/PoC/防御均与原文一致；domain=web 与 path 首段一致；原文仅称早期浏览器未写版本区间，未设 affected_versions 正确；无来源 URL/作者/比赛名；dedup 复核：与 web-generic-file-upload-mime-sniffing-no-content-type-xss（缺 Content-Type 时现代 Chrome 按 512 字节魔数嗅探）触发条件与浏览器环境不同，与 web-generic-file-upload-ie-edge-content-sniffing-special-ext-xss（特殊字符扩展名绕过）不同，非同一利用链，dedup_review 理由成立。未验证点：原文为概念性介绍，无具体目标/完整复现（卡片已标 confidence=low）。
url: /docs/web/generic/file-upload/web-generic-file-upload-mime-sniffing-text-plain-ie-html-xss/
draft: false
kb_aliases:
- MIME sniffing XSS
- MIME 嗅探攻击
- text/plain 嗅探 HTML
- IE 内容嗅探 XSS
- Content-Type 违背嗅探
- 图片内容夹带 XSS
---

## 一句话结论

早期浏览器（IE6/7 等）不只看 `Content-Type` 头，还会对响应体做 MIME 嗅探：即使服务器返回 `Content-Type: text/plain`（或按图片类型返回），只要响应体内容像 HTML，IE 就按 `text/html` 渲染并执行内联脚本；攻击者把 XSS 语句写进图片文件内容并上传到与主站同源的共享站/上传目录，诱导使用老旧浏览器的用户访问该文件 URL，即可触发 XSS。防御上的关键是把资源服务器放到与主站不同的域名下，用同源策略阻止嗅探后的脚本在主站源执行。

## 原理

- **浏览器 MIME 嗅探**：HTTP 的 `Content-Type` 是服务器对内容类型的声明，但早期浏览器（如 IE6/7）不会完全信任它，会根据响应体内容自行判断类型：`text/plain` 本应直接显示文本、图片按图片渲染，可一旦内容里出现 `<script>` 等 HTML，IE 会嗅探为 `text/html` 并走 HTML 渲染逻辑，执行其中的脚本。
- **为何能 XSS**：一旦被当 HTML 执行，脚本就在该文件 URL 所属源下运行——若上传文件与主站同源，脚本可以读取该源下的 Cookie/会话、调用同源接口、窃取页面数据，构成完整 XSS 而不是单纯内容伪装。
- **攻击路径**：攻击者把图片文件的"内容"写成 XSS 语句（如 GIF 头后接 `<script>alert(1);</script>`，或纯文本 `<script>alert(1);</script>`），上传到共享的网站/上传目录；用户请求该文件时，老旧浏览器收到 response 后违背 `Content-Type` 做 HTML 解析，触发脚本。
- **缓解措施（原文）**：资源服务器使用与主网站不同的域名——在同源策略下，即使文件被嗅探成 HTML 执行，脚本运行在另一个源，读不到主站的 Cookie/数据，达到阻止这一类嗅探攻击的目的。
- **边界**：现代浏览器（Chrome/Firefox/新版 Edge）对 `text/plain`/图片类型不做 HTML 嗅探，且 `X-Content-Type-Options: nosniff` 会禁用嗅探；该手法主要针对老式 IE 或未加防护的遗留环境。

## 触发条件

- 受害者使用会做内容嗅探的老旧浏览器（如 IE6/7）。
- 服务器返回的 `Content-Type` 虽是 `text/plain` 或图片类型，但响应体内容为攻击者可控的 HTML/脚本。
- 未设置 `X-Content-Type-Options: nosniff`（该头会禁止浏览器嗅探）。
- 上传文件与主站同源（否则脚本在其它源执行，危害受限）。

## 利用步骤

1. 找一个允许上传/存储任意内容并同源可访问的入口（如共享站的头像/图片上传、附件目录）。
2. 把 XSS 载荷写进图片文件内容（或直接以 `text/plain` 形式回显可控内容）：例如文件体为 `<script>alert(document.domain)</script>` 或带图片头 `GIF89a` 后接 `<script>...</script>`，并存为图片扩展名。
3. 上传成功后拿到同源文件 URL，检查响应头：可能是 `Content-Type: text/plain` 或 `image/gif` 等，且响应体回显了脚本。
4. 让使用老式 IE 的用户访问该 URL：浏览器嗅探内容为 HTML，脚本执行。
5. 把载荷换成窃取 Cookie/同源接口数据的脚本，把 URL 投递到实际攻击目标。

## PoC

响应为 `text/plain`、内容为脚本时，老 IE 仍按 HTML 执行：

```http
HTTP/1.1 200 OK
Content-Type: text/plain

<script>alert(1);</script>
```

上传型（图片内容夹带脚本）：

```http
POST /upload HTTP/1.1
Host: victim.example
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="file"; filename="xss.png"
Content-Type: image/png

GIF89a<script>alert(1);</script>
------x--
```

随后用老式 IE 访问返回的同源 URL 查看脚本是否执行（无独立脚本，原文未给出更完整 PoC）。

## 变体与关联

- 变体：`Content-Type` 缺失、为 `text/plain`、或为图片类型但内容可被嗅探成 HTML，都可以触发；文件名/扩展名怪异导致类型漏判见关联卡。
- 关联：[[web-generic-file-upload-mime-sniffing-no-content-type-xss]]（缺 Content-Type 时现代 Chrome 的 HTML 嗅探，环境与浏览器不同）。
- 关联：[[web-generic-file-upload-ie-edge-content-sniffing-special-ext-xss]]（IE/Edge 为特殊字符扩展名文件做内容嗅探，需扩展名绕过）。
- 关联：[[web-generic-xss-utf7-encoding-sniffing-filter-bypass]]（同一文章介绍的编码嗅探/UTF-7 绕过）。
- 边界：现代浏览器不再对 `text/plain` 做 HTML 嗅探；加 `X-Content-Type-Options: nosniff`、`Content-Disposition: attachment` 或上传目录置于独立域名后失效。

## 检测与防御

- 防御：用户可控内容一律以正确且不可嗅探的 `Content-Type` 返回，并加 `X-Content-Type-Options: nosniff`；下载类响应加 `Content-Disposition: attachment`。
- 加固：把用户上传/共享资源托管在与主站不同的域名（独立源），利用同源策略隔离；对上传内容做内容检查与重编码（剥离多余字节）。
- 检测：上传目录出现内容含 `<script`、`<html` 等标签的"图片"文件；响应 `Content-Type` 与实际内容不符且缺 `nosniff`；老式 IE UA 访问上传目录。
