---
id: web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff
title: 旧版 IE .eml（message/rfc822）MIME 嗅探 XSS：在 .eml 内放指向 text/plain 端点的 iframe，即可把纯文本响应按 HTML 渲染（Windows 8.1 及以下）
type: scenario
domain: web
path: web/generic/xss
technique: ie-eml-message-rfc822-iframe-mime-sniff-xss
tags:
- xss
- ie
- internet-explorer
- eml
- mime-sniffing
- message-rfc822
- content-type
- legacy-browser
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
affected_versions: Internet Explorer（Windows 8.1 及以下有效；Windows 10 已失效）
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:17:37+08:00'
  notes: 已对照原文与图2核对：.eml message/rfc822 嗅探、quoted-printable iframe PoC 与截图（meh 渲染为 h1）一致；卡内已标注 Windows 8.1 有效/Windows 10 失效及无独立 JS 弹窗实证
url: /docs/web/generic/xss/web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff/
draft: false
kb_aliases:
- eml MIME sniffing XSS
- message/rfc822 XSS
- IE eml iframe XSS
- text/plain 作为 HTML 执行 IE
- .eml iframe 嗅探
- eml 邮件文件 XSS
---

## 一句话结论

当反射点响应固定为 `text/plain`、无法从服务端改变 Content-Type 时，可利用旧版 IE 对 .eml 邮件的 MIME 嗅探：构造一个 .eml 文件，里面放指向 text/plain 漏洞端点的 iframe，IE 打开 .eml 时会把该响应内容按 HTML 渲染，使纯文本响应里的标签/脚本得到执行；该技巧在原文时点仍适用于 Windows 8.1，Windows 10 已失效。

## 原理

- **.eml 与 message/rfc822**：.eml 是邮件客户端保存邮件用的文件格式（MIME 文本）；原文做法是创建 .eml 文件并把其 Content-Type 设为 `message/rfc822`。
- **IE 对 .eml 的 MIME 嗅探**：原文指出，当 IE 加载这类 .eml 文件时，会对文件剩余内容执行 MIME sniffing（猜测内容类型）。因此只要在 .eml 里放一个 `src` 指向易受攻击端点的 iframe，该端点的响应内容就会被 IE 当作 HTML 解释——哪怕端点自己只声明 `text/plain`。
- **为什么能绕过**：服务端“Content-Type 非 HTML”的缓解依赖于浏览器遵守 `text/plain`；但 IE 在 .eml 文档上下文里对被 iframe 嵌入的响应做了嗅探并按 HTML 渲染，缓解在此类客户端行为下失效。
- **PoC 结构**：.eml 内容由 `Content-Type: text/html`、`Content-Transfer-Encoding: quoted-printable` 的 MIME 部分构成，正文是一段 iframe；`src=3D"` 是 quoted-printable 对 `=` 的编码（解码后为 `src="`）。原文截图显示 IE 打开 `http://.../test.eml` 后，iframe 里回显的 `<h1>meh</h1>` 被正常渲染成标题、并带出 challenge 的 KEY2 文本。
- **边界**：依赖旧版 IE 的特定行为；原文明确“此技巧仍适用于 Windows 8.1，不过在 Windows 10 平台上已经失效”。Chrome/Firefox 不做这种把 text/plain 当 HTML 的嗅探。原文 PoC 第一行的 `TESTEML` 含义未作解释，复现时按原文原样保留即可。
- **证据强度**：原文截图证明的是“text/plain 响应里的 HTML 被渲染”（h1 生效），没有单独给出 JS 弹窗截图；把标签换成 `<script>`/事件处理器后执行 JS 是同一 HTML 渲染路径的延伸。

## 触发条件

- 受害者使用旧版 IE（Windows 8.1 及以下）打开攻击者提供的 .eml 文件（可托管在 Web 上，如 `/test.eml`）。
- 存在一个可被 iframe 引用的反射端点，响应 Content-Type 为 `text/plain` 且响应体含攻击者可控内容（如路径/查询串回显）。
- 服务端无法或没有把 Content-Type 改成 HTML（本手法的意义即在此）。

## 利用步骤

1. 确认目标反射端点响应为 `text/plain`，且会回显攻击者输入（如路径回显的 ACME challenge 端点）。
2. 构造 .eml 文件：MIME 头用 `Content-Type: text/html` + `Content-Transfer-Encoding: quoted-printable`，正文为指向端点的 iframe，端点 URL 中带 HTML 载荷（见 PoC）。
3. 把文件保存为 .eml 并让受害者在 Windows 8.1 及以下的 IE 中打开（原文场景为访问 `http://<host>/test.eml`）。
4. 观察 iframe 内容是否被按 HTML 渲染（原文截图：`meh` 显示为 `<h1>` 标题）。
5. 把载荷换成 `<script>` 或事件处理器，执行窃取 Cookie / 发起同源请求的 JS。

## PoC

```text
TESTEML
Content-Type: text/html
Content-Transfer-Encoding: quoted-printable

<iframe src=3D"http://target.example/.well-known/acme-challenge/?<HTML><h1>meh</h1>"></iframe>
```

- `=3D` 是 quoted-printable 编码的 `=`，解码后为 `<iframe src="http://target.example/.well-known/acme-challenge/?<HTML><h1>meh</h1>"></iframe>`。
- 原文截图（IE 打开 `.../test.eml`）显示 iframe 中 `meh` 被渲染为大标题，并显示 challenge 响应后续的固定 KEY2 文本。
- 第一行 `TESTEML` 为原文 PoC 原样，原文未解释其含义；按原文原样复现即可。

## 变体与关联

- 同一场景：[[web-generic-xss-acme-http01-challenge-path-reflection]]（ACME http-01 路径回显点，原文的利用目标）。
- 配套的第二个 IE 特性：[[web-generic-xss-ie-query-string-unescaped-reflection]]（IE 对 `?` 之后的查询串不做 URL 编码，使未编码标签能进入上面的 iframe URL）。
- 区分：[[web-generic-file-upload-mime-sniffing-text-plain-ie-html-xss]] 与 [[web-generic-file-upload-mime-sniffing-no-content-type-xss]] 是 IE 对上传文件响应直接做内容嗅探（浏览器侧对响应体），本卡是借 .eml/message/rfc822 文档让 iframe 里的 text/plain 响应按 HTML 渲染，触发载体与环境不同。
- 服务端 Content-Type 可被嗅探改变时，优先用服务端路线：[[web-generic-xss-content-sniff-first-byte-magic-mime]]。

## 检测与防御

- 防御：反射端点一律显式 `Content-Type: text/plain; charset=us-ascii` 并加 `X-Content-Type-Options: nosniff`；不要把用户输入回显进响应；淘汰旧版 IE 与不受支持的 Windows 版本。
- 检测：网关/邮件侧关注 `.eml` 附件或对 `message/rfc822` 的处理；Web 访问日志中 `.eml` 文件被大量直接访问、iframe 引用 text/plain 端点的 Referer 异常；端点响应体出现由请求控制的 HTML 标签。
