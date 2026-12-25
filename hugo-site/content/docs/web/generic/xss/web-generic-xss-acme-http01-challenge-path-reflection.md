---
id: web-generic-xss-acme-http01-challenge-path-reflection
title: ACME http-01 验证路径回显 XSS：托管商把请求 URL 中的 KEY1 拼成 KEY1.KEY2 响应，/.well-known/acme-challenge/ 路径内容被反射执行
type: scenario
domain: web
path: web/generic/xss
technique: acme-http01-challenge-path-reflection-xss
tags:
- xss
- reflected-xss
- acme
- http-01
- well-known
- hosting
- content-type
- url-encoding
- filter-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:17:24+08:00'
  notes: 已对照原文与图1/图2 PoC 核对：KEY1.KEY2 回显、三层缓解（Content-Type/URL 编码/XSS Auditor）与绕过叙述一致；原文 PoC 主机已 [redacted]，卡内用 target.example 占位；旧版 IE/Chrome 前提已在卡内标注
url: /docs/web/generic/xss/web-generic-xss-acme-http01-challenge-path-reflection/
draft: false
kb_aliases:
- ACME http-01 XSS
- http-01 challenge 反射型 XSS
- acme-challenge 路径回显
- KEY1.KEY2 反射 XSS
- well-known acme-challenge XSS
- ACME 验证端点 XSS
---

## 一句话结论

ACME http-01 验证要求证书颁发机构（CA）请求 `http://<域名>/.well-known/acme-challenge/KEY1` 并期望得到 `KEY1.KEY2` 形式的响应；部分托管服务商为了让响应动态生成，直接从请求 URL 中取 KEY1 与固定的 KEY2 拼接后原样返回。攻击者把任意 HTML/XML 放进该路径的 KEY1 位置，响应体就会包含攻击者内容，并在被托管域名的源下执行脚本——凡是把 http-01 验证交给这类实现处理的站点都会受影响，构成反射型 XSS。

## 原理

- **ACME http-01 的正常流程**：CA 向 `/.well-known/acme-challenge/KEY1` 发起 HTTP 请求（KEY1 为一次性 token），期望响应体为 `KEY1.KEY2`（KEY2 为账户 key authorization 的指纹）。正常实现应为每个真实下发的 token 提供精确对应的静态/查表响应，其他路径返回 404。
- **有缺陷的实现**：因为 KEY1 同时出现在请求和响应里，一些托管服务商「简化」为从 URL 中取 KEY1，再拼接一个固定的 KEY2 直接返回：请求 `/.well-known/acme-challenge/ABC123` → 响应 `ABC123.XYZ567`。于是响应体 = 攻击者可控的路径内容 + 固定后缀，且没有任何 HTML 编码，攻击者请求 `/.well-known/acme-challenge/<payload>` 即可把任意标签写进响应。
- **为什么危害是 XSS**：该端点位于客户域名之下，脚本在客户站点的源内执行，可读取该域名的 Cookie、以受害者身份调用同源接口。http-01 是 HTTPS 站点最常见的验证方式之一，所以受影响的不是单个站点而是使用该托管商的一大批域名。
- **需要确认/绕过的三层缓解**：
  1. **Content-Type 非 HTML**（默认 text/plain）：若服务端按响应首字节嗅探 Content-Type（Apache Magic MIME 或等价中间件），payload 以 `<b` 或 `<?xml` 开头即可让响应分别变成 text/html 或 text/xml（见 [[web-generic-xss-content-sniff-first-byte-magic-mime]]）；若完全改不了 Content-Type，旧版 IE 可用 .eml 嗅探让 text/plain 按 HTML 渲染（见 [[web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff]]）。
  2. **浏览器对 URL 做编码**（`<` 发出时变成 `%3C`）：如果实现从框架解码后的路径参数取 KEY1 再回显，响应里会还原出真正的标签；如果实现回显的是编码后的原文，则用 IE「查询串（`?` 之后）不做 URL 编码」的行为绕过（见 [[web-generic-xss-ie-query-string-unescaped-reflection]]）。
  3. **Chrome XSS Auditor**：审计器不扫描 XML 响应；把响应做成 XML（`<?xml` 开头经嗅探成 text/xml）并用 XHTML 命名空间让 `<x:script>` 执行脚本即可绕过（见 [[web-generic-xss-chrome-xss-auditor-xml-xhtml-namespace-script]]）。
- **边界**：前提是接管 ACME 验证的托管商实现确实回显 KEY1 且不做转义；若实现用静态文件应答真实 token、其余路径 404，或响应固定 `Content-Type: text/plain` 且带 `X-Content-Type-Options: nosniff`、服务端也不做内容嗅探，则此路不通。旧版 Chrome 的 XSS Auditor 已在新版中移除，但“路径回显”本身在 Content-Type 能直接成为 HTML 的场景下仍可利用。

## 触发条件

- 目标域名由某托管服务商托管，且该托管商统一处理 `/.well-known/acme-challenge/` 的 ACME http-01 验证。
- 实现从请求 URL 中取 KEY1 并动态拼成 `KEY1.KEY2` 响应，未对 KEY1 做 HTML 转义或输出编码。
- 响应可被浏览器按 HTML/XML 渲染：Content-Type 可经服务端首字节嗅探（Magic MIME 等）变为 text/html、text/xml，或受害者使用可被 .eml 嗅探的旧版 IE。
- 反射型场景需要诱导受害者访问构造好的 URL（常见为钓鱼链接或嵌入的 iframe）。

## 利用步骤

1. 探测实现：请求 `/.well-known/acme-challenge/canary123`，若响应体能原样看到 `canary123.<固定串>`，说明 KEY1 被回显。
2. 判断编码与 Content-Type：看响应头是 text/plain 还是其他；请求 `/.well-known/acme-challenge/<b` 观察 Content-Type 是否被嗅探成 text/html（原文实测成立）；观察路径中的 `%3C` 在响应里是保持编码还是被解码还原。
3. 按环境选载荷：响应被嗅探为 text/xml 且用旧版 Chrome 时，用 `<?xml?>` + XHTML 命名空间 `<x:script>` 载荷（见 PoC 变体一）；若回显的是 URL 编码原文，改用 IE 查询串（`?` 之后不编码）或 .eml 嗅探链（见 PoC 变体二）。
4. 用弹窗确认脚本执行后，替换为窃取 Cookie、发起同源请求等实际利用代码，把构造好的 URL 投递给受害者。

## PoC

```text
# 变体一：实现回显解码后的 KEY1，服务端按首字节嗅探把 <?xml 判为 text/xml，
# 再用 XHTML 命名空间的 x:script 执行（旧版 Chrome 下不触发 XSS Auditor）
/.well-known/acme-challenge/%3C%3fxml%20version=%221.0%22%3f%3E%3Cx:script%20xmlns:x=%22http://www.w3.org/1999/xhtml%22%3Ealert%28document.domain%26%23x29%3B%3C/x:script%3E
```

URL 解码后的响应内容应为 `<?xml version="1.0"?><x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(document.domain&#x29;</x:script>`，其中 `&#x29;` 是 `)` 的 XML 字符引用，脚本解析后即 `alert(document.domain)`。原文截图显示旧版 Chrome 中成功弹出 `document.domain`。

```text
# 变体二：实现回显 URL 编码原文且 Content-Type 不可改时，用旧版 IE 打开 .eml：
# .eml 内 text/html 的 iframe 指向 challenge 端点，查询串由 IE 原样发送
TESTEML
Content-Type: text/html
Content-Transfer-Encoding: quoted-printable

<iframe src=3D"http://target.example/.well-known/acme-challenge/?<HTML><h1>meh</h1>"></iframe>
```

（`=3D` 是 quoted-printable 编码的 `=`；原文截图显示 IE 中 `meh` 被按 `<h1>` 渲染。第一行 `TESTEML` 为原文 PoC 原样，含义原文未解释。完整机制见关联卡。）

## 变体与关联

- 关联手法：[[web-generic-xss-content-sniff-first-byte-magic-mime]]（首字节 Content-Type 嗅探）、[[web-generic-xss-chrome-xss-auditor-xml-xhtml-namespace-script]]（Auditor 不扫 XML + XHTML 命名空间 script）、[[web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff]]（IE .eml 嗅探）、[[web-generic-xss-ie-query-string-unescaped-reflection]]（IE 查询串不编码）。
- 同类命名空间执行：[[web-generic-xss-xml-xhtml-namespace-body-onload]]、[[web-generic-file-upload-xml-xhtml-namespace-script-xss]]。
- 变体：只要存在“把 URL 路径内容回显进响应”的验证/回调端点（无论是不是 ACME），同思路都可尝试；对静态文件实现该路径不可用。

## 检测与防御

- 防御（原文建议）：根本不要让 acme-challenge 请求中的内容泄露到响应里——不要用请求路径动态拼 `KEY1.KEY2`，而应为真实下发的 token 提供精确匹配的响应，其余路径返回 404。
- 加固：challenge 端点强制 `Content-Type: text/plain; charset=us-ascii` 并加 `X-Content-Type-Options: nosniff`；关闭 Apache 的 `mod_mime_magic`，不要让中间件按响应体嗅探 Content-Type；如需在响应中出现 KEY1，也应对其做输出编码。
- 检测：对托管资产请求 `/.well-known/acme-challenge/<canary>`，若响应包含 canary 即存在回显；比对不同首字节（`<b`、`<?xml`）请求返回的 Content-Type 是否变化；日志中关注 `/.well-known/acme-challenge/` 下含 `%3C`、`<?xml`、`xmlns` 等特征的路径。
