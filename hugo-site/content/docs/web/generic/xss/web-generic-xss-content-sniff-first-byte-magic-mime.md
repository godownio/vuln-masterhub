---
id: web-generic-xss-content-sniff-first-byte-magic-mime
title: text/plain 内容类型绕过：服务端按响应首字节嗅探 Content-Type（Apache Magic MIME），以 <b 开头判为 text/html、<?xml 开头判为 text/xml
type: scenario
domain: web
path: web/generic/xss
technique: content-sniff-first-byte-magic-mime-xss
tags:
- xss
- content-type
- mime-sniffing
- magic-mime
- apache
- text-plain
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:17:28+08:00'
  notes: 已对照原文核对：Magic MIME 按首字节判型（<b→text/html、<?xml→text/xml）与原文实测叙述一致；原文未给独立截图，前提（服务端需启用嗅探）已写入卡内
url: /docs/web/generic/xss/web-generic-xss-content-sniff-first-byte-magic-mime/
draft: false
kb_aliases:
- Magic MIME XSS
- mod_mime_magic
- 首字节 Content-Type 嗅探
- 响应内容嗅探改 Content-Type
- text/plain 变 text/html
- 服务端 MIME 嗅探绕过
---

## 一句话结论

反射点响应默认是 `text/plain`（“Content-Type 不是 HTML”这一缓解）时，若服务端启用了按响应开头字节嗅探 Content-Type 的机制（Apache 的 Magic MIME / `mod_mime_magic`，或某些中间件等价逻辑），只要让响应体以 `<b` 开头就会被判成 `text/html`、以 `<?xml` 开头被判成 `text/xml`，浏览器便按 HTML/XML 渲染，从而绕过 Content-Type 缓解。

## 原理

- **服务端 Content-Type 嗅探**：Apache 有一个名为 Magic MIME 的旧模式（`mod_mime_magic`），不依赖扩展名或显式配置，而是读取响应内容的开头字节推断 MIME 类型。启用该模式后，响应体的开头字符直接决定返回的 Content-Type：`<b>` 开头会得到 `text/html`，`<?xml` 开头会得到 `text/xml`。
- **为什么会成为 XSS 绕过**：“Content-Type 未设置为 HTML”的缓解依赖于响应头声明 `text/plain`、浏览器据此只显示纯文本。可一旦服务端自己按内容把响应头改写成 `text/html`，浏览器就按 HTML 解析并执行标签/脚本，缓解失效。
- **实测（原文）**：对存在路径回显的 ACME challenge 端点请求 `/.well-known/acme-challenge/<b>`，响应实际以 `text/html` 返回。相关托管商后来表示其并未使用 Apache，而是由某种中间件完成同样的内容类型嗅探——说明该行为不限于 Apache，任何“按内容判型”的中间件/网关都有同样问题。
- **边界**：需要服务端确实在做内容嗅探，且嗅探结果覆盖了对该路径的默认 Content-Type；若响应固定为 `text/plain` 且带 `X-Content-Type-Options: nosniff`（且服务端不嗅探），浏览器不会按 HTML 渲染，本手法失效。嗅探到的 `text/xml` 还要配合 XML/XHTML 命名空间等手法才能让脚本执行。

## 触发条件

- 存在可被浏览器访问的反射/回显点，响应内容开头可由攻击者控制。
- 服务端（Apache `mod_mime_magic` 或中间件）开启按响应体内容嗅探 Content-Type。
- 嗅探得到的类型会作为最终响应头返回，且覆盖默认的 `text/plain`。
- 未设置 `X-Content-Type-Options: nosniff` 阻断浏览器侧对结果的进一步处理（服务端已改成 text/html 时浏览器侧嗅探并非必需）。

## 利用步骤

1. 对回显端点发一个以 `<b` 开头的探测值（如 `/.well-known/acme-challenge/<b`），看响应头 `Content-Type` 是否变成 `text/html`。
2. 再以 `<?xml` 开头探测，看是否变成 `text/xml`；两个都变说明 Content-Type 由响应首字节嗅探决定。
3. 若嗅探为 `text/html`：直接把 HTML 标签载荷放到开头（保持能被判为 HTML 的前缀，如 `<!DOCTYPE html>`、`<html>`、`<b>` 等），构造 `<b><img src=x onerror=alert(1)>` 之类的载荷。
4. 若嗅探为 `text/xml`：按 XML 文档处理，可结合 XHTML 命名空间的 `<x:script>` 执行脚本（见关联卡）。
5. 弹窗确认后替换为窃取 Cookie / 同源请求等实际利用载荷。

## PoC

```http
GET /.well-known/acme-challenge/<b HTTP/1.1
Host: target.example
```

原文实测：该请求的响应 Content-Type 为 `text/html`（Magic MIME/中间件嗅探把 `<b` 判为 HTML）。

```http
GET /.well-known/acme-challenge/%3Cb%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1
Host: target.example
```

（把开头保持为可被判为 HTML 的前缀，后接可执行载荷；具体哪种前缀能通过嗅探需按实现实测。）

## 变体与关联

- 关联场景：[[web-generic-xss-acme-http01-challenge-path-reflection]]（ACME http-01 路径回显，原文即在该端点验证本手法）。
- 嗅探为 `text/xml` 后的执行：[[web-generic-xss-chrome-xss-auditor-xml-xhtml-namespace-script]]、[[web-generic-xss-xml-xhtml-namespace-body-onload]]。
- 内容类型无法从服务端改变时：[[web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff]]（旧版 IE 客户端侧嗅探）。
- 区分：[[web-generic-file-upload-mime-sniffing-text-plain-ie-html-xss]]、[[web-generic-file-upload-mime-sniffing-no-content-type-xss]] 是浏览器侧（尤其旧 IE）对上传文件的 MIME 嗅探；本卡是服务端自己按响应首字节决定 Content-Type，触发点与机制不同。

## 检测与防御

- 防御：对固定内容类型的端点显式返回 `Content-Type` 并加 `X-Content-Type-Options: nosniff`；Apache 不要启用 `mod_mime_magic`（不加载该模块）；中间件/网关不要按响应体开头字节推断 Content-Type；反射内容一律输出编码。
- 检测：向回显端点分别发送 `<b`、`<?xml`、`GIF89a` 等开头的内容，比较返回的 `Content-Type` 是否随首字节变化；检查服务器配置中的 `mod_mime_magic` / 内容嗅探类中间件规则；日志中关注返回 text/plain 的端点出现带 `<`、`<?xml` 的请求。
