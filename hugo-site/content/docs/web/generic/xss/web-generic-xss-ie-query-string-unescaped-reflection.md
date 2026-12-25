---
id: web-generic-xss-ie-query-string-unescaped-reflection
title: IE 不对 URL 查询串做 URL 编码：把 payload 放在 ? 之后原样发送，绕过“浏览器 URL 编码使尖括号变 %3c”的反射型 XSS 缓解
type: scenario
domain: web
path: web/generic/xss
technique: ie-query-string-unescaped-reflection-xss
tags:
- xss
- ie
- internet-explorer
- url-encoding
- query-string
- reflected-xss
- legacy-browser
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:17:41+08:00'
  notes: 已对照原文核对：IE 查询串不编码、Location 重定向路径保留与 PoC 一致；原文未给出适用 IE/Windows 版本区间，卡内已标注
url: /docs/web/generic/xss/web-generic-xss-ie-query-string-unescaped-reflection/
draft: false
kb_aliases:
- IE 查询串不编码
- IE URL 编码绕过
- query string 未编码反射 XSS
- IE search part 不编码
- IE 问号后内容原样发送
---

## 一句话结论

反射/回显点把请求 URL 内容写入响应时，通常的认知是“浏览器会对 URL 编码”（`<` 发出时已变成 `%3C`，无法注入标签）；但旧版 IE 对 URL 的搜索部分（`?` 之后）默认不做 URL 编码：把 payload 放进查询串，IE 会把 `<h1>` 等字符原样送给服务端，若服务端原样回显就能得到正常 HTML 标签。原文场景中 `/.well-known/acme-challenge/?<h1>hi` 直接产生带 HTML 标签的响应；若只有路径会被写入页面，让服务端把用户输入拼进 `Location` 重定向，IE 跟随重定向时同样保留未编码路径。

## 原理

- **浏览器 URL 编码缓解**：浏览器发请求前会规范化 URL，路径和查询串中的 `<`、`>`、`"` 等会被百分号编码（`<` → `%3C`）。如果服务端把请求行/URL 原文回显，攻击者只能得到编码后的字符，无法形成标签——这是原文列出的“Web 浏览器对请求进行 URL 编码”这一缓解。
- **IE 的差异**：原文指出 IE 的一个少为人知的行为——URL 的搜索部分（URL 中 `?` 之后的部分）默认不进行 URL 编码。因此 `/.well-known/acme-challenge/?<h1>hi` 由 IE 发出时，查询串里的 `<h1>` 原样到达服务端；若实现把 `/.well-known/acme-challenge/` 之后的内容直接写入页面（包括查询串），响应就会包含正常 HTML 标签。
- **路径回显 + 重定向的变体**：即使只有路径名会被写入页面，如果服务端发生重定向，IE 也会把该部分以非 URL 编码的形式保留。原文示例用 PHP 设置 `Location: https://vulnerable/.well-known/acme-challenge/<h1>test`，IE 跟随重定向时不编码路径中的 `<h1>`。因此只要能让服务端把未编码输入放进 `Location`（或让浏览器直接请求该路径），同样可以利用。
- **边界**：依赖 IE 的 URL 处理行为；其他浏览器会把查询串中的 `<` 编码为 `%3C`。原文未给出该行为适用的 IE/Windows 版本区间（原文的 Windows 8.1/Windows 10 说法是针对 .eml 嗅探技巧，不直接针对本点，但同属旧版 IE 环境）。
- **与 .eml 嗅探的关系**：本技巧解决“字符被编码”这一层；若响应仍是 text/plain，还需要 [[web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff]] 解决“按 HTML 渲染”这一层，两者组合即原文对第二个托管商 PoC 的完整链。

## 触发条件

- 反射/回显点读取请求 URL、查询串或路径原文并写入响应体，且未做 HTML 转义。
- 受害者使用对查询串不做 URL 编码的 IE（旧版环境）。
- 或：服务端存在把用户可控片段拼进 `Location` 头重定向的路径（配合 IE 保留未编码路径）。

## 利用步骤

1. 确认回显端点会把路径/查询串内容写进响应。
2. 用 IE 请求 `/.well-known/acme-challenge/?<h1>hi`（或任意反射端点 `?<h1>hi`），看响应里是否出现未编码的 `<h1>`。
3. 只有路径回显时：寻找/构造重定向，把 `<h1>test` 放进 `Location` 的路径段，IE 跟随重定向后路径不编码。
4. 升级为 `<script>` 或事件处理器；若响应 Content-Type 为 text/plain，再配合 .eml 嗅探卡让 IE 按 HTML 渲染。
5. 把构造好的 URL（或 .eml 文件）投递给受害者。

## PoC

```http
# 1) 原文：IE 发出的查询串不做 URL 编码，/.well-known/acme-challenge/?<h1>hi 直接生成带标签的响应
GET /.well-known/acme-challenge/?<h1>hi HTTP/1.1
Host: target.example
```

```php
<?php
    // 2) 原文示例：只有路径会被写入页面时，靠重定向让 IE 保留未编码的路径部分
    header("Location: https://vulnerable.example/.well-known/acme-challenge/<h1>test");
?>
```

```text
# 3) 原文 .eml PoC 的 iframe 同样利用这一点：查询串里的 <HTML><h1>meh</h1> 由 IE 原样发送
<iframe src=3D"http://target.example/.well-known/acme-challenge/?<HTML><h1>meh</h1>"></iframe>
```

## 变体与关联

- 同一场景：[[web-generic-xss-acme-http01-challenge-path-reflection]]（ACME http-01 路径回显点）、[[web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff]]（解决 text/plain 渲染的另一半）。
- 相关（不同环境/机制）：[[web-generic-xss-path-segment-reflected-svg]] 是服务端解码 `%3C` 后回显的路径段反射（现代浏览器直接 URL 编码后由服务端解码，不需要旧版 IE）；[[web-generic-xss-multilayer-urlencode-svg-onload-entity-paren-bypass]] 是服务端黑名单与多层编码的对抗；[[web-generic-xss-nginx-proxy-pass-trailing-slash-uri-reencode-xss]] 是 Nginx 尾斜杠 proxy_pass 重新编码时漏编码 `< " > '` 的另一类 URL 编码绕过（现代浏览器环境）。
- 变体：只要服务端回显请求行/查询串，或把用户输入拼进 `Location` 等响应头字段，都可按“IE 查询串/重定向路径不编码”的思路验证。

## 检测与防御

- 防御：服务端不要把请求 URL/查询串/路径原文写入响应，输出一律 HTML 实体编码；`Location` 重定向不要回显用户输入；响应显式 `Content-Type: text/plain` 并加 `X-Content-Type-Options: nosniff`；淘汰旧版 IE。
- 检测：日志中出现含原始 `<`、`>` 或编码形态 `%3C` 的 `/.well-known/acme-challenge/` 查询串请求；响应体中检测到由请求 URL 反射出的 HTML 标签；关注指向挑战端点的异常 `.eml` 或 iframe 引用。
