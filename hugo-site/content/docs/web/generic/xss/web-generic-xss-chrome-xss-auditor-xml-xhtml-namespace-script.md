---
id: web-generic-xss-chrome-xss-auditor-xml-xhtml-namespace-script
title: Chrome XSS Auditor 不扫描 XML：用 <?xml?> 声明 + xmlns:x 绑定 XHTML 命名空间的 <x:script> 让 XML 响应直接执行脚本
type: scenario
domain: web
path: web/generic/xss
technique: xss-auditor-xml-xhtml-namespace-script
tags:
- xss
- chrome
- xss-auditor
- xml
- xhtml
- namespace
- script
- filter-bypass
- legacy-browser
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:17:33+08:00'
  notes: 已对照原文与图1核对：XSS Auditor 不扫 XML、xmlns:x 的 x:script 执行与 PoC 一致；卡内已标注 XSS Auditor 已在后续 Chrome 移除的过时边界
url: /docs/web/generic/xss/web-generic-xss-chrome-xss-auditor-xml-xhtml-namespace-script/
draft: false
kb_aliases:
- XSS Auditor XML bypass
- XSS Auditor XHTML 命名空间
- x:script xmlns:x
- XML 响应执行 script
- XML 绕过 XSS 审计器
- XHTML 命名空间 x:script
---

## 一句话结论

旧版 Chrome 的 XSS Auditor 不会对 XML 响应触发；当反射点能把响应做成 XML（例如服务端按首字节嗅探把 `<?xml` 判为 `text/xml`）时，在 XML 里用 `xmlns:x="http://www.w3.org/1999/xhtml"` 把 `<x:script>` 绑定到 XHTML 命名空间，浏览器就按 XHTML 的 `script` 元素解析并执行其文本内容——既不进入 Auditor 的反射比对，又能执行 JS。

## 原理

- **XSS Auditor 的工作面**：旧版 Chrome 的 XSS Auditor 在 HTML 解析阶段把响应中的危险 token 与请求 URL 比对，一致即判定反射型 XSS 并拦截；原文指出它不会在 XML 响应上触发（审计器针对的是 HTML 解析流程）。因此先把响应变成 XML，就能避开它的检查。
- **XML 里让元素“变成” HTML script**：XML 文档是命名空间感知的。`<x:script>` 单独出现只是名为 `x:script` 的未知元素；加上 `xmlns:x="http://www.w3.org/1999/xhtml"` 后，该元素属于 XHTML 命名空间、本地名是 `script`，浏览器会按 XHTML 的 script 元素处理并执行其文本内容（原文在旧版 Chrome 上实测弹窗成功）。
- **为什么能同时成立**：响应以 `<?xml version="1.0"?>` 开头，经 Content-Type 嗅探被判为 `text/xml` → 走 XML 解析、Auditor 不介入；文档内 XHTML 命名空间的 `<x:script>` 又能执行脚本。控制 Content-Type 是这条链的前提（见关联的“首字节嗅探”卡）。
- **`&#x29;` 的细节**：原文 payload 中右括号写成 XML 字符引用 `&#x29;`，XML 解析后脚本文本仍是 `alert(document.domain)`；原文未说明为何单独编码这个括号（推测用于让响应里的危险文本与请求原文不一致、干扰任何反射比对，属推断，未验证）。
- **边界**：这是 2018 年在旧版 Chrome 上的验证；Chrome 在 2019 年（约 78 版）已移除 XSS Auditor，“绕过审计器”这层在现代 Chrome 已无对象。`<x:script>` 能否执行取决于浏览器是否把该文档按 XML/XHTML 解析（响应为 text/plain 或被转义时不会按预期工作），现代浏览器需按实际解析路径实测。

## 触发条件

- 目标浏览器启用 XSS Auditor（旧版 Chrome，或 `X-XSS-Protection: 1` 的内嵌 Chromium）。
- 攻击者能把响应变为 XML：反射内容可放在 XML 文档结构中，且响应 Content-Type 为 `text/xml`/`application/xml`（可经服务端首字节嗅探得到）。
- 反射内容未被 HTML/XML 转义，可在文档顶层插入元素。
- 浏览器解析 XML 时会把 XHTML 命名空间的 `script` 元素当作可执行脚本。

## 利用步骤

1. 确认反射点能把内容原样写入响应体，并能让响应以 `<?xml` 开头（例如 `/.well-known/acme-challenge/<payload>`，服务端按首字节嗅探将 `<?xml` 判为 `text/xml`）。
2. 构造 XML 载荷：`<?xml version="1.0"?><x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(document.domain);</x:script>`（原文把 `)` 写作 `&#x29;`）。
3. 按回显方式对 payload 做 URL 编码（路径或参数），发送给旧版 Chrome。
4. 观察弹窗：原文截图显示旧版 Chrome 成功弹出 `document.domain`，且未触发 XSS Auditor。
5. 把 `alert` 换成窃取 Cookie、以受害者身份发起同源请求等实际代码。

## PoC

```text
# 原文 PoC（放在存在路径回显的 /.well-known/acme-challenge/ 后，旧版 Chrome）
/.well-known/acme-challenge/%3C%3fxml%20version=%221.0%22%3f%3E%3Cx:script%20xmlns:x=%22http://www.w3.org/1999/xhtml%22%3Ealert%28document.domain%26%23x29%3B%3C/x:script%3E
```

URL 解码后得到的响应内容：

```xml
<?xml version="1.0"?><x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(document.domain&#x29;</x:script>
```

其中 `&#x29;` 为 `)` 的 XML 字符引用，脚本解析后即 `alert(document.domain)`；原文截图显示弹窗成功。

## 变体与关联

- 同类机制：[[web-generic-xss-xml-xhtml-namespace-body-onload]]（XML 反射点用 `xmlns:a` + `a:body onload` 绕过 `<script>` 黑名单）、[[web-generic-file-upload-xml-xhtml-namespace-script-xss]]（上传 .xml + `prefix:script`，存储型）。
- 同一场景：[[web-generic-xss-acme-http01-challenge-path-reflection]]（本载荷用于 ACME http-01 路径回显点）、[[web-generic-xss-content-sniff-first-byte-magic-mime]]（`<?xml` 经嗅探得到 text/xml 这一步）。
- 其他 Auditor 绕过思路：[[web-generic-xss-chrome-xss-auditor-reflection-mismatch-bypass]]（响应与 URL 文本不一致）、[[web-generic-xss-chrome-xss-auditor-cdn-http-https-upgrade-mismatch]]（CDN 协议升级）、[[web-generic-xss-auditor-script-strip-identifier-rebuild-bypass]]、[[web-generic-xss-esi-assign-vars-tag-split-xssauditor-bypass]]。
- 变体（推断，需实测）：XML 中改用默认命名空间 `<script xmlns="http://www.w3.org/1999/xhtml">` 写的 script 元素，或在 `x:script` 中写事件属性形式。

## 检测与防御

- 防御：不要按响应内容嗅探 Content-Type，反射点一律显式 `Content-Type: text/plain` + `X-Content-Type-Options: nosniff`；对反射内容做上下文输出编码，使攻击者无法插入 XML 元素；设置 CSP 禁止内联脚本（`script-src` 不含 `'unsafe-inline'`）。
- 检测：请求路径/参数中出现 `<?xml`、`xmlns:x=`、`x:script`、`w3.org/1999/xhtml` 等组合；响应为 text/xml 且其中含源自请求的 `<script` 命名空间元素。
