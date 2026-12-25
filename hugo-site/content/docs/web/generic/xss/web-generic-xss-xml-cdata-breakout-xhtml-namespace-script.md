---
id: web-generic-xss-xml-cdata-breakout-xhtml-namespace-script
title: XML 响应 CDATA 闭合后注入 XHTML 命名空间 script：text/xml 下的 XSS 绕过标签过滤
type: scenario
domain: web
path: web/generic/xss
technique: xml-cdata-breakout-xhtml-namespace-script-xss
tags:
- xss
- xml
- cdata
- xhtml
- namespace
- content-type
- bypass
- spring
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:09:29+08:00'
  notes: 已对照原文 Day10 payload 与弹窗截图核对；CDATA 闭合、XHTML 命名空间 script、末尾重开 CDATA 与原文一致；服务端模板未给出，未在本机复跑
url: /docs/web/generic/xss/web-generic-xss-xml-cdata-breakout-xhtml-namespace-script/
draft: false
kb_aliases:
- CDATA 闭合 XSS
- XML 命名空间 script
- text/xml XSS
- xhtml script 标签
- CDATA breakout XSS
- XML 响应注入脚本
---

## 一句话结论

当接口以 `Content-Type: text/xml` 返回、并把用户输入放进 CDATA 段时，提交 `test]]>` 可以提前闭合 CDATA，再注入 `<something:script xmlns:something="http://www.w3.org/1999/xhtml">alert(1)</something:script>`：命名空间把该元素绑定到 XHTML，浏览器按 XHTML 的 `script` 元素执行其中代码，最后用 `<![CDATA[` 重新打开 CDATA 保持模板尾部结构合法，从而在 XML 响应中完成 XSS。

## 原理

- **CDATA 的边界**：XML 的 CDATA 段以 `<![CDATA[` 开始、以 `]]>` 结束；段内 `<`、`>`、`&` 等不按标记解析。如果用户输入被直接放进 CDATA 且未过滤 `]]>`，输入里的 `]]>` 会提前结束 CDATA，后续内容被当作 XML 标记解析。
- **命名空间绑定**：注入元素写成带前缀的 `<something:script xmlns:something="http://www.w3.org/1999/xhtml">`，`xmlns:something` 把前缀绑定到 XHTML 命名空间。命名空间感知的 XML/XHTML 解析器看到的是 XHTML 命名空间下的 `script` 元素，而不是名为 `something:script` 的未知元素，因此按脚本元素执行。
- **text/xml 的作用**：响应声明为 `text/xml`（或 `application/xml`）时，浏览器按 XML 文档解析，命名空间声明生效；若响应是普通 `text/html`，`xmlns` 前缀不会让元素变成 script，因此该手法依赖 XML 解析路径。
- **尾部闭合**：注入的 `<something:script>...</something:script>` 之后再用 `<![CDATA[` 重新打开 CDATA，使模板原本追加的 `]]>` 正常闭合，避免响应剩余部分破坏 XML 结构导致解析失败。
- 为什么成立：过滤只关注常见 HTML 标签/关键字时，`]]>`、`xmlns:`、带前缀的 `script` 都不在规则内；而 XML 解析器对命名空间的处理让这些字符组合变成可执行脚本。

## 触发条件

- 接口响应 `Content-Type` 为 `text/xml`/`application/xml`（或前端以 XML/XHTML 方式解析响应）；
- 用户输入被直接放入 CDATA 段，且 `]]>` 未被转义/过滤；
- 浏览器按 XML 解析并支持 XHTML 命名空间脚本执行；
- 页面无 CSP 阻止内联脚本。

## 利用步骤

1. 确认响应类型为 XML、输入在 CDATA 段内回显（观察 `<![CDATA[` 包裹与回显位置）。
2. 用 `test]]>` 闭合 CDATA，观察后续输入是否被当作标记解析（如注入普通标签看是否生效）。
3. 注入命名空间 script 载荷：`<something:script xmlns:something="http://www.w3.org/1999/xhtml">alert(1)</something:script>`，末尾补 `<![CDATA[` 重新打开 CDATA。
4. 对 payload 做 URL 编码后发送，观察是否弹窗；成功后替换为实际利用代码（窃取 cookie、发起请求等）。

## PoC

```http
POST /webdav HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

name=test]]><something%3Ascript%09xmlns%3Asomething%3D%22http%3A%2F%2Fwww.w3.org%2F1999%2Fxhtml%22%3Ealert(1)%3C%2Fsomething%3Ascript%3E%3C![CDATA[
```

解码后的注入片段：

```xml
test]]><something:script xmlns:something="http://www.w3.org/1999/xhtml">alert(1)</something:script><![CDATA[
```

说明：示例响应为 `text/xml`，服务端把 name 放入 CDATA；具体模板包裹方式需按目标确认。

## 变体与关联

- 命名空间元素不一定用 `script`：也可绑定 XHTML 后使用 `<a:body onload=...>` 等事件载体，参见 [[web-generic-xss-xml-xhtml-namespace-body-onload]]（无 CDATA 闭合的 XML 命名空间 XSS）。
- 前缀名可任意（`x:script`、`a:script`），关键是 `xmlns:<prefix>` 指向 `http://www.w3.org/1999/xhtml`。
- 若 CDATA 被正确转义，可尝试其它 XML 解析差异：注释闭合、处理指令、外部实体（XXE）等，但需相应条件。
- 关联：[[web-generic-xss-scriptless-execution-vectors]]（无 script 标签的常规载体）。
- 边界：响应按 HTML 解析、输入被 XML 实体编码、解析器不展开命名空间或 CSP 禁止内联脚本时失效。

## 检测与防御

- 防御：对进入 XML 的用户输入做 XML 实体编码（至少转义 `<`、`>`、`&`、引号），禁止直接放入 CDATA；不要把用户输入拼进 XML 文档模板，改用 XML 序列化器生成。
- 防御：尽量避免返回 `text/xml`/`application/xml` 承载用户内容；配合 CSP 禁止内联脚本。
- 检测：请求参数中出现 `]]>`、`xmlns:`、带前缀的 `script`、`<![CDATA[` 等组合；XML 响应中出现由请求回显的命名空间声明或脚本元素。
