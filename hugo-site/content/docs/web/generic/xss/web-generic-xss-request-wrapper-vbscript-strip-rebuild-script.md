---
id: web-generic-xss-request-wrapper-vbscript-strip-rebuild-script
title: 'XSSRequestWrapper 黑名单删除 vbscript: 的反向利用：<scrivbscript:pt>alert(1)</scrivbscript:pt> 经 stripXSS 删除后还原为 <script>alert(1)</script>'
type: scenario
domain: web
path: web/generic/xss
technique: xss-request-wrapper-vbscript-strip-rebuild-script
tags:
- xss
- filter-bypass
- java
- blacklist
- xss-request-wrapper
- payload-construction
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:28:08+08:00'
  notes: '已对照原文核对：XSS_REQUEST_WRAPPER 条款给出 <scrivbscript:pt>alert(1)</scrivbscript:pt>，移除 vbscript: 后变为 <script>alert(1)</script>，并列出仅覆盖参数/简单替换可绕过/黑名单脆弱三点；规则执行顺序(stripXSS 先清 script 再删 vbscript:)为按公开 XSSRequestWrapper 实现推断、原文只给结果，卡内已注明且 confidence=medium；原文为工具规则翻译列表，无受影响版本未填；未实测；dedup 仅related(关键字拆分/编码绕过/后端标签黑名单等不同机制)保留'
url: /docs/web/generic/xss/web-generic-xss-request-wrapper-vbscript-strip-rebuild-script/
draft: false
kb_aliases:
- XSSRequestWrapper 绕过
- stripXSS 绕过
- <scrivbscript:pt>
- 删 vbscript 还原 script
- XSSRequestWrapper 黑名单
- replaceAll 黑名单 重建 script
---

## 一句话结论

网上广为流传的 Java `XSSRequestWrapper`（给 `HttpServletRequest` 套 `HttpServletRequestWrapper`，在 `stripXSS` 里用 `replaceAll` 黑名单依次删除 `<script>`、`javascript:`、`vbscript:` 等）可被“在标签名里塞进 `vbscript:` 让它删”的方式绕过：提交 `<scrivbscript:pt>alert(1)</scrivbscript:pt>`，过滤器删除两处 `vbscript:` 后正好拼回 `<script>alert(1)</script>`，过滤后的值被回显到页面时 JS 照常执行。

## 原理

- **XSSRequestWrapper 的常见做法**：许多公开博客给的 XSS 过滤是指定一个请求包装器，在 `getParameter`/`getHeader` 等取值时先跑 `stripXSS()`，用一串正则 `replaceAll(..., "")` 黑名单删掉 `<script>...</script>`、`</script>`、`<script(.*?)>`、`eval(...)`、`javascript:`、`vbscript:`、`onload=` 等（“把匹配内容替换为空”）。
- **删除式黑名单可被“自拼”**：黑名单是删除匹配子串，如果攻击者把会被删除的子串插进目标标签名字符串内部，删除动作本身就成了拼接器——`<scri` + `vbscript:` + `pt>` 删除 `vbscript:` 后得到 `<script>`；`</scri` + `vbscript:` + `pt>` 同理得到 `</script>`。
- **为什么删完还能活**：原始输入里没有字面量 `<script>` / `</script>`（中间夹着 `vbscript:`），所以前面针对 script 标签的正则都不命中；由文中给出的结果（输入经过滤器处理后变成 `<script>alert(1)</script>`）可反推该包装器的 `vbscript:` 删除规则在 script 标签清理之后执行，删掉 `vbscript:` 拼出的 `<script>` 不会再被后续规则清理。
- **其他脆弱面**：这类包装器只覆盖参数（没有覆盖 HTTP 头/侧信道输入）、简单替换很容易绕过、黑名单本身脆弱（应改用上下文相关输出编码或白名单清洗）。
- **边界**：能否成功取决于目标所用 XSSRequestWrapper 的具体实现——若实现循环替换到稳定、删除后再跑一遍 `<script>` 规则或调整了规则顺序则可能被拦；只有过滤后的值被反射/存储到 HTML 响应并被执行才有 XSS 效果；使用模板自动转义或白名单清洗的站点不适用。

## 触发条件

- 目标 Java Web 应用使用了这类黑名单式 `XSSRequestWrapper`：`stripXSS` 用 `replaceAll("(?i)vbscript:", "")` 一类规则删除 `vbscript:`，且 script 标签类规则的清理先于 `vbscript:` 删除执行。
- 参数经该包装器过滤后会被输出到 HTML 响应（反射型/存储型均可），浏览器按 HTML 解析。
- 输入可包含完整尖括号结构（过滤只删 `vbscript:`，不会在删除前处理 `<`/`>`）。

## 利用步骤

1. 识别目标是否使用 `XSSRequestWrapper` 类黑名单过滤（源码/常见公开实现特征：`HttpServletRequestWrapper` + `stripXSS` + `replaceAll("(?i)vbscript:`）。
2. 构造输入：`<scrivbscript:pt>alert(1)</scrivbscript:pt>`（需要属性/外链时按同样思路构造，如 `<scrivbscript:pt src=//evil>`）。
3. 观察过滤过程：原串没有字面量 `<script>`、`</script>`，相关规则不命中；执行到 `vbscript:` 删除规则时两处 `vbscript:` 被删，输出 `<script>alert(1)</script>`。
4. 过滤后的值回显到 HTML 页面时浏览器执行 JS，弹窗验证。

## PoC

```text
输入（参数值）：
  <scrivbscript:pt>alert(1)</scrivbscript:pt>

常见 XSSRequestWrapper.stripXSS() 规则顺序示意：
  replaceAll("(?i)<script>(.*?)</script>", "")   // 原串无字面 <script>，不命中
  replaceAll("(?i)</script>", "")                 // 不命中
  replaceAll("(?i)<script(.*?)>", "")             // 不命中
  replaceAll("(?i)eval\\((.*?)\\)", "")           // 不命中
  replaceAll("(?i)javascript:", "")               // 不命中
  replaceAll("(?i)vbscript:", "")                 // 命中：两处 vbscript: 被删除

删除后：
  <scri + pt>alert(1)</scri + pt>  ->  <script>alert(1)</script>
```

## 变体与关联

- 变体：同一“插入会被删除的子串、删除后还原关键字”的思路可用于 `javascript:` 等其它删除型黑名单规则，也可做双写（`<scr<script>ipt>`）等经典重建。
- 变体：该类包装器常漏掉 HTTP 头（`getHeader`/`getCookies` 或某些容器取值路径未调用 `stripXSS`），可从头部或未覆盖的输入源投递未过滤内容。
- 关联：[[web-generic-xss-auditor-script-strip-identifier-rebuild-bypass]]（同类的“删后恰好还原关键字”重建型绕过：服务端把 script 替换为空后用 `<Script>` 与 `docuscriptment`/`loscriptcation` 还原 document/location 并绕过 XSS Auditor）、[[web-generic-xss-filter-bypass-encoding-obfuscation]]（XSS 字符替换/黑名单绕过的常见手法：双写、大小写、空白替代与实体编码）、[[web-generic-xss-jeesns-cleanxss-case-blacklist-bypass]]（XssHttpServletRequestWrapper 事件关键字黑名单大小写绕过实例）。
- 边界：不同 XSSRequestWrapper 实现的规则顺序、是否循环替换、是否再做白名单/编码会影响 payload 是否成立；不同输出上下文（属性、JS 字符串、CSS）需要调整 payload。

## 检测与防御

- **防御**：不要用黑名单 `replaceAll` 做 XSS 防护；使用上下文相关的输出编码（OWASP Java Encoder / 模板自动转义），遵循 OWASP XSS Prevention Cheat Sheet；必须过滤时用白名单式清洗库（如 OWASP Java HTML Sanitizer）。
- **审计/测试**：在代码里搜 `HttpServletRequestWrapper`、`stripXSS`、`replaceAll("(?i)vbscript:`、`javascript:` 等特征；对过滤器做“插入-删除”重建型测试（`<scrivbscript:pt>`、`<scr<script>ipt>` 等）。
- **检测**：WAF/访问日志关注 `<scrivbscript:`、`<scr<script>` 等典型重建型 XSS 探针特征；对回显点做输出编码基线检查。
