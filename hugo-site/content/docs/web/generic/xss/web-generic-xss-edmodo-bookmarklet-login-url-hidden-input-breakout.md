---
id: web-generic-xss-edmodo-bookmarklet-login-url-hidden-input-breakout
title: Edmodo bookmarklet-login 登录表单 url 参数原样回显到 hidden input value：`"/>` 闭合属性并注入 `<script>` 的反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: hidden-input-value-attribute-breakout-reflected-xss
tags:
- xss
- reflected
- attribute-breakout
- hidden-input
- html-injection
- form
- bookmarklet
- edmodo
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1351
  verified_at: '2026-12-17T07:47:02+08:00'
  notes: 已对照原文全文与全部 8 张图片核对：POST /bookmarklet-login 的 url 参数原样回显 hidden input value 未编码、go2url 已实体编码、payload 执行弹窗 www.edmodo.com，与卡片 PoC/响应片段一致；原文为赏金报告（SaaS 无版本号），未设 affected_versions 正确；无 CVE；未执行原文 PoC
url: /docs/web/generic/xss/web-generic-xss-edmodo-bookmarklet-login-url-hidden-input-breakout/
draft: false
kb_aliases:
- Edmodo bookmarklet-login XSS
- bookmarklet-login url 参数反射 XSS
- 隐藏 input value 属性闭合 XSS
- hidden input 属性逃逸反射型 XSS
- 登录表单参数回显 hidden input XSS
- 双引号尖括号闭合 value 属性注入 script
---

## 一句话结论

Edmodo 的 `/bookmarklet-login` 登录表单在 POST 后把客户端提交的 `url` 参数原样拼进响应 HTML 的 `<input type="hidden" name="url" value="...">` 中，未做任何 HTML 实体编码；提交 `url="/><script>alert(document.domain)</script>` 即可闭合 value 属性与 input 标签并注入 `<script>`，形成反射型 XSS。

## 原理

- **输出上下文**：`POST /bookmarklet-login`（页面标题 "You must login to use the Library Bookmarklet"）在登录表单提交后重新渲染页面，响应里有一组隐藏域，其中 `<input type="hidden" name="url" value="...">` 的 value 直接取自请求参数 `url`。
- **编码缺失**：同一响应中 `go2url` 隐藏域把 `url` 参数作为 `/bookmarklet?url=...&title=` 字符串的一部分输出，并做了 HTML 实体编码（`&quot;`、`&gt;`、`&lt;`、`&amp;`）；但紧邻的 `url` 隐藏域却是原文拼接：`value="` + 参数 + `" />`，说明两处输出走了不同的模板/编码路径（输出端偶发漏编码，而不是全局过滤器被绕过）。
- **为什么成立**：payload 首字符的 `"` 提前结束 value 属性，`/>` 关闭 `<input ... />` 标签，后面的 `<script>...</script>` 成为文档正文中的脚本元素，浏览器解析到即执行；HTML 解析器不会因为 `value` 属性里原本打算容纳整段字符串而拒绝闭合。最终响应片段为 `... name="url" value=""/><script>alert(document.domain)</script>" />`，剩余字符被当作普通文本。
- **反射面**：payload 仅在本次 POST 的响应回显，属于自反射型 XSS（需诱导受害者或让受害者提交该表单 / 发送该请求才触发）。文章测试了 `<script>` 被正常接受、无过滤报错，payload 直接执行 `alert(document.domain)`（弹窗显示 `www.edmodo.com`）。

## 触发条件

- 应用把某个表单参数（本例 `url`）原样输出进 HTML 属性（如 hidden input 的 `value`），且该输出点没有做 HTML 实体编码（缺少 `&quot;`/`&lt;`/`&gt;` 转义）。
- 参数未经过白名单校验（例如是否为站内路径的校验）或引号/尖括号过滤。
- 攻击者能提交带 payload 的请求并让受害者浏览器渲染该响应（POST 表单配合自动提交页面，或登录流程中参数可控）；本例需要带合法登录动作（POST 登录表单）才会回显。

## 利用步骤

1. 访问 `https://www.edmodo.com/bookmarklet-login`，页面为一个登录表单（Username or Email / Password / Login）。
2. 输入账号密码，用 Burp 拦截 `POST /bookmarklet-login` 请求，观察请求体参数：`username=...&password=...&login=Login&go2url=%2Fbookmarklet&selected_language=&url=&title=`，其中 `url`（以及 `title`）为空且会被回填。
3. 把 `url` 改成 `"/><script>alert(document.domain)</script>`（URL 编码为 `%22/%3E%3Cscript%3Ealert(document.domain)%3C/script%3E`），其余参数不动，放行请求。
4. 查看响应 HTML：`go2url` 隐藏域已做实体编码，但 `<input type="hidden" name="url" value=""/><script>alert(document.domain)</script>" />` 处 payload 被原样回显，`<script>` 执行，弹窗显示 `www.edmodo.com`。
5. 实际利用时把 `alert(document.domain)` 换成读取 Cookie 或发起带凭证请求的代码，把该 POST 表单自动提交页面投递给已登录/可登录的受害者。

## PoC

```http
POST /bookmarklet-login HTTP/1.1
Host: www.edmodo.com
Content-Type: application/x-www-form-urlencoded

username=test%40example.com&password=test123&login=Login&go2url=%2Fbookmarklet&selected_language=&url=%22%2F%3E%3Cscript%3Ealert(document.domain)%3C%2Fscript%3E&title=
```

```html
<!-- 响应节选：go2url 处已实体编码，url 处未编码 -->
<input id="go2url" type="hidden" name="go2url" value="/bookmarklet?url=&quot;/&gt;&lt;script&gt;alert(document.domain)&lt;/script&gt;&amp;title=" >
<input id="language" type="hidden" name="selected_language" value="" />
<input type="hidden" name="url" value=""/><script>alert(document.domain)</script>" />
<input type="hidden" name="title" value="" />
```

## 变体与关联

- 变体：属性用单引号包裹时改用 `'/><script>alert(1)</script>`；`<`/`>` 被过滤时可不闭合标签、直接在 value 属性内注入事件处理器（如 `" onfocus="alert(1)" autofocus="`）。
- 变体：payload 若被 `<script>` 字面量过滤，可用 `<img src=x onerror=alert(1)>`、`<svg onload=alert(1)>` 等标签替代。
- 关联：[[web-generic-xss-bluecms-guestbook-pageid-attribute-breakout]]（hidden input value 属性闭合反射 XSS，经 addslashes 过滤但 HTML 上下文引用无效）；[[web-generic-xss-request-header-html-attribute-breakout]]（请求头回显进 hidden input value、无尖括号注入事件处理器）；[[web-generic-xss-attribute-reflection-onauxclick-backtick-bypass]]（属性反射 + WAF 黑名单绕过）。
- 要点：同一响应内“别的字段已编码、这个字段没编码”的不一致输出，提示排查时要以每个输出点（而非整个参数）为单位检查上下文编码。
- 边界：对 `url` 做 HTML 实体编码（`htmlspecialchars`/模板自动转义）、或限制 `url` 只能为站内相对路径后失效；CSP 可阻断内联 script。

## 检测与防御

- 检测：对登录/回调/跳转类参数（`url`、`next`、`redirect`、`go2url`、`title` 等）fuzz `"`、`'`、`><`、`<script>`，观察响应 HTML 的 hidden input value 是否原样回显；对比同一响应中同一参数在多处输出点是否都做了实体编码。
- 修复：按输出上下文对所有回显做 HTML 实体编码（`& " ' < >`），模板引擎统一自动转义；对 `url` 这类跳转参数改为白名单校验站内路径。
- 加固：部署 CSP 禁止内联脚本；对该类只有 POST 登录后才回显的点，警惕自动提交表单的投递方式。
