---
id: web-java-framework-struts2-s2-002-includeparams-xss
title: Struts2 S2-002：s:url/s:a 标签 includeParams=all 将 URL 解码后的请求参数名拼入链接导致反射 XSS
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-s2-002-includeparams-xss
severity: medium
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
tags:
- java
- struts2
- xss
- taglib
- reflection
- url-encoding
- s2-002
- cve-2008-6505
cve:
- CVE-2008-6505
affected_versions: Struts 2.0.0 - 2.1.8.1
verification:
  verified_by: verifier-V1005
  verified_at: '2026-11-22T03:38:22+08:00'
  notes: 已对照原文全文与全部10张图核对：includeParams=all 经 mergeRequestParameters 合并 URL 解码后的 getParameterMap 参数名、includeParams=get 因 getQueryString 不解码不触发、URLHelper.buildUrl 直接拼接（encodeResult=false 时 link.toString()），与图3/4/5/6/10一致；PoC 与图7弹窗一致；图9官方通告截图证实2.0.11.1修复不完整、最小修复版本2.2.1，CVE-2008-6505对应S2-002正确；无 sources/作者/URL 泄漏，路径合法
url: /docs/web/java/framework/struts2/web-java-framework-struts2-s2-002-includeparams-xss/
draft: false
kb_aliases:
- S2-002
- Struts2 XSS
- s:url XSS
- s:a XSS
- includeParams XSS
- CVE-2008-6505
---

## 一句话结论

Struts2 的 `<s:url>`/`<s:a>` 标签在 `includeParams="all"` 时会把 `request.getParameterMap()` 中经 URL 解码的参数名合并进 `this.parameters`，再由 `URLHelper` 直接拼接进生成的链接/HTML，参数名中的 `<script>` 等标签因此未经 HTML 转义进入响应，构成反射型 XSS（S2-002 / CVE-2008-6505）。

## 原理

- JSP 渲染 Struts 标签时，`org.apache.struts2.views.jsp.ComponentTagSupport#doStartTag()` 取得对应组件（`s:url` 对应 `org.apache.struts2.components.URL`）并调用 `component.start()`。
- `URL#start()` 按 `includeParams` 分支处理：
  - `none`：只合并空 Map；
  - `all`：先 `mergeRequestParameters(this.value, this.parameters, this.req.getParameterMap())`，再 `includeGetParameters()`（取 `req.getQueryString()`）与 `includeExtraParameters()`；
  - `get`/其它：只走 `includeGetParameters()`/`includeExtraParameters()`。
- 关键差异在数据来源：`getParameterMap()` 的参数名由 Servlet 容器做过 **URL 解码**，所以请求里 `%3Cscript%3Ealert(1)%3C/script%3E=hello` 这样的参数名会还原为 `<script>alert(1)</script>`；而 `getQueryString()` 返回的是 **未解码的原始查询串**（`%3Cscript%3E...`），拼进链接后仍是百分号编码，不会形成标签。
- 合并后的 `this.parameters` 交给 `URLHelper.buildUrl()`，其中 `buildParametersString(params, link)` 把参数键值直接拼接为 `?name=value` 形式；当 `encodeResult` 为 false 时走 `link.toString()`，参数名中的 `<script>` 原样出现在输出的 `href`/URL 文本中。
- 因此 `includeParams="all"` 是必要条件：只有它额外引入了 URL 解码后的参数名 Map；`includeParams="get"` 仅用未解码的 query string，即使参数名含 `%3Cscript%3E` 也不会被浏览器当作标签执行。这解释了官方通告"除 none 外都可触发"与实际测试只有 `all` 成功的差异。
- 官方通告同时指出 `<s:a>` 还有第二种形态：参数值中的未转义双引号可闭合 `href` 属性，从而跳出属性注入 HTML 代码。

## 触发条件

1. 目标使用受影响 Struts2 版本（2.0.0 - 2.1.8.1，2.0.11.1 修复不完整）。
2. JSP 中存在使用 `<s:url>` 或 `<s:a>` 且设置 `includeParams="all"` 的标签（或属性值可由请求/配置动态求值为 all）。
3. 攻击者能向该 JSP/action 发送带恶意参数名的 GET 请求；参数名能被容器解码并进入 `getParameterMap()`。
4. 生成的链接被输出到 HTML 页面（href 或页面文本）且未再经过应用层 HTML 转义。

## 利用步骤

1. 识别使用 Struts2 标签库的页面/action，观察响应中是否存在回显当前请求参数的链接（`?param=...` 被拼回 href）。
2. 判断标签的 `includeParams` 取值：向目标附加任意参数并观察链接是否自动带上该参数；若带上则可能为 `all` 或 `get`。
3. 用参数名注入测试载荷（参数名而非参数值），例如 `?<script>alert(1);</script>=hello`；`includeParams=all` 时参数名被容器解码后原样拼入链接。
4. 观察响应中链接是否出现未转义的 `<script>`，浏览器渲染后弹窗即确认。

## PoC

原文最小验证（Tomcat 8.5.47 + struts-2.0.8，页面含 `<s:url action="login" includeParams="all"/>`）：

```
http://localhost:8081/struts2-001/login.action?<script>alert(1);</script>=hello
```

浏览器弹窗 `1`。若浏览器/中间层对 `<` 做了编码，可用 URL 编码形式 `%3Cscript%3Ealert(1)%3C/script%3E=hello`——容器解码 `getParameterMap()` 后仍还原为 `<script>`。

对照：同一请求在 `includeParams="get"` 下不触发，因为 `getQueryString()` 不解码，输出保持在链接中的 `%3Cscript%3E` 编码形态。

## 变体与关联

- `<s:a>` 双引号闭合：官方通告指出参数值中的 `"` 未被转义，可闭合 `href` 属性后注入任意 HTML/JS；2.0.11.1 才转义双引号。
- 2.0.11.1 的修复只是把 `<script` 递归替换为 `script`，可用 `<script 1>alert(1)</script>` 之类变形绕过；官方后续确认 2.0.11.1 修复不完整，2.2.1 才是最小修复版本。
- 和其他 Struts2 标签二次解析漏洞（S2-001/S2-007/S2-059 等 OGNL 求值）不同，本场景是标签渲染层的 HTML 注入，不涉及表达式执行，危害为反射 XSS（可结合会话窃取/钓鱼）。
- 任何"把 URL 解码后的参数名拼回 HTML 链接"的自定义标签/框架都有同类风险；审计时关注 `getParameterMap()` 结果直接拼 HTML 的代码路径。

## 检测与防御

- 升级至 2.2.1+（官方最小修复版本）；仅升到 2.0.11.1 不足以修复。
- 标签层：避免 `includeParams="all"`；必须使用时确保输出链接在写入 HTML 前经过 HTML 实体编码（对 `"`、`<`、`>`、`&` 全部转义）。
- 全局输出编码（如 OWASP Java Encoder）覆盖标签生成的 href 与文本节点；不要依赖仅替换 `<script` 字符串的黑名单修复。
- WAF/流量检测：请求参数名中出现 `<script`、`%3Cscript`、`onerror=`、引号等异常字符；关注参数名而非仅参数值。
- 代码审计：搜索 JSP 中 `includeParams="all"` 的 `<s:url>`/`<s:a>`，以及 Java 层用 `getParameterMap()` 键名拼接 HTML/URL 的位置。
