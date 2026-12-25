---
id: web-generic-xss-jeesns-cleanxss-case-blacklist-bypass
title: JEESNS 1.3 微博评论存储型 XSS（CVE-2018-19178）：XssHttpServletRequestWrapper 事件关键字黑名单大小写绕过与 object data URI 绕过
type: scenario
domain: web
path: web/generic/xss
technique: jeesns-cleanxss-case-sensitive-event-blacklist-bypass
tags:
- xss
- stored-xss
- java
- filter-bypass
- blacklist-bypass
- case-sensitivity
- jeesns
- cve-2018-19178
- object
- data-uri
cve:
- CVE-2018-19178
severity: medium
confidence: high
affected_versions: JEESNS 1.3
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1236
  verified_at: '2026-12-14T08:59:36+08:00'
  notes: 已对照原文与图18/19核对：cleanXSS 事件关键字 replaceAll 无 (?i)、confirm 不在关键字表，object data:base64 与 svg/onLoad、img ONERROR 载荷均在 JEESNS 1.3 实测弹窗；CVE-2018-19178 与原文一致；affected_versions 与原文“JEESNS 1.3”一致。未验证点：未独立复测不同浏览器对 data URI 子文档的执行差异。
url: /docs/web/generic/xss/web-generic-xss-jeesns-cleanxss-case-blacklist-bypass/
draft: false
kb_aliases:
- JEESNS 存储型 XSS
- CVE-2018-19178
- cleanXSS 绕过
- 事件黑名单大小写绕过
- XssHttpServletRequestWrapper 绕过
- object data URI XSS
- 下划线前缀事件黑名单绕过
---

## 一句话结论

JEESNS 1.3 的全局 XSS 过滤器 `XssHttpServletRequestWrapper.cleanXSS` 采用标签/事件关键字黑名单，但事件关键字的 `replaceAll` 未加大小写不敏感标志（`onload`、`onerror`、`alert` 只按小写匹配），且标签黑名单只覆盖 `script/style`；因此微博评论内容用 `<svg/onLoad=confirm(1)>`、`<img src="x" ONERROR=confirm(0)>` 做大小写变形，或用 `<object data="data:text/html;base64,...">` 换嵌入标签并把脚本 base64 编码，即可绕过过滤器存储进库，在浏览微博列表的用户（含管理员）浏览器中执行（CVE-2018-19178）。

## 原理

- **过滤器结构**：`cleanXSS(value)` 先做若干正则替换：把 `<style>`/`</style>`/`<script>`/`</script>`/`<script` 转成 HTML 实体（带 `(?i)`，大小写不敏感），删除 `eval(...)`，去掉带引号的 `javascript:`；随后遍历事件关键字数组（`onmouseover`、`onclick`、`onload`、`onunload`、`onerror`、`onfocus` 等二十余个，外加 `alert`），对每个关键字执行 `value.replaceAll(keyword, "_" + keyword)`，即给命中处加 `_` 前缀使其失效。
- **缺口一：事件关键字匹配区分大小写**。该 `replaceAll` 的正则没有 `(?i)`，只匹配全小写形式；而 HTML 属性名/事件名对大小写不敏感，`onLoad`、`ONERROR` 在浏览器中仍会触发。因此把事件名写成驼峰或全大写（`<svg/onLoad=confirm(1)>`、`<img src="x" ONERROR=confirm(0)>`）即可原样通过过滤器；且 `confirm`、`prompt` 不在关键字表中（只列了 `alert`），函数名也无需变形。
- **缺口二：标签黑名单只防 script/style**。过滤器不限制 `object`/`embed`/`iframe` 等嵌入元素与 `data:` 协议，`<object data="data:text/html;base64,...">` 会作为独立 HTML 子文档加载；payload 里的 `<script>` 和 `alert` 都以 base64 编码存在，字面上不含任何被过滤关键字，浏览器解码后照常执行（不透明源内弹窗）。
- **存储链**：微博评论接口 `/comment/{weiboId}`（POST，参数 `content`）经该包装器过滤后调用 `weiboCommentService.save` 落库，微博列表 `/weibo/list` 将评论内容按 HTML 渲染，形成低权限登录用户写入、其他用户/管理员查看时触发的存储型 XSS。漏洞根因是"黑名单枚举 + 大小写敏感匹配"与浏览器解析语义不一致，而非某一条 payload 特殊。

## 触发条件

- 目标为 JEESNS 1.3（CVE-2018-19178），且 XssFilter 按原文方式把请求包装成 `XssHttpServletRequestWrapper`。
- 攻击者拥有可发微博评论的普通登录账号（评论接口有 `MemberUtil.getLoginMember` 登录校验）。
- 受害者访问微博列表页，评论内容以 HTML 原样输出；站点未配置 `object-src 'none'` 等严格 CSP。

## 利用步骤

1. 注册/登录普通账号，打开微博列表 `/weibo/list`，在评论框提交 payload（或直接对评论接口 POST）。
2. 先探测过滤器行为：提交含小写 `onerror`/`alert` 的内容会被加 `_` 前缀失效；改用大小写变形或 base64 编码的 object 载体。
3. 提交 `<svg/onLoad=confirm(1)>` 或 `<img src="x" ONERROR=confirm(0)>`，刷新/让受害者访问列表页确认弹窗。
4. 或提交 `<object data="data:text/html;base64,<base64(含script的HTML)>">`，确认内嵌页面执行脚本。
5. 实战可把 `confirm` 换成读取 `document.cookie` 并经图片/跳转外带，或替换为伪造登录框、后台操作请求。

## PoC

```html
<!-- 大小写变形绕过事件关键字黑名单（confirm 不在关键字表） -->
<svg/onLoad=confirm(1)>
<img src="x" ONERROR=confirm(0)>

<!-- object data URI 绕过标签黑名单；base64 解码为 <script>alert("Hello");</script> -->
<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgiSGVsbG8iKTs8L3NjcmlwdD4=">
```

## 变体与关联

- 大小写变体：任意事件名的大小写混写（`OnMouseOver`、`oNfOcUs`）均可绕过无 `(?i)` 的替换；`alert` 被列入黑名单时改用 `confirm`/`prompt` 或把函数名拆分拼接。
- 载体变体：`<embed src="data:text/html;base64,...">`、`<iframe src="data:text/html;base64,...">`；`data:` 被禁时回到事件属性载体。
- 关联：[[web-generic-xss-icecms-object-data-uri-stored-xss]]（同为 Java CMS 用 `<object data="data:text/html,...">` 绕过上一版关键字修复）；[[web-generic-xss-uppercase-transform-entity-long-s-bypass]]（大小写/实体语义差异类绕过）；[[web-generic-xss-guestbook-title-marquee-onstart-blacklist-gap]]（换黑名单未收录事件）。
- 边界：若过滤器改为白名单 HTML 清洗或输出时统一编码，此类 payload 失效；`data:` 子文档为不透明源，直接读父页 Cookie 受限，但脚本执行本身已成立。

## 检测与防御

- 检测：请求体中出现大小写混写的事件属性（`onLoad=`、`ONERROR=`）、`<object`/`<embed`/`<iframe` 配 `data:`、base64 长串；数据库中评论内容含 HTML 标签；列表页出现异常弹窗。
- 防御：放弃关键字黑名单，改用 HTML 白名单 sanitizer（如 OWASP Java HTML Sanitizer）或按输出上下文编码；如需临时加固，关键字匹配必须 `(?i)` 且覆盖标签/协议全集（仍不推荐）。
- 加固：CSP 配置 `object-src 'none'`、`script-src` 白名单；会话 Cookie 设 HttpOnly；评论内容先审后发并对存储内容定期扫描。

## 备注

- 原文另含一个教学用留言板项目的反射型（`resp.getWriter().print(request.getParameter("msg"))`）与存储型（Servlet `request.setAttribute` + JSP `<%= %>` 直出）示例，属教科书式 Java Web XSS，已由既有通用 XSS 与 Java 存储型 XSS 审计卡覆盖，未单独建卡。
- 修复方案章节（全局过滤器、xssProtect、commons-lang 转义）为防御内容，不建卡。
