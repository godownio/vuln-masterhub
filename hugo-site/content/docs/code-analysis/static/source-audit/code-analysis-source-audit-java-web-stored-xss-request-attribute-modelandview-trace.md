---
id: code-analysis-source-audit-java-web-stored-xss-request-attribute-modelandview-trace
title: Java Web 存储型 XSS 源码审计：从 request.setAttribute/ModelAndView 域共享沿实体 String 字段追到 MyBatis mapper 落库，再回看 JSP EL 未转义输出
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: java-web-stored-xss-request-attribute-modelandview-audit-trace
tags:
- code-audit
- java
- xss
- stored-xss
- jsp
- mybatis
- springmvc
- source-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V983
  verified_at: '2026-11-21T01:08:30+08:00'
  notes: 已对照原文全文与43张图中的12张（02 反射demo弹窗、06 request.setAttribute 全局搜索命中 ArticleController/AdminCommentController/CommentController、08 addComment 控制器含登录校验并调用 commentService.addComment、15 edu_comment mapper insert、33/37 WebSiteImagesTypeMapper queryAllTypeList/updateType 走 typeName/typeId、39/42/43 /admin/imagetype/getlist 修改类型名后存储型弹窗 alert(1)）核对：卡内 request.setAttribute/ModelAndView addObject→实体 String 字段→Service/DAO→MyBatis mapper 落库→JSP EL 未转义 的审计链与原文逐层一致；WebSiteImagesType.typeName、Comment、EDU_WEBSITE_IMAGES_TYPE、addComment/updateType 等类名与方法名与原文一致；PoC </td><script>alert("1")</script> 与图43一致。未验证点：注释接口 /web/comment/ajax/addcomment 因缺表报错未实际打通（原文仅完成代码层落库跟踪），卡内评论 PoC 为示例；反射 demo 的 ESAPI 修复部分未测试。原文未标 CVE/受影响版本，卡内留空正确；无 sources/URL/作者/文章ID；关联链接3个均有效。
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-java-web-stored-xss-request-attribute-modelandview-trace/
draft: false
kb_aliases:
- Java 审计之 XSS
- request.setAttribute XSS
- ModelAndView addObject XSS
- MyBatis mapper 存储型 XSS
- JSP EL 未转义
- Java 存储型 XSS 审计
---

## 一句话结论

审 Java Web 存储型 XSS 时，先用全局搜索找 `request.setAttribute(...)` 和 `new ModelAndView(...)->addObject(...)` 这类把数据放进 request/model 域的代码，沿其中实体类的 **String 字段** 追踪到 Service/DAO 与 MyBatis mapper XML 的 insert/update（确认数据会原样落库），再回到 JSP 看该字段是否用 `${...}` 直接输出且没有任何 HTML 编码——输入未过滤、落库未转义、输出未编码三点同时成立，就是一个存储型 XSS。

## 原理

- **域共享是输出入口**：Servlet 里 `request.setAttribute(name, value)` 与 Spring MVC 的 `ModelAndView.addObject(name, value)`（内部把 model 逐项 `request.setAttribute`）都会把服务端数据放进 request 域；JSP 用 EL `${name}` 取值时默认**原样输出**，不会自动做 HTML 实体编码（只有 `c:out`/`fn:escapeXml`/显式编码才会转义）。
- **String 字段是候选污点**：Java 强类型，实体类中 `int`/`Date` 等类型难以承载 HTML 标签，`String` 字段（评论内容、昵称、类型名、标题、备注等）才是 XSS payload 的载体。审计时先看实体类有哪些 String 属性，再找哪些 Controller 方法接收同名参数。
- **落库决定“存储型”**：如果 Controller 把实体原样交给 Service→DAO，MyBatis mapper XML 用 `#{field}` 把字段写进 `INSERT/UPDATE`，payload 就会持久化；之后任何查询该表并渲染到页面的功能都会触发。`#{}` 只防 SQL 注入，不做 HTML 过滤，不能阻止 XSS。
- **查询与写入共用一层**：同一条 Service/DAO 链通常同时提供增删改查；只要 update/insert 方法没有过滤，查询方法把同一字段原样返回 JSP，就形成“写入一次、所有查看者触发”的存储型 XSS。审计时找到一处未过滤的 DAO，往往意味着该模块多条增改路径都可利用。
- **为什么后台 XSS 值得关注**：后台列表、评论审核、图片类型管理等页面通常由管理员/运营查看；存储在其中的 payload 会在管理员浏览器执行，可进一步发起后台操作、读取页面数据或配合 CSRF，即使有 HttpOnly 也能造成危害。

## 触发条件

- 目标为 Java Web 应用（Servlet/JSP、Spring MVC + MyBatis），页面用 JSP EL `${...}` 输出数据库字段且未做 HTML 编码。
- 存在用户可控的 String 字段写入路径（评论、昵称、标题、分类名等），且 Controller/Service/DAO 全链未做 HTML 过滤或转义。
- 写入后存在读取并渲染该字段的页面（前台列表或后台管理页）。
- 若写入接口要求登录，普通用户/低权限账号即可；若在后台，则需要相应后台权限（弱口令、SQL 注入拖库、越权等前置）。

## 利用步骤

1. 全局搜索入口：IDEA `Ctrl+Shift+F` 搜 `request.setAttribute`、`new ModelAndView`、`addObject`，列出所有把数据放进 request/model 域的位置。
2. 找实体与 String 字段：从 Controller 的参数/查询结果跟踪到实体类（如 `Comment`、`WebSiteImagesType`），记录所有 String 属性（`content`、`typeName`、`userName` 等）。
3. 跟踪写入链：从接收该实体的 Controller 方法（如 `/web/comment/ajax/addcomment`、`/admin/imagetype/updateType`）→ Service 接口 → 实现类 → DAO → 全局搜索 mapper XML（通常与 DAO 同名 + `Mapper.xml`），确认字段通过 `#{}` 写入 `INSERT/UPDATE`，且中间没有过滤。
4. 跟踪读取链：从查询方法（如 `queryAllTypeList`、`getCommentByPage`）确认同一字段从表中查出后放入 model/request 域，对应 JSP 用 `${...}` 直接输出。
5. 构造 payload 写入：评论内容用 `<script>alert("1")</script>`；如果在表格单元格等 HTML 上下文中，用 `</td><script>alert("1")</script>` 先闭合再执行。
6. 访问展示页面（如 `/admin/imagetype/getlist`）验证弹窗；若页面结构被破坏，用浏览器开发者工具确认闭合位置后调整 payload。

## PoC

存储型评论（需登录）示例：

```http
POST /web/comment/ajax/addcomment HTTP/1.1
Host: target:82
Content-Type: application/x-www-form-urlencoded
Cookie: <已登录会话>

content=<script>alert("1")</script>&otherId=1&type=1
```

后台图片类型修改（表格内闭合）示例：

```http
POST /admin/imagetype/updateType HTTP/1.1
Host: target:82
Content-Type: application/x-www-form-urlencoded
Cookie: <后台会话>

type.typeId=1&type.typeName=</td><script>alert("1")</script>
```

JSP 输出点（漏洞成因）：

```jsp
${requestScope.content}
${type.typeName}
```

说明：参数名与路径按目标实际代码调整；payload 仅用于授权测试。

## 变体与关联

- **输出变体**：`request.setAttribute`、`ModelAndView.addObject`、`Model.addAttribute`、`@ModelAttribute` 都可能把数据带进 JSP；Thymeleaf 的 `th:utext`、JSP 的 `${}` 是常见未转义输出。
- **上下文变体**：HTML 正文、属性值、`<script>` 内、URL 属性；不同上下文需要不同闭合与编码绕过，文章示例用 `</td>` 闭合表格单元格。
- **框架变体**：Struts2 的 `<s:property value="...">`/OGNL、JSF 的输出组件、Spring 的 `ModelAndView`；审计思路相同——找用户可控 String → 落库 → 未转义输出。
- **防御变体**：ESAPI `encodeForHTML`/`encodeForJavaScript`、`c:out`、`fn:escapeXml`、Thymeleaf `th:text` 默认转义；编码必须按输出上下文选择。
- **关联**：[[code-analysis-source-audit-java-web-request-chain-injection-trace]]（同一套 Controller→Service→DAO→Mapper 跟进方法，sink 换成 SQL 注入）；[[web-generic-xss-jspxcms-comment-space-template-unescaped]]（JSP 评论模板未转义的具体实例）；[[web-generic-xss-spring-rbac-user-dept-name-stored]]（Spring 后台字段落库后未转义输出）。

## 检测与防御

- **代码修复**：JSP 输出统一用 `c:out`/`fn:escapeXml` 或 ESAPI 按上下文编码；禁用 `${...}` 直出用户数据；富文本用白名单 HTML 清洗（如 OWASP Java HTML Sanitizer）。
- **审计侧**：CI/SAST 对 `request.getParameter`/`@RequestParam`/`@ModelAttribute` → `setAttribute`/`addObject` → JSP EL 的跨文件传播做污点分析；把 `request.setAttribute`、`new ModelAndView`、`addObject` 列为 XSS sink 搜索关键词。
- **输入侧**：对昵称、标题、分类名等短字段做长度与字符白名单；富文本字段保存前做 HTML 清洗，落库前与输出前各做一次。
- **运行侧**：设置 CSP（禁止 inline script、限制 script-src）；Cookie 加 HttpOnly 降低会话窃取影响；后台管理页对高风险字段单独做输出编码。
- **检测**：日志/请求体中出现 `<script`、`onerror=`、`</td>`、`javascript:` 等特征；后台页面出现异常弹窗或被注入的 HTML；数据库字段中出现 HTML 标签。
