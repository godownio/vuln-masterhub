---
id: web-generic-xss-ssm-edu-course-search-el-value-reflected
title: SSM 网校课程搜索反射型 XSS：@ModelAttribute 查询对象 courseName 经 JSP EL 未编码回显到 input value 属性
type: scenario
domain: web
path: web/generic/xss
technique: ssm-course-search-modelattribute-el-value-reflected-xss
tags:
- xss
- reflected-xss
- java
- spring-mvc
- jsp
- el
- ssm
- mybatis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1439
  verified_at: '2026-12-20T20:23:05+08:00'
  notes: '已对照原文与截图核对：搜索表单 action=${ctx}/front/showcoulist method=post、name=queryCourse.courseName、value=${queryCourse.courseName} 未编码回显（图 10/11）、CourseService.queryCourseList 第 61 行（图 07）、CourseMapper XML 用 #{} 预编译（图 09，非注入点）；原文只给搜索后弹窗截图未给 payload 文本，卡内已注明演示 payload 为按回显位置推导；产品名/作者已匿名化（SSM 网校占位）'
url: /docs/web/generic/xss/web-generic-xss-ssm-edu-course-search-el-value-reflected/
draft: false
kb_aliases:
- 课程搜索反射型 XSS
- queryCourse.courseName 回显 XSS
- JSP EL 输入框 value 属性回显
- Spring @ModelAttribute 回显 XSS
- 搜索框属性闭合 XSS
---

## 一句话结论

某 Java SSM（Spring + Spring MVC + MyBatis）网校系统的课程列表搜索框以 `queryCourse.courseName` 为参数名提交，Spring MVC 用 `@ModelAttribute` 把它绑定进 `QueryCourse` 查询对象，JSP 模板又把该字段用 EL `${queryCourse.courseName}` 原样写回 `<input ... value="...">`，未做 HTML 编码；在搜索词里注入引号闭合属性（如 `"><img src=x onerror=alert(1)>`）即可触发反射型 XSS。

## 原理

- **数据流**：课程列表页搜索表单 `action="${ctx}/front/showcoulist" method="post"`，输入框 `name="queryCourse.courseName"` → `CourseController` 以 `@ModelAttribute` 绑定 `QueryCourse` 查询对象 → `CourseService.queryCourseList(query)` → `CourseMapper.queryCourseList`（该 Mapper XML 用 `#{}` 预编译，`subjectId`/`count` 均参数化，不是 SQL 注入点）→ 结果返回前台页面渲染。
- **回显点**：搜索框 `value="${queryCourse.courseName}"`。JSP EL 直接输出对象属性字符串，不做 HTML 实体编码；只有 `<c:out>`（默认 escapeXml=true）、`fn:escapeXml()` 或 Spring `<form:input>` 标签才会转义。请求里的 `queryCourse.courseName` 因此原样进入响应 HTML。
- **上下文**：回显位于双引号包围的 `value` 属性内，需要闭合引号并打断标签：`">` 后接 `<script>alert(1)</script>` 或 `<img src=x onerror=alert(1)>` 等。
- **反射型**：该值不落库、来自本次请求；诱导已登录用户（含管理员）访问攻击者构造的搜索请求，即在其浏览器执行脚本。
- **审计要点**：表单回显是常见交互，容易误以为"经过 Spring 模型绑定就被处理过"；模型绑定只做参数到对象的类型转换，不负责输出编码。

## 触发条件

- SSM 网校/教育系统的前台课程搜索入口（课程列表页搜索框，POST `${ctx}/front/showcoulist`），参数 `queryCourse.courseName` 由 `@ModelAttribute` 绑定并在响应页回显。
- JSP 使用 `${queryCourse.courseName}`（或 `<%= %>`）直接输出到 HTML 属性，没有 `<c:out>` / `fn:escapeXml` / `<form:input>` 转义。
- 攻击者可构造搜索请求并诱导受害者触发（或该页面无需登录直接自触发）。

## 利用步骤

1. 打开课程列表页，搜索一个标记字符串，查看响应 HTML 中 `value="..."` 是否原样回显。
2. 构造属性闭合 payload：`"><img src=x onerror=alert(1)>`，URL 编码后作为 `queryCourse.courseName` 提交。
3. 响应页解析并执行脚本（原文以搜索后弹出受控内容对话框验证）。
4. 替换为窃取 Cookie / 发起同源请求的载荷，把构造好的表单或自动提交页面发给已登录管理员。

## PoC

```http
POST /front/showcoulist HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

queryCourse.courseName=%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E
```

回显（示意）：

```html
<input type="text" placeholder="输入你想学的课程" name="queryCourse.courseName" value=""><img src=x onerror=alert(1)>">
```

注：原文未贴具体 payload 文本，仅给出搜索后弹出受控内容对话框的截图；以上为按回显位置推导的最小化示例。

## 变体与关联

- 关联：[[cookieshop-goods-search-keyword-reflected-xss]]（搜索参数 `${param.keyword}` 在文本上下文回显）、[[web-generic-xss-edmodo-bookmarklet-login-url-hidden-input-breakout]] 与 [[web-generic-xss-request-header-html-attribute-breakout]]（input value 属性闭合注入）、[[web-generic-xss-dedecms-story-books-keyword-admin-reflected]]（后台搜索关键字回显）。
- 变体：回显点也可能在 `<title>`、分页链接、面包屑等其它 HTML 上下文，payload 需按上下文调整。
- 边界：若模板改用 `<c:out>`/`fn:escapeXml` 或 Spring 表单标签默认转义则不可利用；若响应带 CSP 限制内联脚本，需改外链脚本或事件处理器绕过。

## 检测与防御

- 修复：JSP 输出统一用 `<c:out value="${queryCourse.courseName}"/>` 或 `fn:escapeXml`；表单改用 Spring `<form:input path="courseName"/>`（默认 HTML 转义）。
- 审计：grep JSP 中 `${...}` 出现在 `value=`、`href=`、`src=` 等属性中的位置，关注来自请求对象的模型属性。
- 缓解：Cookie 设置 HttpOnly；部署 CSP 禁止 inline script；对搜索参数中的引号/尖括号做 WAF 拦截。
