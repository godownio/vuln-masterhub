---
id: web-generic-xss-student-manage-admin-edit-echo-script
title: 学生管理系统后台编辑接口未编码回显：学生姓名/课程名字段注入 <script> 触发反射与存储 XSS
type: scenario
domain: web
path: web/generic/xss
technique: admin-edit-param-echo-stored-xss
tags:
- web
- xss
- stored-xss
- reflected-xss
- java
- servlet
- admin-panel
- output-encoding
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T12:51:03+08:00'
  notes: 已对照原文35张图核对：updateStudent学生姓名与updateCourse课程名script弹窗均复现，课程管理页adminCourseUrl打开即触发存储XSS；已移除作者品牌别名
url: /docs/web/generic/xss/web-generic-xss-student-manage-admin-edit-echo-script/
draft: false
kb_aliases:
- updateStudent XSS
- 学生管理系统 XSS
- 后台编辑框脚本注入
- 课程名存储型 XSS
---

## 一句话结论

学生管理系统的后台编辑功能（更新学生信息 `/admin/updateStudent`、更新课程信息 `/admin/updateCourse`）把姓名、课程名等字段原样回显到页面/弹窗，不做 HTML 编码：GET 参数 `studentName=<script>alert(...)</script>` 直接触发反射 XSS，把 `<script>` 保存进课程名后每次打开课程管理页都会执行存储型 XSS。

## 原理

- 后端 Servlet 从请求参数取 `studentName`、`courseName` 等字段，存入数据库或直接回显到更新页面的表单/JSON，页面再用 JSP/JS 原样渲染到 DOM，没有做 HTML 实体编码（`<`、`>`、`'` 未转义）。
- 反射路径：打开编辑弹窗的请求 `GET /admin/updateStudent?studentNo=0000&studentName=<script>alert('...')</script>` 中，`studentName` 被写回弹窗输入框或响应页面的脚本上下文，浏览器按 HTML 解析时把 `<script>` 当作节点执行。
- 存储路径：在“更新课程信息”弹窗的课程名填入 `<script>` 后保存（`/admin/updateCourse`），数据落库；后台课程列表/管理页（`/admin/adminCourseUrl`）渲染课程名时未编码，任何管理员打开该页都会执行脚本。
- 危害形态：该类后台 XSS 面向管理员（管理端 cookie 通常为 HttpOnly 的 JSESSIONID，但可代替管理员在页面内发起后台操作、读取后台页面数据、配合 CSRF 打组合拳），且编辑弹窗的回显参数在 URL 中可被钓鱼/CSRF 场景复用。
- 同类表单（学生姓名、课程名）共用一套未编码的 JSP/JS 渲染逻辑，属同一缺陷的多个字段实例。

## 触发条件

- 后台编辑/更新接口从请求参数接收文本字段并直接回显或入库，渲染层未做 HTML 编码/过滤。
- 攻击者能诱导管理员访问构造的 URL（反射）或能写入被后台展示的业务字段（存储，通常需要后台账号或 CSRF 配合）。
- 浏览器按 HTML 解析回显内容（非纯文本 `textContent` 或 JSON 安全渲染）。

## 利用步骤

1. 进入后台（如学生管理/课程管理），点击“编辑”抓取更新请求，确认字段名（`studentName`、`courseName` 等）。
2. 反射验证：直接访问 `GET /admin/updateStudent?studentNo=0000&studentName=<script>alert(1)</script>`，观察是否弹窗。
3. 存储验证：在编辑弹窗的姓名/课程名填入 `<script>alert(1)</script>` 保存，刷新管理列表页，观察是否每次加载都执行。
4. 将反射 URL 或存储点与 CSRF/钓鱼组合：诱导管理员打开链接，脚本以管理员身份发起后台请求（增删改用户、导出数据）。
5. 若存在过滤，尝试大小写、`<img src=x onerror=...>`、事件属性、编码变体。

## PoC

反射（原文实测，URL 直达即弹窗）：

```http
GET /StudentManage/admin/updateStudent?studentNo=0000&studentName=%3Cscript%3Ealert(%27x%27)%3C/script%3E HTTP/1.1
Host: target:8080
Cookie: JSESSIONID=<管理员会话>
```

存储（课程名）：

```text
POST /StudentManage/admin/updateCourse
courseNo=C001&courseName=<script>alert('x')</script>&teacherNo=...
```

保存后访问课程管理页 `/StudentManage/admin/adminCourseUrl`，页面加载时执行弹窗（原文以 `alert('菜狗安全')` 验证）。

## 变体与关联

- 载荷变体：`<img src=x onerror=alert(1)>`、`<svg onload=...>`、`javascript:` 链接；若尖括号被过滤，可尝试事件属性、编码、大小写、双写。
- 触发点变体：所有把请求参数回填到编辑弹窗/表单的接口（学生、教师、课程、成绩），以及搜索关键词回显到列表页的查询参数。
- 组合链：存储型 XSS + 后台无 CSRF Token 的增删改接口，可在管理员浏览器内静默执行任意后台操作；反射型可作为钓鱼链接。
- 关联：[[web-generic-xss-spring-rbac-user-dept-name-stored]]（后台姓名/部门字段存储型 XSS 同型）；[[code-analysis-source-audit-java-web-stored-xss-request-attribute-modelandview-trace]]（Servlet/JSP 请求属性回显的审计方法）。
- 边界：若渲染层使用 JSP `<c:out>`/HTML 实体编码、前端 `textContent`，或对字段做白名单校验，XSS 不成立。

## 检测与防御

- 输出编码：所有回显到 HTML 上下文的用户数据做 HTML 实体编码；属性、JS、URL 上下文分别编码。
- 输入校验：姓名/课程名等字段限制字符白名单与长度，拒绝 `<`、`>`、引号等标签字符。
- 存储型防护：入库前不做“过滤”式黑名单（易绕过），应在渲染层统一编码；富文本场景使用白名单 sanitizer。
- 检测特征：请求参数或数据库字段中出现 `<script`、`onerror=`、`<svg`、`javascript:`；后台页面源码中原样出现用户提交的标签；管理员会话出现异常后台写操作。
- 加固：后台管理页与前台分域；给敏感操作加 CSRF Token 与二次确认，降低 XSS 组合利用面。
