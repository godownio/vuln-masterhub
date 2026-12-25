---
id: web-generic-xss-profile-update-second-order-admin-stored
title: 资料修改接口 userdatachange 原样入库 + 后台用户查看页原样渲染：前端 XSS 过滤器挡不住存储环节，二阶存储型 XSS 打管理员
type: scenario
domain: web
path: web/generic/xss
technique: profile-update-second-order-stored-xss-admin-view
tags:
- xss
- stored-xss
- second-order
- admin-panel
- java
- spring
- profile
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1324
  verified_at: '2026-12-16T15:33:33+08:00'
  notes: 已对照原文与图01-07核对：userdatachange 路由过 validateLogin 后把 UserDataChangeReq 字段无过滤拼入 StringBuilder 并 commonService.update 入库；后台 /user/operator 查询后原样渲染触发 <script>alert('xss')</script>（图05 提交、图06/07 弹窗）。原文称当前页有 XSS 过滤器故为二阶。PoC 字段按图02 代码整理，无版本/CVE，无 sources 字段，路径 web/generic/xss 合法，无比赛名。未验证点：未实机复现，后台模板渲染方式原文未给代码。
url: /docs/web/generic/xss/web-generic-xss-profile-update-second-order-admin-stored/
draft: false
kb_aliases:
- 二阶存储型 XSS
- 用户资料存储型 XSS
- userdatachange 存储型 XSS
- 修改资料入库后台触发 XSS
- 后台用户列表存储型 XSS
- 前端过滤器绕过存储型 XSS
---

## 一句话结论

业务系统的资料修改路由 `/userdatachange` 在通过 `validateLogin` 权限校验后，把提交的 `UserDataChangeReq` 各字段（如 `user_name` 用户姓名）原样传给 `commonService.update(user)` 落库，没有任何 HTML 编码/过滤；该路由本身因系统存在 XSS 过滤器看不到弹窗，但后台用户信息查看路由 `/user/operator` 把查出的用户字段原样输出，管理员查看该用户资料时即触发 `<script>alert("xss")</script>`——二阶存储型 XSS，可进一步窃取管理员会话或以其身份操作后台。

## 原理

- **存储型/二阶 XSS 的本质**：payload 先被持久化进数据库，再在另一个渲染点触发。输入点的过滤器（前端过滤、当前页回显转义）只影响“当次请求的回显”，并不改变入库内容；只要有一个输出点不转义，存储的脚本就会在受害者（这里是管理员）浏览器里执行。
- **输入侧**：`userDataChange(HttpServletRequest request, @RequestBody UserDataChangeReq req)` 先 `validateLogin(request, req.getAccountId())` 校验权限，随后从 `req` 取 `accountName/education/gender/studentId/idCardType/idCardNum/security_answer/user_notes` 等字段，拼进 `StringBuilder sb` 后 `user.setXxx(...)`，最后 `this.commonService.update(user)` 更新 `TAccounts`——全程未做 HTML 实体编码或标签过滤。
- **输出侧**：后台 `/user/operator`（`managerInfo` 会话判断通过后）按 `operator_querylist` 组合查询，调用 `baseQuery(request, model, queryList, orderBy)` 把用户查询结果返回给前端页面；用户字段在页面中原样渲染，`<script>` 被执行。
- **为什么叫“二阶”**：文章指出该资料路由“并不存在 XSS 漏洞，原因是系统存在 XSS 过滤器，但是不会影响保存在数据库中的数据”，即提交时过滤器拦截了当前页的即时执行，但数据已经原样入库，在后台另一个页面触发。
- **边界**：需要管理员会打开该用户的资料/列表页；若后台模板引擎默认 HTML 转义、或响应带严格 CSP（无 `unsafe-inline`）、Cookie 设 HttpOnly，则利用威力下降；`<script>` 在动态 innerHTML 插入时不会执行，需按输出上下文改用 `<img src=x onerror=...>` 等。

## 触发条件

- 可自行注册/登录的普通用户可调用资料修改接口（`/userdatachange`），提交的姓名字段等可自控；
- 后端把字段原样入库，未做 HTML 编码/白名单；
- 管理后台存在回显这些字段的页面（用户列表/用户信息查看，如 `/user/operator`），且输出未转义、CSP 宽松；
- 管理员（`managerInfo` 会话）会查看该用户资料。

## 利用步骤

1. 登录普通用户，进入“修改资料”页面；
2. 在用户姓名（或其他会被后台展示的字段）填入 `<script>alert("xss")</script>` 并保存（提交到 `/userdatachange`）；
3. 当前页面因过滤器不弹窗，但数据已写入数据库（`commonService.update(user)`）；
4. 管理员在后台用户管理（`/user/operator`）中查看该用户信息，页面渲染用户姓名时弹窗/执行脚本；
5. 实际利用可把 alert 换成窃取 Cookie/发起后台操作（CSRF/加管理员等）的脚本，或配合后台 XSS 做进一步操作。

## PoC

资料修改请求（JSON，字段名按页面/抓包填充）：

```http
POST /userdatachange HTTP/1.1
Host: target
Content-Type: application/json

{"accountId":"<自己的 accountId>","accountName":"<script>alert(\"xss\")</script>","education":"...","gender":"...","idCardType":"...","idCardNum":"...","securityAnswer":"...","notes":"..."}
```

后台触发点（管理员视角）：访问 `/user/operator` 用户信息查看页面，页面渲染该用户姓名处弹出 `xss`（原文截图：默认上网套餐弹窗中显示 `xss`）。

其他上下文可用载荷：`<img src=x onerror=alert(document.domain)>`。原文只演示了 `alert("xss")`，未给出后台页面模板代码。

## 变体与关联

- **同形态（资料字段 → 后台审核/查看页）**：[[web-generic-xss-profile-workexperience-admin-review-stored]]（工作经历字段未编码，管理员审核项目申请时触发）、[[web-generic-xss-admin-blind-stored-registration]]（注册资料未编码，后台用户列表存储型盲打）。
- **上下文细节**：值落入 textarea 时需闭合标签，见 [[web-generic-xss-profile-biography-textarea-breakout-stored]]；属性上下文见 [[web-generic-xss-attribute-reflection-onauxclick-backtick-bypass]] 等。
- **同类收益**：后台存储型 XSS 常配合盲打外带管理员 Cookie 重放，见 [[web-generic-xss-profile-review-blind-cookie-replay-admin]]。

## 检测与防御

- **输入侧**：落库前按“最终输出上下文”做 HTML 实体编码/白名单过滤，不要只在当前页面前端过滤；对“用户名/姓名”等展示字段做字符集限制。
- **输出侧**：模板默认转义（禁用原始输出），用户数据拼接 DOM 时用 `textContent`；后台加严格 CSP（禁 `unsafe-inline`）、会话 Cookie 设 HttpOnly/Secure，关键操作加 CSRF Token 与二次验证。
- **检测**：在资料各字段写入 `"><script>alert(1)</script>`、`<img src=x onerror=alert(1)>` 探针，保存后登录后台用户管理/审核页观察是否执行；审计代码时找“安全过滤器只在当前路由生效、入库不过滤 + 后台原样输出”的组合。
