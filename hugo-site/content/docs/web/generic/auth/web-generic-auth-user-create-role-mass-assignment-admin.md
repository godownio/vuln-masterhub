---
id: web-generic-auth-user-create-role-mass-assignment-admin
title: 用户创建 API 的 role 字段批量赋值：普通用户自助创建管理员账号
type: scenario
domain: web
path: web/generic/auth
technique: user-create-api-role-mass-assignment
tags:
- web
- auth
- mass-assignment
- privilege-escalation
- user-creation
- api
- json
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1267
  verified_at: '2026-12-14T19:45:57+08:00'
  notes: 已对照原文与9张图片核对：405/400探测隐藏POST /api/v2/user、client主键枚举1-100、client=1创建201且feature_flags含SUPER均与截图一致；role=admin按原文文字陈述（无截图）；原文未标注产品/框架版本
url: /docs/web/generic/auth/web-generic-auth-user-create-role-mass-assignment-admin/
draft: false
kb_aliases:
- 用户创建接口 role 注入
- 注册接口批量赋值提权
- role=admin 创建管理员
- client 用户组枚举
- 隐藏用户接口 fuzz
---

## 一句话结论

站点隐藏的用户创建接口 `POST /api/v2/user` 把 JSON 请求体整体绑定到用户对象，普通登录用户在正常字段之外追加 `"role":"admin"`，即可创建一个具备管理员权限的账号并登录后台，形成从普通用户到管理员的垂直提权。

## 原理

- 后端用户创建接口通常用框架的模型绑定/序列化（如 DRF `ModelSerializer`、Spring `@RequestBody`）把请求 JSON 映射到用户模型；客户端可控的属性名会被逐项赋值，服务端若不显式覆盖 `role`/`is_admin` 等敏感字段，就会出现批量赋值（mass assignment）。
- 本例接口还要求 `client` 参数：报错 `Incorrect type. Expected pk value, received str.` 说明它是外键主键（PrimaryKeyRelatedField），整数 `client` 对应用户组/租户；创建成功的响应回显 `feature_flags` 中含 `SUPER`，说明该组本身权限较高。
- 隐藏接口通过 fuzz 发现：常见前缀 `/api/v2/member(s)/`、`/api/v2/user(s)/`；GET 返回 405 时 `Allow: POST, OPTIONS` 直接暴露允许方法，空 body 的 400 报错列出必填字段（first_name/last_name/email/password），逐步把请求补齐。
- `client` 是自增主键，无法从业务语义推出，用 Burp Intruder 枚举 1–100，返回 201 的 ID 即有效用户组；拿到可用组后才能创建可正常登录/收信的账号。
- 最终在 body 中追加 `"role":"admin"` 创建管理员，说明服务端没有对绑定字段做白名单，也没有在保存前把角色重置为默认值。

## 触发条件

- 存在用户创建/注册 API，且普通登录用户（或未登录用户）可达；本例请求带会话与 CSRF token，属于已认证普通用户。
- 请求体直接绑定用户模型/宽泛 DTO，`role`、`isAdmin`、`status` 等敏感字段可被客户端赋值且服务端未覆盖。
- 新建账号能正常登录（`client` 等外键需为有效主键）。
- 登录接口没有邀请码、审批等额外阻断。

## 利用步骤

1. 抓取正常业务请求，记录 API 前缀（如 `/api/v2/search/suggestion/counterparty/`），推测管理端常见路径。
2. 用 Burp Intruder/ffuf 枚举 `/api/v2/member(s)/`、`/api/v2/user(s)/` 等；404 跳过，405 关注 `Allow` 头。
3. 对 405 端点改用 POST；空 body 的 400 报错会列出必填字段，按提示补 `first_name`、`last_name`、`email`、`password`。
4. 报 `client` 缺失/类型错误时，把 `client` 改为整数；用 Intruder 枚举 1–100，筛选返回 201 的 ID 作为有效用户组。
5. 用有效 `client` 创建普通用户，登录并验证密码重置邮件可收。
6. 在请求体追加 `"role":"admin"` 重放创建，登录新账号确认已具备管理员权限。
7. 用管理员账号访问后台管理功能，完成接管。

## PoC

```http
POST /api/v2/user/ HTTP/1.1
Host: target.example
Content-Type: application/json
Cookie: sessionid=<普通用户会话>
X-CSRFToken: <token>

{"last_name":"test","first_name":"test","password":"Pass@ord1","email":"test@test.com","client":1,"role":"admin"}
```

响应 `201 Created` 且回显 `feature_flags` 含 `SUPER`；用该账号登录后台验证管理员权限。

## 变体与关联

- 关联：[[web-java-framework-spring-requestbody-mass-assignment-privilege-escalation]]（Spring `@RequestBody` 绑定实体注入 role）、[[web-python-framework-flask-wtforms-model-form-populate-obj-register-mass-assignment]]（Flask 表单 populate_obj 批量赋值 is_admin）、[[web-golang-harbor-cve-2019-16097-has-admin-role-register-privesc]]（Harbor 注册接口 has_admin_role）。
- 关联：[[web-generic-auth-unauth-user-create-admin-takeover]]（未授权用户创建接口本身；本卡重点是已认证普通用户通过 role 批量赋值提权）。
- 变体：除 `role` 外还可尝试 `is_admin`、`is_staff`、`status`、`permissions`、`groups` 等字段；嵌套对象/数组同样可能被绑定。
- 边界：接口要求管理员会话、服务端强制覆盖角色、敏感字段只读/白名单、或新账号默认无任何权限且无法提升时，该链不成立。

## 检测与防御

- 检测：用户创建/注册请求中出现 `role`、`is_admin`、`is_staff`、`permissions` 等超出前端表单的字段；同一普通账号短时间内创建多个用户；新账号立即访问管理员接口。
- 防御：使用只含允许字段的请求 DTO，敏感字段设为只读/禁止反序列化；保存前显式设置服务端决定的角色；创建接口做认证与角色校验。
- 加固：注册/创建接口加验证码、邀请码或审批；对新账号做最小权限与审计；监控隐藏 API 的异常枚举与 405/400 探测流量。
