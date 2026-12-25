---
id: web-generic-auth-ssm-edu-updateuser-userid-horizontal-idor
title: SSM 网校用户中心 updateUser 水平越权：客户端可控 user.userId 直接作为 MyBatis UPDATE 的 WHERE 主键修改他人资料
type: scenario
domain: web
path: web/generic/auth
technique: ssm-updateuser-modelattribute-userid-horizontal-idor
tags:
- idor
- horizontal-privilege-escalation
- java
- spring-mvc
- mybatis
- ssm
- parameter-tampering
- authz
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1439
  verified_at: '2026-12-20T20:23:09+08:00'
  notes: 已对照原文与截图核对：UserController /updateUser @ResponseBody @ModelAttribute("user") User user → userService.updateUser(user) 无归属校验（图 13/15）、UserMapper updateUser 为 UPDATE EDU_USER SET USER_NAME/SHOW_NAME/SEX/AGE WHERE USER_ID=#{userId}（图 16）、Burp 请求 user.userId=69&user.sex=1&user.age=10 与 200 JSON success=true 修改成功、entity.userId=69（图 19）、另一测试账号资料页显示被改写内容（图 20）一致；产品名/作者已匿名化（SSM 网校占位）
url: /docs/web/generic/auth/web-generic-auth-ssm-edu-updateuser-userid-horizontal-idor/
draft: false
kb_aliases:
- updateUser 越权
- user.userId 篡改
- 用户中心水平越权
- /uc/updateUser 越权
- 越权修改他人资料
- Spring 表单绑定越权
---

## 一句话结论

用户中心的资料修改接口 `POST /uc/updateUser` 用 `@ModelAttribute("user") User user` 把表单里的 `user.*` 字段整体绑定成实体，服务层 `updateUser(user)` 没有任何"当前登录用户 == user.userId"的归属校验，MyBatis 直接 `UPDATE 用户表 SET ... WHERE USER_ID=#{userId}`；任意登录用户抓包把 `user.userId` 改成受害者 ID 重放，即可越权修改他人的姓名、昵称、性别、年龄等资料。

## 原理

- **绑定**：`UserController.updateUserInfo(HttpServletRequest request, @ModelAttribute("user") User user)` 由 Spring MVC 按参数名把 `user.userId`、`user.userName`、`user.showName`、`user.sex`、`user.age` 等字段逐个 setter 填充进 User 对象；主键 userId 来自请求体而不是 session。
- **授权缺失**：跟进接口实现类 `updateUser(User user)`，未做任何用户身份合法性校验，对请求未做权限/归属控制。
- **落库**：Mapper 的 `updateUser` 为 `UPDATE 用户表 SET USER_NAME=#{userName}, SHOW_NAME=#{showName}, SEX=#{sex}, AGE=#{age} WHERE USER_ID=#{userId}` —— WHERE 条件正是客户端提交的 userId。
- **为什么成立**：会话 Cookie（登录态）只证明"已登录"，服务端没有把"我是谁"绑定到"改谁"；客户端提交的 userId 决定 UPDATE 的目标行，属水平越权（IDOR）。
- **影响**：可篡改任意注册用户的资料；userId 为自增数字可枚举，可用于批量改资料或把昵称/姓名改成钓鱼文案实施社工。

## 触发条件

- SSM 网校系统前台用户中心有资料修改接口（`POST /uc/updateUser`，表单字段以 `user.` 为前缀）。
- 攻击者持有任意可登录的普通账号；受害者 userId 可见或可枚举。
- 接口从请求参数绑定 userId 并直接用于 UPDATE，未用 session 用户覆盖或比对。
- 无二次验证阻挡（用自身会话重放即可）。

## 利用步骤

1. 登录普通账号，进入用户中心"基本资料"，提交后抓取 `POST /uc/updateUser` 请求，确认参数形如 `user.userId=<自己ID>&user.userName=...&user.showName=...&user.sex=1&user.age=10`。
2. 将 `user.userId` 改为受害者 ID（如另一测试账号的 ID），把要写入的内容填进 `user.userName`/`user.showName` 等字段，原样重放。
3. 响应 JSON 返回 `{"success":true,"message":"修改成功","entity":{...}}`；用受害者账号查看"基本资料"，字段已被篡改。
4. 可将 userId 枚举批量修改，或把昵称/姓名改成钓鱼文案。

## PoC

```http
POST /uc/updateUser HTTP/1.1
Host: target
Cookie: JSESSIONID=<攻击者会话>; <登录态Cookie>=<值>
Content-Type: application/x-www-form-urlencoded
Content-Length: <长度>

user.userId=69&user.userName=%E8%B6%8A%E6%9D%83%E4%BF%AE%E6%94%B9%E6%B5%8B%E8%AF%95%E4%BA%8C%E7%9A%84%E5%86%85%E5%AE%B9&user.showName=%E8%B6%8A%E6%9D%83%E4%BF%AE%E6%94%B9%E6%B5%8B%E8%AF%95%E4%BA%8C%E7%9A%84%E5%86%85%E5%AE%B9&user.sex=1&user.age=10
```

原文抓包中 `user.userId` 被改为受害者（测试账号二）的 ID 69，响应 200 且 JSON 返回 `{"success":true,"message":"修改成功",...}`；随后受害者资料页显示被改写后的姓名/昵称（"越权修改测试二的内容"）。

## 变体与关联

- 关联：[[web-generic-auth-icecms-user-changeuser-idor]]（同型：资料更新接口信任客户端 userId；IceCMS 走 JSON+JWT 且可改密码、垂直越权到管理员）、[[web-generic-auth-newbeemall-updateinfo-userid-idor]]、[[web-generic-auth-newbeemall-updateuserinfo-userid-session-idor]]（userId 重查并覆盖 session 的两步链）、[[web-generic-auth-gin-body-userid-bola-horizontal-idor]]（Go 版 BOLA）、[[web-generic-auth-dotnet-updateuser-missing-permissions-email-reset-admin-takeover]]（.NET UpdateUser 缺权限校验）、[[web-java-framework-spring-requestbody-mass-assignment-privilege-escalation]]（同一根因：Spring 数据绑定信任客户端字段）。
- 变体：JSON 接口 `@RequestBody User` 同理；字段名可能为 id/uid；若 User 对象还带 role/status/balance 等敏感字段且被持久化，则升级为提权或业务属性篡改（mass assignment）。
- 边界：若接口从 session 取当前用户 ID（忽略请求中的 userId）或显式校验归属则不可利用。

## 检测与防御

- 修复：更新接口只用服务端会话中的当前用户 ID（如 `user.setUserId(currentUserId)`），或使用专用 DTO 白名单字段（不接收 userId），WHERE 条件由 session 决定。
- 审计：搜索 `@ModelAttribute`/`@RequestBody` 绑定 User 实体并直接交给 `update*` 的控制器；检查 MyBatis `WHERE ...=#{userId}` 的 userId 来源。
- 检测：同一会话中 updateUser 的 userId 与 session 用户不一致；短时间多 userId 轮换；日志告警。
- 加固：userId 使用不可枚举标识（UUID）；敏感资料修改加二次验证。
