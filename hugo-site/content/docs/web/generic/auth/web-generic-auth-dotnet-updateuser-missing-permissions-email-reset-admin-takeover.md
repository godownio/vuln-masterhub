---
id: web-generic-auth-dotnet-updateuser-missing-permissions-email-reset-admin-takeover
title: .NET MVC ServiceStack UserController.UpdateUser 缺 [Permissions] 权限校验：普通用户越权修改 id=1 管理员邮箱 → 找回密码重置 → 管理员接管
type: scenario
domain: web
path: web/generic/auth
technique: dotnet-updateuser-missing-permission-email-reset-takeover
tags:
- web
- auth
- idor
- missing-authz
- vertical-privilege-escalation
- account-takeover
- password-reset
- dotnet
- aspnet
- servicestack
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1355
  verified_at: '2026-12-17T09:47:18+08:00'
  notes: 已对照原文全文与 17 张图片核对：UpdateUser 源码（UserAccount.ID>0、IDNumber/ClaimID claim 写入、UpdateUserAccountWithClaimList、编辑用户成功）、LabelController [Permissions("WEB_LabelManage")] 对照、POST /user/UpdateUser 表单改 id=1 邮箱、找回密码邮件 User/PasswordReset?token（24 小时有效）均与截图一致；原文无产品名/版本号，cve 为空、affected_versions 未设正确；dedup 复跑 top 候选为通用资料更新 IDOR 卡（水平越权 vs 本卡管理接口缺 [Permissions] 垂直越权），dedup_review 差异理由成立；无 CTF/来源/URL/作者/文章 ID；domain=web 与 path web/generic/auth 首段一致。未验证点：未在本机复现。
url: /docs/web/generic/auth/web-generic-auth-dotnet-updateuser-missing-permissions-email-reset-admin-takeover/
draft: false
kb_aliases:
- UpdateUser 越权
- 缺 Permissions 属性接口越权
- 越权改管理员邮箱
- UserAccount.ID 越权
- 编辑用户接口 越权
---

## 一句话结论

.NET MVC + ServiceStack 站点 UserController 的 `[HttpPost] UpdateUser(UserAccountDetails model)` 是管理员用的「编辑用户」接口（未在界面暴露给普通用户），但方法上没有 `[Permissions]` 权限注解（同站其它控制器如 LabelController 用 `[Permissions("WEB_LabelManage")]` 声明权限），普通注册用户可直接构造表单报文 `UserAccount.ID=1&UserAccount.Username=test&UserAccount.Email=<攻击者邮箱>&…` 改掉 id=1（管理员）的邮箱；随后走「找回密码」把重置链接发到攻击者邮箱，重设密码后即以管理员身份登录。

## 原理

- **权限模型**：站点用自定义 `Permissions` 特性做功能级权限（如 `[Permissions("WEB_LabelManage")] public class LabelController : BaseController`）；`UpdateUser` 作为后台「新建/更新用户」入口没有贴该特性，任意已登录的普通用户会话都能调用（垂直越权）。
- **越权对象**：请求以 ASP.NET MVC 模型绑定绑定 `UserAccountDetails model`，其中 `UserAccount` 实体带 `ID`；服务端直接用 `model.UserAccount.ID` 发起更新（`ServiceClient.Send<Response<bool>>(new UpdateUserAccountWithClaimList { Model = model.UserAccount, ClaimList = model.UserClaimList })`），不校验该 ID 是否当前用户，也不校验调用者角色。
- **改邮箱 → 找回密码接管**：绑定邮箱是找回密码的凭据。把 id=1（通常是系统内置管理员）的 Email 改为攻击者邮箱后，触发「找回密码」，`User/PasswordReset?token=…` 重置链接（24 小时有效）发到攻击者邮箱；打开并设置新密码后登录，即为管理员权限。
- **同接口的附加可写字段**：方法还读 `Request.Form["IDNumber"]` 与 `Request.Form["ClaimID"]`：`ClaimID > 0` 时向 `UserClaimList` 加一条 `Type="IDNumber"` 的 claim（`uc.Value=IDNumber; uc.ID=ClaimID`），否则只加无 ID 的 claim；说明请求体还能写入 claim 字段，可顺带篡改目标用户资料。
- **为什么能成立**：管理端接口的授权只靠「界面看不到」，服务端没有对 `UpdateUser` 做角色/权限校验；「找回密码」又无条件信任资料里的绑定邮箱且不要求旧邮箱验证。

## 触发条件

- 目标为 .NET MVC + ServiceStack 站点，存在 `UpdateUser` 类管理员用户管理接口且缺少 `[Permissions]` 等功能级权限校验；
- 攻击者拥有任意普通注册账号（登录后即可构造报文调用）；
- 系统有「找回密码」流程且只认绑定邮箱；
- 管理员用户 id 可猜（id=1 通常为管理员）。

## 利用步骤

1. 注册并登录普通账号。
2. 构造 `POST /user/UpdateUser` 表单：`UserAccount.ID=1&UserAccount.Username=test&UserAccount.Email=<攻击者邮箱>&UserAccount.MobilePhoneNumber=<...>&IDNumber=<...>&ClaimID=-1`。
3. 响应「编辑用户成功」即 admin(id=1) 的邮箱已被改成攻击者邮箱。
4. 对 admin 账号触发「找回密码」，攻击者邮箱收到 `User/PasswordReset?token=...` 重置邮件。
5. 打开重置链接设置新密码，用新密码登录即可获得管理员权限；再配合管理端上传接口 getshell（见关联卡）。

## PoC

```http
POST /user/UpdateUser HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest
Cookie: <普通用户的会话>

UserAccount.ID=1&UserAccount.Username=test&UserAccount.Email=attacker%40example.com&UserAccount.MobilePhoneNumber=13800000000&IDNumber=000000000000000000&ClaimID=-1
```

```text
响应：编辑用户成功
→ 对 admin 账号点「找回密码」，攻击者邮箱收到重置邮件
→ 打开 User/PasswordReset?token=... 设新密码 → 以管理员登录
```

## 变体与关联

- 同类「按客户端 id 越权改邮箱 → 找回密码 → 账号接管」：[[web-generic-auth-profile-update-idor-email-change-reset-takeover]]。
- 同类「后台用户更新接口越权」：[[web-generic-auth-perfreeblog-user-update-idor-avatar-xss]]、[[web-generic-auth-icecms-user-changeuser-idor]]、[[web-generic-auth-newbeemall-updateinfo-userid-idor]]。
- 同类「管理接口缺功能级权限校验」：[[web-generic-auth-oasys-admin-deptmanage-missing-role-check]]、[[web-generic-auth-admin-users-role-grant-missing-role-check]]。
- 同文上传 getshell 链：[[web-generic-file-upload-dotnet-uploadimage-x-file-extension-header-md5-uppercase-asp]]。
- 变体：`UserAccount.ID` 换成 `id`/`userId`/`UserAccount.ID` 等参数名照样尝试；若接口能改 Username/Password 字段可直接接管；找回密码链路也可换成手机号/密保字段。
- 边界：接口有 `[Permissions]` 校验、或找回密码要求旧邮箱/手机验证码时该链不成立。

## 检测与防御

- 检测：普通用户会话调用 `UpdateUser` 等管理员接口；同一 token 修改的 `UserAccount.ID` 与当前会话用户不一致；「改邮箱 → 立刻找回密码 → 新密码登录」的连续行为。
- 防御：所有管理端方法补 `[Permissions]`/角色校验；更新对象从服务端会话取，忽略客户端 ID；改邮箱需旧邮箱/密码/验证码二次验证并通知原邮箱；找回密码只向已验证邮箱发送。
