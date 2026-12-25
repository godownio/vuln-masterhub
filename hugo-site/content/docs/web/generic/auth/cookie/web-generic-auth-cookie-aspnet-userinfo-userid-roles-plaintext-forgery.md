---
id: web-generic-auth-cookie-aspnet-userinfo-userid-roles-plaintext-forgery
title: ASP.NET 明文 userinfo Cookie 直接承载 userid 与 roles：改 userid=1、roles=administrators 即得管理员
type: scenario
domain: web
path: web/generic/auth/cookie
technique: aspnet-userinfo-cookie-userid-roles-plaintext-forgery
tags:
- web
- aspnet
- cookie
- authentication
- authorization
- forgery
- privilege-escalation
- dotnet
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1250
  verified_at: '2026-12-14T13:19:50+08:00'
  notes: 已对照原文 dnSpy 源码图核对 GetUserId/RoleHelper.Role/IsInAnyRoles 对明文 userinfo Cookie 的信任与伪造请求截图；原文系统未具名，未设 affected_versions
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-aspnet-userinfo-userid-roles-plaintext-forgery/
draft: false
kb_aliases:
- ASP.NET cookie 身份伪造
- userinfo cookie roles 伪造
- userid=1 roles=administrators
- 明文 Cookie 越权
- ASP.NET 角色 Cookie 信任
---

## 一句话结论

ASP.NET 应用把当前用户 ID 与角色直接放在未签名、未加密的 `userinfo` Cookie 子键里：`GetUserId` 读取 `userinfo["userid"]` 作为身份，`RoleHelper.Role` 读取 `userinfo["roles"]` 并 URL 解码，`IsInAnyRoles` 再与 `"administrators"` 比较；攻击者提交 `userinfo=userid=1&roles=administrators` 即可同时冒充管理员用户并获得管理员角色，无需登录或爆破口令。

## 原理

- **ASP.NET Cookie 子键格式**：`HttpCookie` 的值可以用 `&` 分隔多个子键，服务端通过 `Request.Cookies["userinfo"]["userid"]`、`["roles"]` 读取；整个 Cookie 由客户端持有，若没有签名/加密，任何子键都可被任意改写。
- **身份来源完全信任 Cookie**：`GetUserId` 直接 `int.Parse(Request.Cookies["userinfo"]["userid"])`，没有与 Session、Forms 票据或数据库校验绑定；把 userid 改成管理员 ID（如 1）后，所有按 `uid` 取数/更新的页面都会以管理员身份执行。
- **角色来源同样信任 Cookie**：`RoleHelper.Role` 返回 `Server.UrlDecode(Request.Cookies["userinfo"]["roles"])`；`IsInAnyRoles("administrators")` 把 roles 按逗号拆分、忽略大小写与目标角色比较，命中即返回 true。角色常量 `Admin = "administrators"`，因此 `roles=administrators` 直接得到管理员权限。
- **为什么绕过登录**：页面母版（MasterPage）只判断 `uid <= 0` 就跳登录；伪造 Cookie 后 uid=1 > 0，直接通过。`IsAdmin` 首次访问时从 `IsInAnyRoles` 取值并缓存在 Session，之后沿用。
- **成立边界**：应用使用自定义 Cookie 承载身份/角色且无 HMAC/加密；角色判断基于 Cookie 而非服务端数据库；管理员 userid 可猜（常见为 1）。

## 触发条件

- ASP.NET 站点存在 `userinfo`（或类似名）Cookie，值为明文 `userid=...&roles=...` 形式。
- 代码从该 Cookie 读取身份与角色，未做签名、加密或服务端绑定校验。
- 攻击者可设置任意 Cookie（浏览器、Burp、curl 均可）。

## 利用步骤

1. 登录任意低权限账号或直接访问站点，观察 Cookie 中是否出现 `userinfo=userid=<n>&roles=<...>`。
2. 用 Burp/浏览器把 Cookie 改为 `userinfo=userid=1&roles=administrators`；必要时使用新的 `ASP.NET_SessionId` 避免旧的 IsAdmin 缓存。
3. 访问后台/管理页面（如用户搜索、个人资料、审批列表），确认管理员菜单与数据可见。
4. 若存在“更新用户资料/密码”功能，以 uid=1 提交表单即可修改管理员口令，进一步固化控制。

## PoC

```http
GET /purchase/search.aspx HTTP/1.1
Host: target
Cookie: userinfo=userid=1&roles=administrators; ASP.NET_SessionId=<新会话>
```

```http
POST /purchase/MyProfile.aspx HTTP/1.1
Host: target
Cookie: userinfo=userid=1&roles=administrators; ASP.NET_SessionId=<新会话>
Content-Type: application/x-www-form-urlencoded

username=admin&password=1234567&re_password=1234567&...
```

## 变体与关联

- roles 支持逗号分隔多角色，可尝试 `roles=administrators,admin` 或 URL 编码形式；大小写比较被忽略时直接小写即可。
- 若身份与角色分成多个 Cookie，可分别伪造；若角色判断在 Session 中缓存，换新会话或先清除 Session。
- 同类缺陷常见于自定义 Cookie、JWT 无签名、Base64 明文身份等场景；拿到管理员身份后常配合资料修改/密码重置固化。

## 检测与防御

- 检测：审计所有从 Cookie 读取 userid/role 的代码；检查 Cookie 是否带签名/加密；日志关注 `userinfo=userid=1&roles=administrators` 等异常值。
- 防御：身份与角色只从服务端会话/数据库读取；Cookie 使用 ASP.NET 内置 Forms 票据或加密+HMAC 并校验；角色判断在服务端完成，禁止客户端传入 roles；管理员操作二次校验当前用户权限。
