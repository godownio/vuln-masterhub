---
id: web-generic-auth-register-existing-user-session-cookie-takeover
title: 注册接口对已存在用户名仍下发该用户会话 Cookie：用公开用户名（榜单/常见管理员名）调 register 即拿到 REVEL_SESSION 直接登录接管账号
type: scenario
domain: web
path: web/generic/auth
technique: register-existing-username-session-cookie-issuance-takeover
tags:
- web
- auth
- session
- cookie
- account-takeover
- register
- user-enumeration
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1333
  verified_at: '2026-12-16T21:29:23+08:00'
  notes: '已对照原文与截图 27 核对：GET /ctf/api/register?name=rmb122&password=12345678aa90 返回 200 OK，Set-Cookie: user_name=rmb122 与 REVEL_SESSION=...，响应体 code 404/msg 用户已经存在（unicode 转义），与卡片一致；原文另述每次注册无论成败都返回用户 cookie 可直接登录、靠榜单枚举出其他玩家 id，卡片转述一致。无来源 URL/文章 ID/比赛名/flag 明文，domain 与 path 首段一致（web/generic/auth），affected_versions 未设正确；dedup 自命中 1 条，related 候选为 /auth/redirect 签发会话、DB session 复用、客户端 admin 标志等不同入口，判 new 成立。Revel 框架推断为卡片分析性表述，已标 confidence medium。'
url: /docs/web/generic/auth/web-generic-auth-register-existing-user-session-cookie-takeover/
draft: false
kb_aliases:
- 注册已存在用户返回 cookie
- register 用户已经存在 仍 Set-Cookie
- 已知用户名直接登录
- REVEL_SESSION 泄露
- 注册接口会话接管
---

## 一句话结论

`/ctf/api/register?name=<已存在用户名>&password=<任意>` 在返回 `{"code":404,"msg":"用户已经存在"}` 的同时，响应仍设置 `Set-Cookie: user_name=<name>` 与 `Set-Cookie: REVEL_SESSION=<会话>`（原文截图：`name=rmb122` → 200，Set-Cookie `user_name=rmb122`、`REVEL_SESSION=...`，body 提示用户已经存在）；即注册流程对已存在的用户也会签发有效会话，攻击者只需知道系统中已存在的用户名（榜单用户名、admin、员工名等）就能不带口令直接登录该账号。

## 原理

- 正常注册应只在新建用户成功时建立会话；若服务端在「查用户名是否存在」的检查之前/之外先按提交的 `name` 设置了会话（Revel 框架 `Session`/`user_name` Cookie 由请求参数直接赋值），即使后续插入因唯一键失败返回错误，Cookie 也已经随响应下发。
- 客户端浏览器/HTTP 工具收到 `Set-Cookie` 即保存并携带，该会话 Cookie 与所属用户名绑定，服务端据此把后续请求识别为 `user_name` 对应用户——无需密码验证。
- 如何拿用户名：公开榜单（原文“看了一下榜单，挨个试了一下榜单师傅们的 id”）、注册时的“用户已经存在”提示、常见管理员名、邮箱/手机号等。
- 原文借此登录到其他玩家（rmb122）账号，观察其操作后发现用 2^32 溢出买票。

## 触发条件

- 注册接口在用户已存在时仍返回 Set-Cookie 会话（session 在存在性检查前建立，或错误分支未清理会话）；
- 存在可枚举/已知的合法用户名（排行榜、接口回显、常见名）；
- 目标用该 Cookie 识别登录态，且不绑定密码/二次校验。

## 利用步骤

1. 抓取注册请求 `/ctf/api/register?name=test&password=...`，观察成功时下发的 Cookie 名（如 `user_name`、`REVEL_SESSION`）。
2. 用已存在的用户名（从榜单/枚举获取）重复调用注册，body 虽返回 “用户已经存在”，但响应头仍带 `Set-Cookie`。
3. 用该 Cookie 访问需要登录的接口/页面，确认身份为目标用户。
4. 接管账号（查看/操作其数据）或作为进一步攻击的入口。

## PoC

```http
GET /ctf/api/register?name=<existing_user>&password=12345678aa90 HTTP/1.1
Host: target
```

```http
HTTP/1.1 200 OK
Set-Cookie: user_name=<existing_user>; Path=/
Set-Cookie: REVEL_SESSION=<session>; Path=/
Content-Type: application/json

{"code":404,"data":[],"msg":"用户已经存在"}
```

## 变体与关联

- 变体：登录/找回密码接口在失败分支下发会话、或注册接口未校验密码直接为老用户建会话（会话固定）；
- 关联：既有 .NET `web-generic-auth-dotnet-setauthcookie-before-check-useraccount`（先 SetAuthCookie 再鉴权，同属「先签发会话/后校验」类）；`web-generic-auth-registration-username-check-endpoint-enumeration`（用户名枚举）。
- 边界：Session 若服务端校验密码版本/签名时间或以 `user_name` 仅作展示不参与鉴权，则不能接管。

## 检测与防御

- 检测：注册接口对已存在用户名的响应仍带 `Set-Cookie`；同一 IP 对多个已存在用户名反复调 register；错误码 404/500 但响应头含 session。
- 防御：注册失败/已存在分支不建立也不下发会话 Cookie；会话键在密码校验/创建成功后生成；用户名枚举用统一响应；对登录态 Cookie 加签名与过期。
