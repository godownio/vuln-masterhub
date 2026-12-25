---
id: web-generic-auth-captcha-cookie-missing-skip
title: ASP.NET 登录验证码参考值随 Cookie 下发：删除 Cookie 与验证码字段后校验分支被跳过
type: scenario
domain: web
path: web/generic/auth
technique: captcha-cookie-missing-validation-skip
tags:
- captcha
- auth-bypass
- aspnet
- cookie
- login
- brute-force
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1201
  verified_at: '2026-12-14T01:00:49+08:00'
  notes: 已对照原文与截图02/03核对：带Cookie与identify字段时返回验证码不一样，删除Cookie与identify后返回账号或密码错误，校验分支被跳过成立；原文未给服务端代码，confidence low合理；无比赛名与source字段。
url: /docs/web/generic/auth/web-generic-auth-captcha-cookie-missing-skip/
draft: false
kb_aliases:
- 删除 Cookie 绕过验证码
- 验证码字段删除绕过
- ASP.NET 验证码绕过
- identify 字段留空删除
- 验证码参考值缺失跳过校验
---

## 一句话结论

ASP.NET 后台登录把验证码答案放在客户端 Cookie（如 `tq_cookie`）里下发、登录时仅在该 Cookie 与验证码字段都存在时做比对；攻击者直接构造登录请求、同时删除 Cookie 头与验证码字段（如 `identify`），服务端验证码比对分支不执行，返回变为「账号或密码错误」而不是「验证码不一样」，验证码被绕过，可对登录接口爆破或在其上做 SQL 注入。

## 原理

- **验证码参考值放在客户端 Cookie**：登录页图片接口生成验证码时，把答案或令牌写进 Cookie（本例 `tq_cookie=3414798347`，同时有 `ASP.NET_SessionId`），登录 POST 携带 Cookie 与用户输入的验证码字段 `identify`，服务端读 Cookie 与字段比对，不一致时返回「验证码不一样!」。
- **参考状态缺失导致校验分支被跳过**：服务端逻辑形如「Cookie 存在且字段存在时才比对/才拒绝」，删除 Cookie（和字段）后比对条件不成立，验证码校验直接放行，请求进入账号口令校验——响应从「验证码不一样!」变成「账号或密码错误,或您未通过审核」，两者可区分。
- **为什么浏览器正常访问不触发**：浏览器会加载验证码图片、由响应种下 Cookie 再提交，落在正常比对分支；用代理/脚本直接构造登录请求、不带 Cookie 与验证码字段，正好落在跳过分支。
- **危害**：验证码作为防爆破手段失效后，登录接口可被字典/Intruder 无限尝试；本例随后在用户名处继续测试并完成了 MSSQL 注入（另一张卡），验证码绕过为其提供了稳定的攻击入口。
- **机制不确定点**：原文只给出行为与请求/响应截图，未给服务端代码；「删除 Cookie」「删除字段」二者谁是必要条件无法从黑盒完全区分，也可能是会话缺失导致验证码未初始化。卡片按可观测行为描述，具体根因需结合目标代码确认。

## 触发条件

- ASP.NET（或类似框架）登录，验证码参考值由客户端 Cookie 携带，或服务端仅在 Cookie/字段存在时才比对验证码。
- 登录逻辑未强制要求「会话中必须存在验证码」；缺失时既不报错也不重新生成。
- 攻击者可自行构造登录请求（无需经过浏览器图片加载流程）。

## 利用步骤

1. 打开登录页抓一次正常登录请求，记录验证码字段名（本例 `identify`）与相关 Cookie（`ASP.NET_SessionId`、`tq_cookie`）。
2. 原样重放并故意填错验证码：确认返回「验证码不一样!」。
3. 删除 Cookie 头与验证码字段后重放同一账号口令：若返回「账号或密码错误」而非验证码错误，说明校验已被跳过。
4. 保持该请求形态，用 Intruder/脚本对密码（或用户名）做字典爆破；也可把用户名改为注入 payload 继续测试 SQL 注入。

## PoC

```http
# 正常请求：带 Cookie 与验证码字段 → 验证码比对失败
POST /manage.aspx?method=submit&xmls=apps/center/default.xmls HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: ASP.NET_SessionId=<...>; tq_cookie=3414798347

username=admin&password=admin&identify=1806
# 响应：alert('验证码不一样!')

# 绕过：不带 Cookie、不带验证码字段 → 直接进入口令校验
POST /manage.aspx?method=submit&xmls=apps/center/default.xmls HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=admin
# 响应：alert('账号或密码错误,或您未通过审核')
```

说明：响应文案用于区分两个分支；实际利用时以状态码/长度/文案差异为准。未在本机复现。

## 变体与关联

- [[web-generic-auth-captcha-unset-session-empty-bypass]]：PHP 侧同类「参考状态缺失」绕过（session 未初始化 + 空值弱比较），机制与语言不同。
- [[web-generic-auth-captcha-client-side-only-validation-bruteforce]]：验证码仅前端校验，删除参数即通过。
- [[web-generic-auth-captcha-client-refresh-session-reuse]]：一次获取验证码后复用爆破，属「验证码生命周期」另一类缺陷。
- 变体：只删验证码字段（服务端仅在字段非空时比对）、只删会话 Cookie（验证码未初始化）都可能成立，需分别验证；也可在删 Cookie 后换新会话再试。
- 边界：服务端强制校验「Cookie 必须存在且等于输入」、验证码与会话强绑定并在登录页强制生成、或对缺失字段直接拒绝时无效。

## 检测与防御

- **服务端**：验证码答案只存服务端会话，不下发到客户端 Cookie；登录必须要求验证码字段存在且非空（缺失即拒绝），严格比较（`==`/`hash_equals`），验证码一次性、用后销毁。
- **登录防护**：账号锁定、IP/账号速率限制、失败次数告警，验证码失效时仍不能无限爆破。
- **检测**：登录请求缺失验证码字段或会话 Cookie 的比例异常；同一来源短时间大量登录尝试；响应从「验证码错误」变为「口令错误」的探测行为。
