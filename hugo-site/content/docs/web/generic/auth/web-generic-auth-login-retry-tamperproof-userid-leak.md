---
id: web-generic-auth-login-retry-tamperproof-userid-leak
title: 登录失败重试泄露防篡改用户标识：有效用户名 + 错误密码首次不回显 hidUserId，第二次提交时动态生成并随请求回显（可获取任意用户的签名 hidUserId）
type: scenario
domain: web
path: web/generic/auth
technique: login-retry-tamperproof-userid-disclosure
tags:
- web
- auth
- information-disclosure
- user-id
- tamper-proof
- mfa
- 2fa
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:38:19+08:00'
  notes: 已对照原文与图13/14核对：有效用户名+错误密码首次不返回 hidUserId、状态改变，再次提交时 hidUserId 动态生成并随请求提交（图14：pentest_herman_admin/asdf 请求带 hidUserId=Mjc3OA==-5CBeGaUhkiA=，base64 左半解码 2778；自己账号值为 Mjc3Mg==-b8yUddqrN+Y=，解码 2772）；机制推断已标注为推断；未实测。
url: /docs/web/generic/auth/web-generic-auth-login-retry-tamperproof-userid-leak/
draft: false
kb_aliases:
- hidUserId 泄露
- 有效用户名 错误密码 重试 hidUserId
- 防篡改 query string 信息泄露
- 登录重试泄露 userId
- tamper-proof query string leak
- 失败登录生成用户标识
---

## 一句话结论

某应用（Symantec VIP 做第二因素）在“有效用户名 + 错误密码”登录时首次不返回 hidUserId，但登录状态已改变；用同一有效用户名 + 错误密码再次提交时，服务端会为该用户名动态生成 hidUserId（防篡改签名的查询字符串，如 `Mjc3OA==-5CBeGaUhkiA=`）并随请求回显——攻击者借此可获得任意用户（包括管理员）的合法 hidUserId，再配合 MFA 第二步替换身份实现越权登录。

## 原理

- 该应用登录第一步 `POST /logon.aspx`（txtUserName/txtUserPass）成功后返回提交第二因素所需的 `hidUserId` 与 `hidMfaId`：都是防篡改查询字符串（`base64(值)-签名`），例如 `Mjc3OA==-5CBeGaUhkiA=`——`-` 左侧 base64 解码为数字 id `2778`，右侧是签名；hidUserId 只是数字 id，hidMfaId 只是用户名，两者都使用防篡改查询字符串编码。
- 攻击者不能直接猜或改：把值改动后重新 base64 编码，签名就对不上，服务端会报错（原文：“即使我想更改该值并重新编码，签名也不正确，我会得到一个错误”）。
- **漏洞**：使用有效用户名 + 无效密码登录时，应用不会返回 hidUserId，但状态会改变；再次以相同有效用户名 + 无效密码尝试登录时，hidUserId 会被动态生成并在请求中提交（回显给客户端）。于是可为任意有效用户名（如管理员 `pentest_herman_admin`）取得其合法的 hidUserId。
- **可能机制（推断，原文未明说）**：服务端可能在密码校验失败时已为该用户名创建/恢复半登录状态并生成签名标识（原文称“状态会改变”），第二次提交时把该状态里的标识随请求回显出来；签名只保证值未被篡改，不保密。

## 触发条件

- 应用的登录/MFA 流程在第一步响应或后续表单中携带“防篡改查询字符串”型用户标识（hidUserId 等）；
- 用有效用户名 + 错误密码登录后服务端会进入半登录状态并生成该标识；
- 第二次提交会回显该标识（或触发动态生成）；
- 只需知道目标的有效用户名，无需知道其密码。

## 利用步骤

1. 用目标用户名（如管理员 `pentest_herman_admin`）+ 错误密码（如 `asdf`）提交登录。
2. 首次登录不返回 hidUserId，但状态已改变。
3. 用同一用户名 + 错误密码再次提交，在 Burp 拦截的请求中看到动态生成的 hidUserId（如 `Mjc3OA==-5CBeGaUhkiA=`）。
4. 记录该签名值；回到正常登录流程后，可在提交安全码时替换成该 hidUserId 实现以目标身份登录（见关联卡）。

## PoC

```http
POST /logon.aspx HTTP/1.1
Content-Type: application/x-www-form-urlencoded

__EVENTTARGET=&__EVENTARGUMENT=&__VIEWSTATE=...&__VIEWSTATEGENERATOR=...
&txtUserName=pentest_herman_admin&txtUserPass=asdf&btnSubmitCredentials=Next
&hidPasswordDate=&hidUserId=Mjc3OA==-5CBeGaUhkiA=&hidMfaIdentity=...
```

说明：原文以同一“有效用户名 + 无效密码”两次尝试拿到管理员的 hidUserId `Mjc3OA==-5CBeGaUhkiA=`（base64 左侧解码 2778）；图中自己账号的值为 `Mjc3Mg==-b8yUddqrN+Y=`（解码 2772）。

## 变体与关联

- [[web-generic-auth-mfa-second-factor-unbound-identity-swap]]：用泄露的 hidUserId 在 MFA 第二步替换身份，以管理员登录（本漏洞的下游利用）。
- 同类：Web 应用用“防篡改签名参数（base64-签名）”作为不透明用户标识时，即使不能篡改，也要检查它是否在失败流程中泄露（回显、日志、邮件等）。

## 检测与防御

- 服务端在密码校验失败时不要为该用户名创建/推进 MFA 会话状态，也不要回显用户标识；
- 把签名标识的生成放到成功认证之后，只返回给已认证用户；
- 监控同一用户名短时间多次失败登录后的状态/参数变化；
- 审计日志确认 hidUserId 一类标识没有回显给未认证客户端。
