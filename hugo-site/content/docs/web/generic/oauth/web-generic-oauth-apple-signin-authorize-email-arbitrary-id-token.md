---
id: web-generic-oauth-apple-signin-authorize-email-arbitrary-id-token
title: Sign in with Apple 授权端点信任客户端 email：为任意邮箱签发有效 id_token 接管第三方账号
type: scenario
domain: web
path: web/generic/oauth
technique: signin-with-apple-authorize-email-trust-id-token
tags:
- oauth
- oidc
- jwt
- apple
- account-takeover
- token-issuance
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V973
  verified_at: '2026-11-20T16:41:10+08:00'
  notes: 已对照原文与图01/02核对：第 2 步 Authorization Granted 修复前请求体只有 email 参数，Apple 为任意邮箱签发有效 id_token（iss/aud/签名均合法），攻击者只需已知/枚举受害者 Apple ID 邮箱；文章还记录 2020-11-05 抓包确认修复后请求加入 nonce/encryptedToken，与卡片修复方案一致。PoC 路径 /appleauth/auth/oauth/authorize 取自原文修复后抓包，原文修复前样例路径被打码，卡已标修复前形态/最小化。原文无可填写的受影响版本区间，未设 affected_versions。未复现。
url: /docs/web/generic/oauth/web-generic-oauth-apple-signin-authorize-email-arbitrary-id-token/
draft: false
kb_aliases:
- Sign in with Apple 任意账号登录
- Apple id_token 任意邮箱
- Authorization Granted email 篡改
- 苹果登录账户接管
- 授权服务器信任 email 参数
---

## 一句话结论

Sign in with Apple 授权第二步（Authorization Granted）的请求体里只有一个 `email` 参数；授权服务器未把它与当前已认证的 Apple ID 绑定，就为这个任意邮箱签发带 Apple 签名、可被第三方应用验签通过的 id_token。知道或枚举出受害者 Apple ID 邮箱的攻击者，即可拿到受害者的合法身份令牌，登录所有依赖 Sign in with Apple 的第三方应用并接管账户。

## 原理

- Sign in with Apple 的工作流程与 OAuth 2.0/OIDC 类似：第 1 步用户登录 Apple ID 完成认证；第 2 步 Apple 授权服务器返回凭证，包含一个 JWT id_token，`email` 为用户真实邮箱或 Apple 私密中转地址，`iss` 为 appleid.apple.com，`aud` 为第三方 client_id。
- 缺陷出在第 2 步的签发逻辑：修复前的一步请求就是 `POST` JSON `{"email":"<任意邮箱>"}`，没有 nonce、没有 encryptedToken、也没有与已认证会话绑定的其它字段。Apple 服务器收到后按提交的 email 生成 id_token 并签名返回。
- 为什么危害成立：第三方应用验证的是 **Apple 公钥签名**，令牌确实是 Apple 签发的合法令牌，验签、iss、aud、exp 全部通过；问题不在令牌伪造，而在令牌里的身份属性由客户端任意指定。应用若按 `email`（或由 email 派生的 `sub`）映射本站账户，就会把攻击者当成受害者登录。
- 为什么攻击者只需邮箱：Apple ID 通常就是邮箱且可枚举/已知；攻击者用自己的 Apple ID 完成第 1 步认证后，把第 2 步的 email 改成受害者邮箱，即获得受害者身份的 id_token。
- 修复方案是让授权响应与已认证会话和客户端请求绑定：加入 nonce 与 encryptedToken，并校验来自客户端的数据，符合标准授权协议对授权请求参数校验的要求。

## 触发条件

- 目标第三方应用使用 Sign in with Apple 作为登录方式，并以 id_token 中的 `email`（或可预测的派生值）作为本站账户查找键；
- 应用只验签/校验 iss、aud，未额外核对令牌身份与登录流程的绑定；
- 攻击者已知或可枚举受害者的 Apple ID 邮箱；
- 目标处于漏洞未修复的授权服务端（2020 年修复前）；
- 应用未要求额外验证（如绑定手机、二次确认）来防止仅凭邮箱登录。

## 利用步骤

1. 确认目标应用支持 Sign in with Apple，并观察其回调后如何建立会话（是否以 email/sub 映射账户）。
2. 收集/枚举受害者的 Apple ID 邮箱。
3. 用自己的 Apple ID 正常发起 Sign in with Apple，完成第 1 步认证，进入第 2 步 Authorization Granted。
4. 拦截第 2 步请求，把 JSON 中的 `email` 改为受害者邮箱后发送。
5. Apple 返回含受害者邮箱的合法签名的 id_token。
6. 把该 id_token 提交给第三方应用的回调/登录接口，应用验签通过并按受害者账户建立会话，完成账户接管。

## PoC

第 2 步请求（修复前形态，最小化）：

```http
POST /appleauth/auth/oauth/authorize HTTP/1.1
Host: appleid.apple.com
Content-Type: application/json

{"email":"victim@example.com"}
```

响应中的 `authorization.id_token` 为 Apple 签名的 JWT，payload 中 `email` 为提交的任意邮箱：

```json
{"authorization":{"id_token":"eyJraWQiOi...<Apple 签名>","grant_code":"...","scope":["name","email"]},
 "authorizedData":{"userId":"...123456..."},"consentRequired":false}
```

第三方应用用 Apple 公钥验签通过后即按该 email 登录。

## 变体与关联

- [[web-generic-oauth-implicit-flow-authenticate-email-trust]]：客户端应用在 `/authenticate` 信任请求体 email；本卡是授权服务端在签发环节信任客户端 email，信任点不同但都导致任意账户登录。
- [[web-generic-oauth-token-appkey-issuer-unverified-cross-app-reuse]]：应用未校验 token 的签发应用（aud）；本卡的令牌 iss/aud 均合法，问题在身份属性由客户端控制。
- 同类风险：OIDC 中直接信任 `email` claim 做账户关联而不校验 `email_verified` 与 `sub`；多 IdP 账户合并仅按邮箱。
- 边界：授权端点修复（nonce/encryptedToken 绑定）、应用改用不可变 `sub` 并校验 nonce/aud/iss、额外要求二次认证时链断。

## 检测与防御

- 应用侧：验签之外必须校验 iss、aud、exp、nonce 与登录请求绑定；用 `sub` 而非 `email` 作为账户唯一键；使用 email 时确认 `email_verified` 且与已绑定账户一致；对仅凭邮箱的登录增加二次验证。
- 提供方侧：授权响应必须与当前已认证会话及客户端请求参数绑定，不能信任客户端提交的身份属性来签发令牌。
- 检测：同一 Apple ID 会话为多个不同邮箱签发 id_token；短时间大量不同 email 的授权请求；第三方应用侧同一账户出现异常新设备/新 IdP 绑定。
