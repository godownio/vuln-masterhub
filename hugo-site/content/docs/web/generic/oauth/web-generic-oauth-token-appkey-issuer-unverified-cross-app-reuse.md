---
id: web-generic-oauth-token-appkey-issuer-unverified-cross-app-reuse
title: OAuth access_token 未校验签发应用（appkey/aud）：攻击者自建应用骗取 token 后劫持他人账号
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-token-appkey-issuer-unverified-cross-app-reuse
tags:
- oauth
- token
- appkey
- audience
- cross-client
- account-takeover
- mobile
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V944
  verified_at: '2026-11-18T02:55:48+08:00'
  notes: 已对照 content.md 与全部图片核对：图07/08/15 证实 oauth2/get_token_info 返回 uid 与 appkey（appkey 说明为 access_token 所属应用）；图10/11/12/13 证实攻击者自建应用、回调设 www.baidu.com（文中说明实际为攻击者站点）、授权后拿 code、以攻击者 client_id/secret 兑换出受害者 access_token+uid；图14 证实替换 access_token+uid 后登录。卡内 token 与 uid 均真实、缺 appkey/aud 校验的核心表述与原文修复建议一致。dedup_review 理由成立：与 implicit-flow-authenticate-email-trust、missing-state-account-link-csrf、Okta fake AD agent 卡机制均不同。原文无组件版本，未设 versions。未实机复现。
url: /docs/web/generic/oauth/web-generic-oauth-token-appkey-issuer-unverified-cross-app-reuse/
draft: false
kb_aliases:
- access_token 未校验 appkey
- 跨应用 token 复用
- token audience 校验缺失
- get_token_info appkey 缺失
- 自建 OAuth 应用劫持账号
- 第三方登录 token 混用
---

## 一句话结论

目标 App 用 `access_token` 调提供方的取 uid 接口来验证登录时，如果只确认“token 有效且 uid 是 X”，却没有再调用 token info 接口校验该 token 的 `appkey`（即 token 的签发应用/audience）是否就是自己，那么攻击者可以创建自己的 OAuth 应用、诱导受害者授权并拿到受害者的 `access_token` 与 `uid`，再把这对凭证交给目标 App，目标 App 校验通过后就把受害者的第三方账号绑成攻击者的登录身份，完成账号劫持。

## 原理

- OAuth 的 `access_token` 是发给**某个客户端应用**的授权凭证。提供方的普通 API（如取 uid）只校验 token 有效性和用户身份，不关心调用方是谁；token 到底发给哪个应用，只有 token info/introspection 类接口（返回 `appkey`/`aud`/`client_id`）才看得出来。
- 目标 App 的登录逻辑常见为：客户端提交 `access_token`（和 `uid`），服务端调提供方“用 token 取 uid”接口，得到 uid 后认为“这个 uid 已经通过 OAuth 验证”，直接查库/绑定并下发会话。它验证的是“token → uid”，没有验证“token → 本应用”。
- 攻击者可以注册一个自己的 OAuth 应用，把回调地址设为攻击者站点，把授权链接发给受害者；受害者用已登录的提供方账号同意授权后，攻击者在自己应用的回调里拿到 `code`，再用自己的 `client_id`/`client_secret` 兑换出受害者的 `access_token` 和 `uid`。
- 攻击者把这份 `access_token`（以及 `uid`）提交给目标 App 的登录接口；目标 App 调提供方接口得到一致 uid，校验通过，于是把受害者的第三方身份与攻击者或目标站账号关联并创建会话，受害者账号被劫持。
- 与“只信任 uid”不同：这里 token 是真的、uid 也是真的，缺的是**token 的签发方校验**；这是一种“跨客户端 token 混用/audience 混淆”，与 OIDC 里不校验 `aud` 属于同一类身份校验缺陷。
- 该利用需要受害者完成一次对攻击者应用的授权（交互），但不需要受害者密码，也不需要攻破提供方。

## 触发条件

- 目标 App 支持第三方 OAuth 登录，服务端用 `access_token` 反查 uid 作为唯一校验，且不校验 token 的 `appkey`/`aud`/client 归属。
- 提供方允许任意开发者创建应用、自定义回调地址（正常开放平台均允许），且 token info 接口会返回签发应用标识。
- 受害者已登录提供方账号，并会点击/访问攻击者构造的授权链接（如钓鱼页、二维码、应用内跳转）。
- 目标 App 的登录接口允许直接提交 `access_token`/`uid`（而非只能走服务端授权码流程）。

## 利用步骤

1. 在提供方开放平台注册攻击者应用，把授权回调页设为攻击者站点，获得 `client_id`/`client_secret`。
2. 构造授权链接（携带攻击者 `client_id`、`response_type=code`、攻击者回调地址），通过钓鱼页/二维码/消息发给受害者。
3. 受害者同意授权后，攻击者站点收到 `code`。
4. 攻击者用自己的 `client_id`/`client_secret` 调 token 接口兑换 `code`，拿到受害者的 `access_token` 与 `uid`。
5. 把 `access_token` 与 `uid` 提交给目标 App 的第三方登录接口；目标 App 用 token 反查 uid 通过，创建/绑定会话，攻击者登录受害者账号。
6. 若目标 App 还要求 `uid` 一致，直接使用 token info 返回的真实 uid 即可。

## PoC

```http
# 1) 攻击者用自己应用的凭证兑换受害者的 code
POST /oauth2/access_token HTTP/1.1
Host: provider.example
Content-Type: application/x-www-form-urlencoded

client_id=<攻击者 appkey>&client_secret=<攻击者 secret>&grant_type=authorization_code&redirect_uri=https://attacker.example/cb&code=<受害者授权码>

HTTP/1.1 200 OK

{"access_token":"2.00...","uid":"<受害者 uid>","expires_in":"..."}

# 2) 把受害者的 token 与 uid 交给目标 App 登录接口
POST /user/thirdapp/login HTTP/1.1
Host: victim.example
Content-Type: application/x-www-form-urlencoded

open_id=<受害者 uid>&access_token=<受害者 token>&type=2

# 3) 目标 App 只用 token 反查 uid，不校验 appkey → 登录成功
HTTP/1.1 200 OK
Set-Cookie: <session>=...; Path=/
```

校验 token 签发方的正确做法是调用 `oauth2/get_token_info` 一类接口，读取返回的 `appkey` 并与本应用 appkey 比较。

## 变体与关联

- 变体：提供方返回 token 的 `scope` 也需校验；否则可拿低权限应用签发的 token 冒充高权限登录。
- 变体：OIDC 场景不校验 `id_token` 的 `aud`/`azp`，把发给别的 client 的 id_token 直接当本应用登录凭证。
- 变体：同一提供方的不同子应用/多端（App、网页、小程序）共享 appkey 时，要区分具体 client；校验粒度应到 client_id。
- 关联：`web-generic-oauth-mobile-implicit-sso-uid-trust-takeover`（完全不校验 token 的版本）、`web-generic-oauth-arbitrary-redirect-uri-code-theft`（窃取 code 的另一条路径）、OIDC/JWT 不校验 audience 的卡。
- 边界：目标 App 若只接受自己服务端用授权码换来的 token（token 从未离开服务端），或在 token info 中严格比对 appkey，本条链不成立。

## 检测与防御

- 服务端必须校验 token 的签发应用：调用 token info/introspection，比对 `appkey`/`aud`/`client_id` 与本应用一致，并校验 `scope`、有效期与 uid 一致性。
- 账户绑定键使用“提供方 + 本应用下的用户标识”；不要把任意应用签发的 token 当作本应用登录凭证。
- 优先使用授权码 + PKCE 流程，token 只在服务端之间流转；避免客户端可直接提交 access_token 登录。
- 检测信号：登录使用的 token 的 appkey 不属于本应用、同一 token 在多个账号/设备间出现、token 的签发时间与登录时间异常接近、短时间大量新授权来自同一第三方应用。
