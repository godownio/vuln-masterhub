---
id: web-generic-oauth-mobile-implicit-sso-uid-trust-takeover
title: 移动端隐式 SSO 只信任返回的 uid：篡改响应即登录任意绑定账号
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-mobile-implicit-sso-uid-trust
tags:
- oauth
- implicit-flow
- mobile
- sso
- uid
- auth-bypass
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V944
  verified_at: '2026-11-18T02:55:46+08:00'
  notes: 已对照 content.md 与 15 张图全读核对：图03/04/14 为 sso_authorize 响应含 access_token/refresh_token/uid，箭头标出可篡改 uid；图05 为 POST /user/thirdapp/login 仅带 open_id=2707...(request_ts/type=2) 即下发 Set-Cookie；图06 为微博主页源码 $CONFIG['oid'] 取 uid；原理/触发/利用步骤均与原文一致。修正：正文与 alias 中 sso_authoriz 按图04/14 抓包改为实际接口 sso_authorize。dedup_review 理由成立：与 implicit-flow-authenticate-email-trust(Web 端信任请求体 email)、login-header-userid-token-binding-takeover(Userid+Token 续期绑定) 及 sso-subapp-register(子应用手机号注册) 均不同链。原文无组件版本，未设 versions。未实机复现。
url: /docs/web/generic/oauth/web-generic-oauth-mobile-implicit-sso-uid-trust-takeover/
draft: false
kb_aliases:
- 微博 SSO uid 篡改登录
- 移动端 OAuth 隐式流程 uid 信任
- open_id 未校验 access_token
- sso_authorize 响应篡改
- uid 任意用户登录
---

## 一句话结论

移动 App 的第三方快捷登录若走隐式 SSO（例如微博 SSO 的 `oauth2/sso_authorize` 直接返回 `access_token` 与 `uid`；原文正文写作 `sso_authoriz`，抓包实际接口为 `sso_authorize`），而 App 只把返回的 `uid`/`open_id` 提交给自家后端换会话、从不调用 token 校验接口确认该 `uid` 属于这个 `access_token`，那么攻击者只要在 SSO 响应里把 `uid` 改成受害者的 uid，就能以受害者身份登录；微博 uid 可从用户主页源码的 `$CONFIG['oid']` 读出。

## 原理

- 隐式模式（implicit）下，第三方 OAuth 提供方把 `access_token` 直接返回给客户端，而不是先给授权码再在服务端兑换；移动 App 的 SSO SDK 通常还会一并返回用户 `uid`。
- `uid` 只是一个公开的用户标识，不是身份凭证：它证明“这个账号存在”，不证明“当前客户端拥有这个账号”。真正的凭证是提供方签发的 `access_token`。
- 很多 App 在拿到 SSO 响应后只取 `uid`，把 `open_id=<uid>` 之类的参数发给自家登录接口查库并下发会话，完全没有调用提供方的 token 校验接口（如微博的 `oauth2/get_token_info`）去核对 `access_token` 对应的 uid。此时后端信任的是一个客户端可控的数字。
- 由于 SSO 响应在用户设备上产生，攻击者用代理即可拦截并修改响应中的 `uid`；App 随后提交的 `open_id` 就是被改过的受害者 uid，后端按 uid 查库，直接登录受害者绑定的业务账号。
- 提供方差异：微博 uid 是公开的（用户主页源码里的 `$CONFIG['oid']`），因此可以定向挑选受害者；微信的 open_id 按 App 隔离且不公开，同样的“只信任 uid”问题在微信快捷登录上难以跨 App 利用。

## 触发条件

- App 使用隐式模式的第三方 SSO 登录，客户端能拿到 `uid`/`open_id`。
- App 把该标识直接提交给自家后端换取会话，后端不校验 `access_token`，或校验方式是“用 token 查 uid”但未比较与提交值是否一致。
- 攻击者能控制自己的设备/网络代理以修改 SSO 响应，并知道受害者的提供方 uid（如通过公开主页获取）。
- 目标账号已与第三方账号绑定。

## 利用步骤

1. 安装目标 App，配置代理抓包，触发第三方快捷登录。
2. 抓取 App 调起提供方 SSO 的请求及返回，确认响应体里有 `access_token`、`uid` 等字段。
3. 把返回体中的 `uid` 改成受害者 uid（或把 `access_token`/`uid` 一并替换），放行响应。
4. App 继续用自己的登录接口提交 `open_id=<被改 uid>`，观察响应是否下发会话 Cookie。
5. 用该会话访问个人中心/下单/改密等功能，确认已登录受害者绑定账号。

## PoC

```http
# 1) App 调起微博 SSO，提供方返回隐式凭证
HTTP/1.1 200 OK
Content-Type: application/json

{"access_token":"2.00...","remind_in":"...","expires_in":"...","uid":"<受害者 uid>","isRealName":"true"}

# 2) 修改 uid 后放行，App 向自家后端提交 open_id
POST /user/thirdapp/login HTTP/1.1
Host: victim.example
Content-Type: application/x-www-form-urlencoded

open_id=<受害者 uid>&request_ts=<ts>&type=2

# 3) 后端按 uid 查库并下发会话
HTTP/1.1 200 OK
Set-Cookie: <session>=...; Path=/
```

受害者 uid 获取：打开其微博主页源码，搜索 `$CONFIG['oid']` 即可得到 uid。

## 变体与关联

- 变体：不校验 `access_token` 只校验 `uid`；或校验方式是“用 token 调 `account/get_uid`”但未比较返回 uid 与客户端提交的 uid（直接采信客户端提交值）。
- 变体：同类的隐式流程前端信任问题，见 `web-generic-oauth-implicit-flow-authenticate-email-trust`（Web 端信任请求体 email）；本卡是移动 SSO 响应中的 uid 被篡改，攻击者甚至不需要自己的有效 token。
- 边界：微信 open_id 按 App 隔离且不公开，跨 App 复用困难；提供方若在 token 中绑定 client，仍需校验 token 签发方（见 token appkey 卡）。
- 关联：`web-generic-oauth-token-appkey-issuer-unverified-cross-app-reuse`（已校验 uid 但未校验 token 签发应用的另一条账号劫持链）。

## 检测与防御

- 服务端必须调用提供方的 token 校验接口（如 `oauth2/get_token_info`），用 `access_token` 反查 uid，并与客户端提交的 `open_id` 比对；不一致直接拒绝。
- 更彻底的做法：登录身份只取自 token 校验结果，客户端提交的 `uid` 仅作参考；同时校验 token 的 appkey 是否属于本应用。
- App 端不要把 SSO 响应体当作可信输入；可对响应做完整性校验/证书绑定，降低代理篡改可行性（但这不能替代服务端校验）。
- 检测信号：同一 App 会话中 `open_id` 突变、同一设备短时间为多个 uid 建立会话、登录接口调用与 SSO 授权时间/设备不匹配、登录请求缺少 `access_token` 参数。
