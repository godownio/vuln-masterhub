---
id: web-generic-oauth-initdata-mck-cookie-ticket-swap-account-takeover
title: OAuth initData.do 票据换发只认客户端 cookie：换成受害者的 mck/meta-key 换到受害者 ticket，访问回调 URL 无凭证登录（含 FlightHub appId=store 变体）
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-initdata-cookie-ticket-swap-account-takeover
tags:
- oauth
- sso
- ticket
- cookie
- account-takeover
- cookie-swap
- initdata
- flighthub
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1400
  verified_at: '2026-12-20T01:03:26+08:00'
  notes: 已对照原文及图5/图7截图核对 initData.do 携 mck 换 ticket、替换 mck 步骤与 FlightHub appId=store 变体步骤，一致；未实测复现；ticket 不绑定会话为按原文流程的合理推断。
url: /docs/web/generic/oauth/web-generic-oauth-initdata-mck-cookie-ticket-swap-account-takeover/
draft: false
kb_aliases:
- initData.do mck 换票
- meta-key cookie 换 ticket
- mck cookie 替换 账户接管
- OAuth 回调 ticket 无凭证登录
- FlightHub appId=store ticket
- initData appId 替换
- ticket 换发 cookie 信任
---

## 一句话结论

DJI 多个子域（forum/account/store）之间的登录走 OAuth 风格流程：浏览器发送带 `mck` cookie（即 `meta-key`/`_meta_key`）的 `initData.do` 请求，响应的回调 URL 里带 `ticket`，访问该 URL 即可在无凭证的情况下被认证。`initData.do` 换发 ticket 时只认请求里提交的 `mck` cookie 值、不校验它与当前会话的绑定，因此攻击者以自己身份进入登录流程、拦截 `initData.do` 并把其中 `mck` 换成从论坛 XSS 窃得的受害者 `meta-key`，就拿到属于受害者的 `ticket`，继续登录进程访问回调 URL 即进入受害者账户（web 平台、云同步飞行数据、FlightHub）。FlightHub 门户用自身 `appId` 请求 `initData.do` 时不发 ticket，把 `appId` 换成 `store` 即拿到 ticket，再在 `login.do` 中替换 `mck` 与 ticket 接管 admin/captain 账户。

## 原理

- **登录流程**：点击 login 时前端发 `initData.do` 请求，请求携带 `mck` cookie；服务端据此返回一个带 `ticket` 的回调 URL，直接导航到该 URL 就完成认证进入目标站点（在各子域 account/forum/store 之间用 OAuth 框架传递身份）。
- **缺陷一（换票只信任客户端 cookie）**：`initData.do` 把请求里的 `mck` 值当作身份输入来签发 `ticket`，ticket 不绑定请求者会话。攻击者只要拿到任意用户的 `mck`（`meta-key`），就能在自己的请求里替换它，得到以受害者身份签发的 ticket。
- **缺陷二（ticket 不绑定发起者）**：ticket 放在回调 URL 中，任何能拿到该 URL 的浏览器/会话都能用它完成认证，服务端不核对它是不是发给当前会话的。
- **前置（取 mck）**：`meta-key` 是跨子域共享的用户识别 cookie（forum 子域未设 HttpOnly，可被 XSS 的 `document.cookie` 读取）；`meta-key` 即 `mck`，二者是同一身份凭据在不同子域的命名。
- **攻击动作**：保持自己的登录流程与会话不变，仅替换 `initData.do` 请求中的 `mck` 值 → 响应中的 ticket 就是受害者身份的通行证 → “继续登录进程并访问受害者账户”。
- **FlightHub 变体（appId 替换）**：FlightHub 门户（www.dji-flighthub.com）点击 login 也发 `initData.do`，但带 FlightHub 自己的 `appId` 时响应不含 ticket，只有输入凭证后 `login.do` 才回 ticket，与 account.dji.com 的流程不同。`appId` 是请求可控参数——改为 `store` 后服务端按 store 应用签发 ticket；随后登录 FlightHub 并拦截 `login.do`，把 `mck` 与对应 `initData.do` 响应中的 ticket 替换为受害者的值，即被重定向到管理员/受害者账户，admin 不会收到访问通知。
- **影响**：受害者 DJI 网页账户、同步到云端的飞行日志（FlightRecord）、照片/视频、FlightHub 实时摄像头画面与地图位置均可被访问。

## 触发条件

- 站点使用跨子域 OAuth/SSO，存在 `initData.do` 一类“凭 cookie 换 ticket”的接口，且该接口信任客户端提交的 cookie 值、ticket 不绑定请求者会话。
- 攻击者能拿到受害者的 `mck`/`meta-key`（如 forum 子域无 HttpOnly 的 cookie 被 XSS 窃取，或其它泄露）。
- 该 `meta-key` 在目标子域/应用上仍有效（同域共享身份，未单独吊销）。
- 攻击者可用代理拦截并修改自己的登录请求（Burp 等）。

## 利用步骤

1. 以攻击者身份登录并进入登录流程，用代理拦截点击 login 产生的 `initData.do` 请求（原文：先在 dji.com 登录，点击 DJI.COM 触发跳转）。
2. 把 `initData.do` 请求中 `mck` cookie 的值替换为受害者的 `meta-key`（来自 XSS 窃取的 `meta-key`）。
3. 放行请求，响应是带 `ticket` 的回调 URL；继续登录流程并让浏览器访问该回调 URL，即以受害者身份进入账户。
4. FlightHub 变体：发送含 `appId=store` 和受害者（如 admin）`mck` 的 `initdata.do` 请求拿 ticket；登录 FlightHub，拦截 `login.do`，把 `mck` 与 `login.do` 对应的 `initData.do` 响应中的 ticket 替换为受害者值，页面重定向到管理员/受害者账户。

## PoC

无完整报文（原文只给出流程步骤与 `initData.do` 请求截图）。最小流程：

```text
# 1) 截获自己的 initData.do（请求 Cookie 中带 mck=<攻击者自己的值>）
# 2) 将 Cookie 中 mck 改为受害者的 meta-key 值后重放
# 3) 响应中的回调 URL 含 ticket，浏览器导航该 URL 即以受害者身份登录

# FlightHub 变体：
# 1) 向 initData.do 传入 appId=store，Cookie mck=<受害者 admin 的 meta-key>
# 2) 拦截 login.do，把 mck 与相应 initData.do 响应中的 ticket 替换为受害者的值
```

## 变体与关联

- 前置窃取 `meta-key`：forum 子域的反射型 XSS 可读未设 HttpOnly 的 `meta-key` cookie（`document.cookie`）；其 JS 字符串上下文“反斜杠+引号吃掉 addslashes 转义”的关闭手法见 [[web-generic-xss-js-string-backslash-escape-escape-quote]]。
- App 端同类替换：[[web-generic-auth-meta-key-token-swap-login-response-account-takeover]]（`mobile.php` 用 meta-key 换 token，登录响应替换 `_meta_key` 与 token）。
- 同类票据问题：[[web-generic-auth-sso-ticket-raw-employee-id-swap]]（ticket 直接是学号可篡改）、[[web-generic-auth-cas-service-open-redirect-ticket-theft-ato]]（CAS ST 被带到外域换 token）、[[web-generic-oauth-token-appkey-issuer-unverified-cross-app-reuse]]（跨 app token 复用）。
- 边界：若 `initData.do` 只认服务端会话内身份、ticket 一次性且绑定会话/浏览器、或 `mck` 有 HttpOnly/SameSite 保护且无泄露途径，则链不成立。

## 检测与防御

- `initData.do` 等换票接口应只认服务端会话内的用户身份，不接受客户端提交的 cookie 值作为“身份输入”；ticket 绑定请求者会话、一次性、短有效期。
- `appId` 服务端白名单并与目标应用强绑定，不允许调用方切换 appId 获取其它应用的 ticket；跨 app 的 ticket 不可复用。
- 身份 cookie 设 HttpOnly + Secure + SameSite，敏感身份不在可被 XSS 读取的子域共享。
- 检测：同一会话内 `initData.do` 的 mck 值突变、ticket 换发与 `login.do` 的 mck 不一致、`appId` 异常取值（如 FlightHub 流程出现 `store`）；监控 XSS 外带 document.cookie。
