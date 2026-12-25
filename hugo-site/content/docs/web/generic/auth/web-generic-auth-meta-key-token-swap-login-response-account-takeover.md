---
id: web-generic-auth-meta-key-token-swap-login-response-account-takeover
title: App 登录响应下发 cookie_key(_meta_key) 与 token：用受害者 meta-key 调 mobile.php 换到其 token，再替换登录响应中的 _meta_key/token 接管 App 账户
type: scenario
domain: web
path: web/generic/auth
technique: meta-key-token-swap-login-response-account-takeover
tags:
- auth
- account-takeover
- token
- cookie
- meta-key
- mobile-api
- login-response
- session
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1400
  verified_at: '2026-12-20T01:03:29+08:00'
  notes: 已对照原文及图1（mobile.php 请求 URL）核对 email_login 响应字段、cookie_key/meta-key 与 token 来源、mobile.php 换 token 步骤，一致；未实测复现；服务端不绑定凭据与会话为按原文流程的合理推断。
url: /docs/web/generic/auth/web-generic-auth-meta-key-token-swap-login-response-account-takeover/
draft: false
kb_aliases:
- meta-key 换 token
- mobile.php token 泄露
- _meta_key cookie_key token 替换
- email_login 响应替换 账户接管
- cookie_key 替换 劫持 App 账户
- App 登录响应 凭据替换
---

## 一句话结论

手机 App 的登录接口 `/apis/apprest/v1/email_login` 响应里直接给出后续 API 的身份凭据：`cookie_name: "_meta_key"`、`cookie_key`（其值就是论坛侧的 `meta-key`/`mck`）与 `token`；而论坛移动端接口 `mobile.php` 只要请求携带 `_meta_key` cookie 就会暴露该用户的 `username`、`member_uid`、`token` 等敏感信息。攻击者先用受害者的 `meta-key` 请求 `mobile.php` 换出对应 `token`，再以自己账号登录 App 并拦截登录响应，把其中的 `_meta_key`（cookie_key）与 `token` 替换为受害者的值，App 后续请求即以受害者身份通过认证，获得其账户的完全访问权限（云同步的飞行日志、照片、视频等）。

## 原理

- **`meta-key` 是跨端身份根**：论坛的 `meta-key` cookie（子域命名 `mck`，App 侧命名 `_meta_key`）被用来识别用户并换发 `token/ticket`；App 登录接口返回的 `data` 中直接带 `cookie_name: "_meta_key"`、`cookie_key`（即 meta-key 的值）和 `token`（原文：`cookie_key` 即来自论坛的 meta-key/mck，`token` 为请求 `mobile.php` 中获取的参数），以及 `nick_name`、`email`、`user_id`、`validity` 等字段。
- **`mobile.php` 暴露 token**：论坛移动插件入口 `GET /source/plugin/mobile/mobile.php?module=forumdisplay&submodule=checkpost` 以 `_meta_key` cookie 识别用户，响应中带 `username`、`member_uid`、`token` 等账户敏感信息——持有任意用户的 meta-key 就能向服务端换到该用户的 token。
- **登录响应中的凭据可被替换**：App 客户端把登录响应里的 `cookie_key`（`_meta_key`）与 `token` 当作后续请求的身份凭据使用，服务端没有把“token 对应的用户”与“本次登录的账号”在会话里绑死，也没有校验客户端提交的 meta-key/token 是否属于登录者。攻击者拦下自己的 `email_login` 响应（或后续请求）把这两个字段替换为受害者的，客户端就带着受害者的身份继续调用 API。
- **为什么需要先换 token**：攻击者手里只有受害者泄露的 meta-key（例如 forum 子域无 HttpOnly 的 cookie 被 XSS 读出），而 App API 的认证同时看 `_meta_key` 与 `token`；`mobile.php` 恰好提供“用 meta-key 换 token”的转换，使攻击者能凑齐受害者的完整凭据对。
- **前置条件**：需要能拦截 App 的 HTTPS 流量（该 App 有 SSL pinning，原文用 Frida 绕过，见关联卡），才能看到登录响应字段并做替换。

## 触发条件

- 存在以 `meta-key`/`_meta_key` cookie 识别身份、并返回 `token` 等敏感字段的移动端/论坛接口（`mobile.php`）。
- App 登录接口在响应中下发可长期使用的身份凭据（`cookie_key`、`token`），且服务端信任客户端提交的这对凭据、不与会话/登录账号绑定。
- 攻击者持有受害者的 `meta-key`（XSS 窃取、泄露等）。
- App 流量可被拦截/修改（需绕过 SSL pinning）。

## 利用步骤

1. 用受害者的 `meta-key` 请求 `mobile.php`：`GET /source/plugin/mobile/mobile.php?module=forumdisplay&submodule=checkpost`，请求头 `Cookie: _meta_key=<受害者 meta-key>`，从响应中读出 `username`、`member_uid`、`token`。
2. 攻击者用自己的账号密码登录 App，拦截 `POST /apis/apprest/v1/email_login` 的响应。
3. 把响应 `data` 中的 `cookie_key`（对应 `cookie_name: "_meta_key"`）替换为受害者的 meta-key，把 `token` 替换为步骤 1 得到的受害者 token（原文：替换对应的 meta-key 和 token）。
4. 放行响应，App 以受害者身份继续调用 API；原文据此访问了云同步的飞行记录（FlightRecord）、照片、视频等。

## PoC

无完整 HTTP 报文（原文只引用登录响应 JSON 结构与流程步骤）。登录响应关键字段（原文字段名）：

```json
{"code":0,"message":"ok","data":{"nick_name":"<...>","cookie_name":"_meta_key","cookie_key":"<meta-key 值>","active":false,"email":"<...>","token":"<token 值>","validity":15275,"user_id":"<...>","register_phone":"","area_code":"","inner_email":false,"subscription":false,"vipLevel":null,"vipInfos":[]}}
```

替换流程：

```text
1) GET /source/plugin/mobile/mobile.php?module=forumdisplay&submodule=checkpost
   Cookie: _meta_key=<受害者 meta-key>   → 响应取 username / member_uid / token
2) 用自己的凭证 POST /apis/apprest/v1/email_login（Content-Type: application/x-www-form-urlencoded）
3) 将响应 data.cookie_key 改为受害者 meta-key，data.token 改为步骤 1 的 token
4) App 后续请求即以受害者身份通过认证
```

## 变体与关联

- 凭据来源：forum 子域反射型 XSS 可读未设 HttpOnly 的 `meta-key`（JS 字符串闭合手法见 [[web-generic-xss-js-string-backslash-escape-escape-quote]]）。
- 同源换票：[[web-generic-oauth-initdata-mck-cookie-ticket-swap-account-takeover]]（`initData.do` 用 mck 换 ticket 的 web/FlightHub 账户接管）。
- 抓包前置：需绕过 App 的 SSL pinning，见 [[mobile-android-frida-sslcontext-repinning-custom-ca]]（Hook SSLContext/TrustManager 信任代理 CA）与 [[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]]（spawn 先注入再 %resume 绕过 ptrace 占坑反调试）。
- 同类“登录响应/客户端替换身份”卡：[[web-generic-auth-sso-ticket-raw-employee-id-swap]]、[[web-generic-oauth-implicit-flow-authenticate-email-trust]]。
- 边界：服务端若把 token 与登录会话绑定、校验 meta-key/token 所属用户一致、或 App 校验响应签名，则替换失效。

## 检测与防御

- 登录接口不要下发可长期复用、可直接当身份用的 `meta-key`/`token` 对；每个 token 服务端绑定用户与会话，并校验提交的凭据与当前登录主体一致。
- `mobile.php` 等用 cookie 换敏感字段的接口收紧权限（只返回当前会话必需字段，不下发 token；meta-key 轮换/吊销）。
- 身份 cookie 加 HttpOnly + Secure + SameSite；敏感身份不在可被 XSS 读取的子域共享。
- 检测：同一账号会话中出现 token 所属用户与登录用户不一致、`email_login` 后 token/meta-key 突变为其它用户、短时间内 meta-key 跨账号复用。
