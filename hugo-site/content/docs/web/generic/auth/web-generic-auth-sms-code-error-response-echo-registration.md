---
id: web-generic-auth-sms-code-error-response-echo-registration
title: 注册短信验证码错误响应回显：校验失败时返回真实验证码，任意手机号注册
type: scenario
domain: web
path: web/generic/auth
technique: sms-otp-error-response-echo-registration
tags:
- web
- auth
- sms
- otp
- verification-code
- response-leak
- registration
- logic-flaw
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V955
  verified_at: '2026-11-18T05:42:56+08:00'
  notes: 已对照原文梅开一度/二度及图01-04（含响应面板放大）核对：JedicGetCode[<code>,0] 与 smsCode[123456] 并列、Content-Length 149、sessionId 等与卡内PoC一致（301580/df988bfd-4691-4cdc761a90 来自旧接口重放响应，581668 来自首次测试响应）；dedup_review 成立：既有卡为登录发码响应/跳转URL回显，本卡为注册校验失败响应经SDK调试串回显，接口与危害不同，非同一条链。未实际复现。
url: /docs/web/generic/auth/web-generic-auth-sms-code-error-response-echo-registration/
draft: false
kb_aliases:
- 注册验证码回显
- 错误响应泄露验证码
- JedicGetCode 回显
- 任意用户注册
- 短信验证码泄露
---

## 一句话结论

注册流程在校验短信验证码失败时，把短信服务返回的调试串（案例为 `JedicGetCode[<正确验证码>, 0]`）连同“验证码不正确”的提示一起写进 HTTP 响应；攻击者用任意目标手机号请求验证码、故意提交错误码 `123456`，从响应里读出正确验证码后重新提交，即可完成任意手机号的账号注册，无需持有该手机号。

## 原理

- 短信验证码的认证语义是“持有目标手机号”，因此验证码只能通过短信通道下发，响应体只应返回“发送成功/失败”之类的无敏感信息。
- 案例的注册接口在验证码校验失败时返回 JSON：`{"msg":"短信验证码不正确","flag":"error","resource":"sessionId[...]","JedicGetCode[301580, 0], smsCode[123456]"}`。其中 `smsCode[123456]` 是攻击者提交的错误值，而 `JedicGetCode[301580, 0]` 是短信 SDK/服务调用返回的调试信息，`301580` 就是本次发送给目标手机号的真实验证码。
- 根因是错误处理把后端/第三方 SDK 的原始返回值透传到响应中：校验失败分支为了排障输出了“期望值/服务端结果”，使验证码这层防线等同于不存在。攻击者不需要接收短信，也不需要爆破，只要读响应即可。
- 结合注册流程即可把“任意手机号”变成“任意账号”：手机号通常也是登录账号，成功注册后可正常登录并使用该身份（具体权限取决于业务）。

## 触发条件

- 注册流程使用短信验证码，发码接口可对任意手机号发送（不要求已证明持有该号码）。
- 验证码校验失败时的响应（或错误页、调试字段、SDK 原始返回）包含真实验证码或可用于还原验证码的信息。
- 验证码在有效期内、未被绑定到严格的一次性流程；注册接口允许提交刚发码的手机号完成注册。
- 无图形验证码/风控阻断“发码—提交错误码—再提交正确码”的两步请求。

## 利用步骤

1. 打开注册页，输入目标手机号请求验证码，用代理记录发码请求与响应。
2. 填写任意错误验证码（如 `123456`）提交注册，拦截响应。
3. 在响应中查找真实验证码：案例为 `JedicGetCode[<code>, 0]`；也可留意 `code`、`debug`、`msg`、`data` 等字段或第三方 SDK 的原始错误串。
4. 用目标手机号 + 读到的正确验证码重新提交注册请求（保持同一会话/Cookie）。
5. 注册成功后用该账号登录，确认身份与业务权限；批量测试时控制频率并只在授权范围内进行。

## PoC

```http
POST /register/xxx HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded

mobile=<目标手机号>&password=<密码>&type=1&smsCode=123456
```

```json
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Content-Length: 149

{"msg":"短信验证码不正确","flag":"error","resource":"sessionId[df988bfd-4691-4cdc761a90]","JedicGetCode[301580, 0], smsCode[123456]"}
```

读出 `301580` 后，把请求中的 `smsCode` 改为该值重新提交即可注册。密码字段在案例中是加密后的串，实际按其前端加密方式生成。

## 变体与关联

- 变体：验证码出现在发码接口响应（登录类场景见 [[web-generic-auth-sms-code-echo-response-arbitrary-login]]）、错误响应、跳转 URL/前端变量、第三方 SDK 调试字段（`JedicGetCode[...]`）等不同位置。
- 变体：找回密码流程同样可能回显验证码，并与客户端流程信任叠加，见 [[web-generic-auth-password-reset-response-code-echo-userid-takeover]]。
- 关联：修复时若只替换了注册页面/接口而保留旧端点，原回显仍可打，见 [[pentest-recon-fix-bypass-legacy-multiendpoint-interface]]。
- 关联：拿到验证码后若注册接口不校验手机号与验证码归属，可进一步结合 [[web-generic-auth-sms-code-not-bound-phone-register-reset-swap]]。
- 边界：验证码只在短信通道下发、错误响应脱敏、验证码与会话/手机号绑定且一次性时，本手法不成立。

## 检测与防御

- 修复：任何响应（含错误响应、调试字段、SDK 原始返回、日志回显）都不得输出验证码；校验失败只返回统一模糊提示。
- 加固：验证码绑定手机号 + 会话，一次性、短有效期、限制错误次数；注册/发码接口加图形或行为验证码与频率限制；对第三方短信 SDK 的返回做封装脱敏。
- 检测：响应体/响应头/URL 中出现 4-6 位数字且与短信实际验证码一致；同一会话先提交错误码再立即提交正确码的注册/登录行为；同一 IP 对大量手机号发码。
