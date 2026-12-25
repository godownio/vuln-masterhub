---
id: web-generic-auth-login-resultcode-response-tamper-imei-binding
title: App 登录流程绑定 IMEI 步骤只信响应码：把短信验证码校验的 resultCode 1001 改为 1000 跳过验证进入下一环节
type: scenario
domain: web
path: web/generic/auth
technique: mobile-login-imei-binding-resultcode-response-tamper
tags:
- auth
- auth-bypass
- client-side-trust
- response-tampering
- sms
- imei
- mobile-app
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V985
  verified_at: '2026-11-21T01:04:47+08:00'
  notes: 已对照原文核对：原文明确随便输入验证码后替换返回包把resultCode从1001改为1000即可跳过绑定IMEI进入人脸认证；截图25为绑定IMEI页，截图27 decodeData回显resultCode已为1000而resultMsg仍为短信验证码不正确，与卡片PoC一致；截图24显示前置登录返回2701且staffInfo含真实身份字段。与既有SPA登录resultCode改0进后台卡、找回密码短信篡改卡相比阶段/字段/后续依赖不同，判独立场景保留；文章未给App版本，affected_versions保持为空；未在真实目标复测。
url: /docs/web/generic/auth/web-generic-auth-login-resultcode-response-tamper-imei-binding/
draft: false
kb_aliases:
- 绑定IMEI绕过
- resultCode 1001 改 1000
- 短信验证码响应篡改
- App 登录流程逻辑绕过
- 客户端信任 resultCode
---

## 一句话结论

App 登录在“账号密码/注入登录”成功后进入“绑定 IMEI”页面，客户端仅依据短信验证码校验响应中的 `resultCode` 判断是否通过；攻击者随便输入一个验证码触发失败响应，用 Burp 把 `resultCode` 从 `1001` 改为 `1000` 再放行，客户端即认为绑定完成并进入人脸认证等后续环节，短信验证与设备绑定步骤被整体跳过。

## 原理

- **验证状态没在服务端强制**：正常设计应由服务端在短信校验通过后签发一次性凭证（或写入会话状态），后续绑定/登录接口再校验该状态；该 App 把“是否通过”简化为前端根据校验接口响应码跳转，客户端信任即成为唯一门槛。
- **失败响应可被中间人改写**：验证码错误时服务端返回 `{"resultCode":1001,"resultMsg":"短信验证码不正确...","resultData":{}}` 一类响应；Burp 拦截响应后仅把 `resultCode` 改成成功码 `1000`（`resultMsg` 不变也可），客户端逻辑走成功分支，页面切换到下一步。
- **为什么不是单纯客户端自娱**：文章在该流程之后继续走到人脸认证并最终成功登录 App，说明后续绑定/登录接口没有独立校验“短信验证码已通过”的服务端凭证，或该凭证就是客户端当前流程状态——篡改响应足以让整条服务端流程放行。
- **在整条链中的位置**：该步骤发生在前置登录（本文为 SQL 注入伪造账号登录）返回 `resultCode 2701`“用户手机 imei 未绑定”之后；它本身绕过的是设备绑定/短信验证，不替代账号认证，因此需要与前一步认证缺陷或已掌握账号组合使用。

## 触发条件

- 登录/绑定流程为多步，短信验证码校验接口返回 JSON，并含 `resultCode`（或 `code`/`success`/`statusCode`）等业务码。
- 客户端仅依据该字段决定跳转下一步，不校验服务端签发的绑定凭证/会话状态。
- 后续人脸认证或最终登录接口不要求服务端保存的“短信已验证”状态（或状态可由客户端流程伪造）。
- 攻击者能对 App 流量做中间人（Burp/代理，需处理证书绑定），且处于授权测试范围。

## 利用步骤

1. 完成前置账号认证（如本文的 UNION 注入登录），服务端返回“登录成功但 IMEI 未绑定”，App 进入绑定 IMEI 页面。
2. 输入任意短信验证码（无需真实收到），抓取校验请求与响应。
3. 在 Burp 中拦截响应，把 `resultCode` 由失败码 `1001` 改为成功码 `1000`，其余字段可保持不变，Forward 放行。
4. 客户端进入下一步（本文为人脸认证）；若后续接口返回“未绑定/未验证”，说明服务端有独立校验，此绕过不成立。
5. 走完后续认证后确认是否能登录业务系统；保留请求/响应与页面跳转截图作为证据。
6. 授权测试后清理测试数据。

## PoC

原始失败响应（示意，字段按原文响应结构）：

```json
{"resultCode":1001,"resultMsg":"短信验证码不正确，请重新发送短信","resultData":{}}
```

Burp 篡改后：

```json
{"resultCode":1000,"resultMsg":"短信验证码不正确，请重新发送短信","resultData":{}}
```

说明：原文明确“随便输入验证码，替换返回包，把 resultCode 从 1001 改为 1000 就行”；截图中放行后的响应体即 `resultCode` 为 `1000`、`resultMsg` 仍为验证码错误文案。未在真实目标执行。

## 变体与关联

- **字段变体**：按目标实际响应改 `resultCode`/`code`/`success`/`statusCode`；改 HTTP 状态码 400→200；若客户端还校验 `resultMsg` 或 `resultData` 结构，需同步改成成功形态。
- **阶段变体**：同一手法可用于登录响应、找回密码、模块授权等所有“前端看响应码跳转”的步骤；关联 `[[web-generic-auth-login-resultcode-response-tamper-bypass]]`（登录响应进入后台）、`[[web-generic-auth-password-reset-response-tampering-sms-bypass]]`（找回密码短信步骤）、`[[web-generic-auth-module-permission-code-response-tamper]]`（模块授权码）；本卡特有的是移动 App 登录后的 IMEI 绑定/短信校验环节，字段为 `resultCode 1001→1000`。
- **客户端变体**：若校验在 APK 本地完成，可直接改 smali 分支（如支付结果码卡的做法），关联 `[[mobile-android-payment-result-code-client-check-bypass]]`。
- **关联卡**：前置认证见 `[[web-generic-sqli-oracle-union-login-forge-row-type-mapped-password-probe]]`；下一步活体绕过见 `[[web-generic-auth-face-liveness-drop-request-empty-payload]]`。

## 检测与防御

- **修复**：短信校验通过后由服务端签发一次性、短时效、与账号/设备绑定的凭证；绑定与后续登录接口必须校验该凭证，不得由前端响应码决定流程。
- **服务端化状态**：所有多步认证的状态保存在服务端会话/数据库，步骤间用不可伪造 token 串联；客户端仅展示。
- **检测**：响应体被客户端修改的迹象（网关日志与后端响应不一致、`resultCode` 成功但 `resultMsg` 仍为错误文案的可疑组合）；同一账号在短时间内从“验证码错误”直接进入后续认证步骤；绑定 IMEI 成功但无对应验证码校验成功记录。
- **加固**：对验证码校验做失败次数限制与风控；绑定接口校验 IMEI 与账号关系时要求服务端验证凭证；日志审计“绑定成功但无短信校验成功”的组合事件。
