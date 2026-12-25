---
id: web-generic-auth-password-reset-sms-phone-swap-account-takeover
title: 忘记密码发码请求 phone 参数篡改：验证码改发攻击者手机后重置受害者账户密码
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-sms-recipient-phone-tamper
tags:
- web
- auth
- password-reset
- sms
- verification-code
- logic-flaw
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V887
  verified_at: '2026-11-17T03:22:14+08:00'
  notes: 已对照原文与全部11张图核对：图05 send/verifyCode 请求体含 phone=188*****519、codeType=forgot、registerPhoneToken UUID；图07 将 phone 改为攻击者 173*****676；图08 响应 status:ok/验证码已发送/resultString 回显攻击者号；图09 攻击者手机收到验证码 817597；图10 目标号 188*****519+该码+新密码重置；图11 新密码登录 test2 且安全手机为 188*****9519。原理（发码接收人与重置目标解绑、验证码未绑定接收号码）与原文一致。dedup_review 复核成立：与 web-generic-auth-password-reset-unbound-phone-any-phone（要求目标未绑定手机、自填任意号码）及 web-generic-auth-sms-login-code-not-bound-phone-parameter-tamper（登录验码阶段替换）触发条件与请求结构不同，非同链。未验证点：registerPhoneToken 的服务端语义按请求体字段名与流程推断，原文未展示重置接口原始报文（图10 仅页面）。
url: /docs/web/generic/auth/web-generic-auth-password-reset-sms-phone-swap-account-takeover/
draft: false
kb_aliases:
- 忘记密码手机号篡改
- 验证码改发自己手机
- 发码手机号替换
- 短信接收人与重置账号解绑
- 任意用户密码重置
---

## 一句话结论

忘记密码流程把「验证码发到哪个手机」和「要重置哪个账号」拆成两个独立参数：发码请求里的 `phone` 只决定短信接收人，而重置目标由同一请求里的 `registerPhoneToken`（或前一步提交的账号/手机）决定；攻击者把 `phone` 改成自己的号码，就能让本属于受害者账号重置流程的验证码发到自己手机上，再用该验证码把受害者密码重置并登录其账户。

## 原理

- 验证码的认证语义是「持有某个手机号」，因此服务端必须把验证码与「发码时的手机号 + 会话/重置流程」一起校验。本例中重置流程在进入忘记密码页时就确定了目标账号（前端显示掩码手机号 188*****519，请求体里带 `registerPhoneToken`），但发码接口仍信任客户端再次提交的 `phone` 字段作为短信接收号码。
- 服务端把 `phone` 仅当作短信通道：按它发短信、按它返回 `resultString`，却没有校验它与 `registerPhoneToken` 对应的目标账号绑定手机一致。同时校验验证码时也没有绑定接收号码，导致「码发给了攻击者手机，重置请求仍按受害者账号继续」。
- 这类缺陷常见于前后端分离的 JSON 接口：前端把多个字段一起回传（如 `phone`、`codeType`、`registerPhoneToken`），后端只对其中一部分做归属校验。攻击者不需要猜验证码、不需要爆破，只要能收到自己手机上的短信即可。
- 与「目标账号未绑定手机时允许任意号码找回」不同：本例目标账号有绑定手机（188*****519），正常流程确实把码发到目标手机；漏洞在于发码请求的手机号字段可被替换而校验逻辑仍认原来的重置对象，因此对已绑定手机的正常账号同样成立。
- 与「短信登录验证码未绑定手机号」同源（验证码未与号码/会话强绑定），但利用点相反：本卡是在发码阶段替换接收号码，登录类场景是在验码阶段替换账号手机号。

## 触发条件

- 存在忘记密码/找回密码功能，分「发送验证码」和「提交新密码」两步。
- 发码请求中同时包含「接收短信的手机号」和「标识重置目标账号的字段/令牌」，且手机号字段可被客户端修改后仍然按原目标账号继续流程。
- 服务端不校验发码手机号是否等于目标账号的绑定手机，验证码也不与接收号码绑定。
- 攻击者知道受害者的手机号（登录页、个人信息、公开名单等），且能收到自己手机的短信。
- 无图形验证码/风控阻断发码请求的篡改重放。

## 利用步骤

1. 在忘记密码页输入受害者手机号，触发发送验证码；用 Burp 拦截 `send/verifyCode` 请求，记录请求体中的 `phone` 与 `registerPhoneToken`/账号标识字段。
2. 把请求体里的 `phone` 改为攻击者自己的手机号，其余字段（`codeType=forgot`、`registerPhoneToken` 等）保持不变，放行请求。
3. 观察响应：返回「验证码已发送」，且 `resultString` 等字段回显的是攻击者手机号（说明短信确实发往攻击者号码），但重置流程状态仍属于受害者账号。
4. 攻击者手机收到验证码（如 6 位数字短信）。
5. 回到忘记密码页（页面仍显示受害者手机号 188*****519），填入攻击者收到的新密码与验证码，提交重置。
6. 用新密码登录，确认进入受害者账号（本例登录后账号管理页显示受害者安全手机 188*****519），完成接管。

## PoC

```http
# 1) 篡改接收手机号：目标是受害者账号的重置流程，短信却发到攻击者手机
POST /<app>/public/send/verifyCode HTTP/1.1
Host: target.edu.cn
Content-Type: application/json
X-Requested-With: XMLHttpRequest
Cookie: <匿名或普通会话>

{"phone":"<攻击者手机号>","codeType":"forgot","registerPhoneToken":"<受害者重置流程 token>"}

HTTP/1.1 200 OK
{"status":"ok","message":"验证码已发送","data":null,"resultInt":null,"resultString":"173*****676","userRole":null,"ok":true}

# 2) 攻击者手机收到验证码后，用受害者手机号 + 该验证码提交新密码
POST /<app>/public/<重置密码接口> HTTP/1.1
Host: target.edu.cn
Content-Type: application/json

{"phone":"188*****519","code":"<攻击者收到的验证码>","password":"<新密码>"}
```

## 变体与关联

- 变体：发码与验码使用不同字段名（发码取 `phone`、重置取 `mobile`/`tel`），或 JSON 重复键/数组形式，可在两个阶段分别控制接收号码与目标账号。
- 变体：`registerPhoneToken` 为空或可伪造时，可跳过「先输入目标手机号」一步，直接对任意账号发起重置。
- 变体：同一篡改点也可用于短信轰炸（把接收号码换成任意号码反复请求）或把验证码打到受害者手机上完成社工诱导。
- 关联：[[web-generic-auth-sms-login-code-not-bound-phone-parameter-tamper]]——同为验证码未绑定手机号的参数篡改，但该卡利用点在登录验码阶段，本卡在忘记密码发码阶段。
- 关联：[[web-generic-auth-password-reset-unbound-phone-any-phone]]——该卡要求目标账号未绑定手机，本卡对已绑定手机账号成立。
- 关联：[[web-generic-auth-phone-bind-username-parameter-account-takeover]]——先改绑手机再走忘记密码的重置接管链。
- 关联：[[web-generic-auth-sms-code-multi-number-shared-arbitrary-login]]——多号码同码变体，验证码可被多个号码同时收到。
- 限制：发码接口若校验 `phone` 与 `registerPhoneToken` 的绑定关系，或验证码按「接收号码+会话」校验，本链失效。

## 检测与防御

- 防御：发码接口的接收手机号必须从服务端重置流程状态中读取，忽略客户端提交的 `phone`；若必须提交，则校验其与目标账号绑定手机一致。
- 防御：验证码按「接收手机号 + 账号 + 会话」三元组生成、存储和校验，一次性使用、短有效期，并校验验证码实际发送号码与重置账号绑定号码一致。
- 防御：对同一账号/手机号的发码频率、IP 与设备维度做限流风控；敏感流程加入图形验证码或二次身份核验。
- 检测：发码请求中的 `phone` 与 `registerPhoneToken` 对应用户的绑定手机不一致；同一会话在短时间内为多个不同手机号请求验证码；同一验证码在重置接口被用于不同账号。
- 检测：同一 IP 先请求发码后立即提交重置并登录成功，且登录账号与发码请求的初始手机号不一致。
