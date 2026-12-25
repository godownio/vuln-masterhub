---
id: web-generic-auth-payment-password-setup-cookie-sid-swap
title: 支付密码设置多步流程只认第一步校验的 Cookie 身份（mssc_sid）：未设密码的 A 账户走流程，第一步把 mssc_sid 换成受害者 B 的值，第二步仍用 A 自己的会话提交即改掉 B 的支付密码
type: scenario
domain: web
path: web/generic/auth
technique: payment-password-setup-multistep-cookie-sid-identity-swap
tags:
- web
- auth
- idor
- payment-password
- multi-step
- cookie
- sid-swap
- banking
- logic-flaw
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1362
  verified_at: '2026-12-18T14:43:08+08:00'
  notes: 已对照原文全文及全部18张图片核对：图10 A/B 两账号 Cookie 中 mssc_sid 值；图11 账户安全页支付密码“设置密码”；图12 第一步请求 Cookie 中 mssc_sid 及 Referer /user/modifyUserSecurityMessage.jhtml?valtype=pp&fortype=2；图13 第二步设置支付密码页；图14 支付密码变为已设置；原文明确第二步仍为 A 的 mssc_sid 而后端按第一步校验身份设置 B 的支付密码，作者自评“鸡肋”（需拿到 B 的 mssc_sid）与卡片一致；卡片已注明第二步 body 为按页面字段重写；卡片无真实单位名/域名/作者名；原文未写受影响版本，无 CVE；dedup 首位 password-reset-step-param 卡 related 0.9149 为找回密码流程，非同场景。
url: /docs/web/generic/auth/web-generic-auth-payment-password-setup-cookie-sid-swap/
draft: false
kb_aliases:
- mssc_sid 替换
- 支付密码越权设置
- 多步流程身份以第一次校验为准
- Cookie 身份参数替换
- 鸡肋越权
- modifyUserSecurityMessage
---

## 一句话结论

设置支付密码是多步流程：第一步“验证身份”按 Cookie 中的 `mssc_sid` 识别当前用户，第二步“设置支付密码”提交时却沿用第一步校验出的身份，不再校验该身份与当前会话是否一致。攻击者用一个未设支付密码的账户 A（无需校验原支付密码）发起流程，在第一步请求里把 `mssc_sid` 换成受害者 B 的值 → 服务端把流程身份识别为 B；第二步仍用 A 自己的 Cookie 提交新支付密码，服务端即按第一步身份把 B 的支付密码改掉。

## 原理

- 多步流程通常靠第一步的校验结果贯穿后续步骤；此处服务端“以第一次校验的用户参数为准”，后续步骤不再重新校验，也没有校验该身份标识是否属于当前登录会话的账户。
- `mssc_sid` 是放在 Cookie 里的用户会话/身份标识，第一步“验证身份”请求（`/user/modifyUserSecurityMessage.jhtml?valtype=pp&fortype=2`）用它识别当前用户。拦截并把该 Cookie 值换成受害者的值，第一步就会通过并识别为受害者。
- 用未设置支付密码的账户 A 的原因：未设支付密码的账户在设置密码时不需要校验原交易密码，可直接进入第二步设置；已设支付密码的账户会被要求验证原密码。
- 第二步提交（输入支付密码/再次输入支付密码）时请求携带的 `mssc_sid` 仍是 A 自己会话的值，但后端按第一步校验出的身份（B）写入新支付密码，B 的支付密码因此被设置/修改。
- 作者自评“鸡肋”：不能任意重置任一用户的支付密码（需要拿到对方的 `mssc_sid` 值，如在双账号测试环境或会话泄露场景），但问题点明确——“未校验用户身份唯一标识是否为当前登录账户所属；用户操作以第一次校验的用户参数为准，未多次校验”。

## 触发条件

- 支付密码/安全设置类多步流程，第一步用客户端 Cookie/参数中的身份标识（如 `mssc_sid`）识别用户。
- 第一步校验通过后，后续步骤不再校验身份、不绑定服务端会话状态。
- 存在未设支付密码的账户可跳过旧密码验证。
- 攻击者能替换请求中该身份参数的值（需已知受害者 sid 值，或能用两个可控账号复现逻辑）。

## 利用步骤

1. 准备 A、B 两个测试账号（A 未设置支付密码，B 已设或未设均可为目标），同时登录并抓包，从 Cookie 中取各自的 `mssc_sid` 值。
2. A 进入“账户安全 > 支付密码 > 设置密码”，抓第一步“验证身份”请求，确认其通过 `mssc_sid` 识别身份。
3. 拦截第一步请求，把 Cookie 里的 `mssc_sid` 替换为 B 的值并放行：第一步校验通过，服务端流程身份识别为 B，进入“第二步 设置支付密码”。
4. 在第二步输入新支付密码并提交——此步 Cookie 仍为 A 自己的 `mssc_sid`，无需再改；后端按第一步校验出的 B 身份保存新支付密码。
5. 登录 B 查看“账户安全”页，支付密码由未设置变为已设置/已修改，验证越权成立。

## PoC

```http
### 第一步 验证身份（把 Cookie 的 mssc_sid 换成 B 的值）
POST /user/modifyUserSecurityMessage.jhtml?valtype=pp&fortype=2 HTTP/1.1
Host: <target>
Cookie: Hm_lvt_...=...; mssc_sid=<B_mssc_sid>; token=...; JSESSIONID=<A_session>; username=<A>; userId=<A_uid>; ...

### 第二步 设置支付密码（Cookie 仍为 A 自己的 mssc_sid）
POST /user/modifyUserSecurityMessage.jhtml?valtype=pp&fortype=2 HTTP/1.1
Host: <target>
Cookie: ...; mssc_sid=<A_mssc_sid>; ...;

输入支付密码=<new_pay_pwd>&再次输入支付密码=<new_pay_pwd>
```

说明：第二步完整请求字段原文截图未展示，上述 body 为按页面字段重写；第一步请求 URL 与 `mssc_sid` Cookie 来自原文截图。

## 变体与关联

- 同族“流程中身份校验不绑定”：[[web-generic-auth-password-change-frontend-old-password]]（旧密码校验只在前端）、[[web-generic-auth-authenticated-change-password-idor]]（username 可控改他人密码）、[[web-generic-auth-password-reset-response-tamper-sid-reuse]]（sid 复用重置密码）、[[web-generic-auth-phone-rebind-response-tamper-step-skip]]（多步换绑无状态绑定）。
- 推广测试法：多步流程里找出现在 Cookie/参数中的 sid/uid/账号标识，第一步换身份、后续步骤保持自己的会话提交；或第一步用自己、后续步骤换别人的标识。
- 边界：若服务端每步都从会话取用户并重新校验，或 sid 与服务端会话强绑定，则替换无效。

## 检测与防御

- 敏感多步操作以服务端会话绑定状态机，每一步都校验目标身份==当前会话用户；身份只取自服务端会话，不把客户端 Cookie 参数当作身份真值。
- 设置/修改支付密码要求原支付密码或二次验证（短信/OTP）。
- 检测：同一会话在流程中第一步与第二步的 `mssc_sid` 不一致；第一步身份参数与 JSESSIONID 会话用户不一致时告警并阻断；支付密码变更后通知用户。
