---
id: web-generic-auth-mfa-second-factor-unbound-identity-swap
title: MFA 第二步因素验证与账号身份未绑定（账号混合）：用自己账号通过 MFA 后在最终提交替换身份（用户名密码或签名 hidUserId）→ 以受害者/管理员登录
type: scenario
domain: web
path: web/generic/auth
technique: mfa-second-factor-unbound-identity-swap
tags:
- web
- auth
- mfa
- 2fa
- bypass
- account-takeover
- idor
- okta
- symantec-vip
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:38:05+08:00'
  notes: 已对照原文与图01-08/09-15核对：应用一（Okta）首次 authenticateOktaUser 返回 stateToken/oktaUserID/factorID→短信码→第二次 oktaToken 再交 username/password 得 JWT，替换 oktaToken 凭据为 mAAK 后登录成功；应用二（VIP）logon.aspx 返回防篡改 hidUserId/hidMfaId，第二步替换 hidUserId(Mjc3Mg== 2772→Mjc3OA== 2778) 以管理员登录；均与原文/截图一致（已修正原卡两接口写反的问题）；原文无受影响版本；未实测。
url: /docs/web/generic/auth/web-generic-auth-mfa-second-factor-unbound-identity-swap/
draft: false
kb_aliases:
- MFA 账号混合
- MFA 第二步身份替换
- 第二因素与第一因素解耦
- MFA 验证与认证分离
- 自己 MFA + 他人凭据
- hidUserId 替换管理员
- stateToken factorId 混用
---

## 一句话结论

当 MFA 被实现为“两个独立步骤”——第二步只验证第二因素（短信码/安全码），最终提交的身份（用户名/密码或签名 hidUserId）却由客户端再次携带且不与已完成的 MFA 状态绑定——攻击者就能先用自己账号通过 MFA，再把请求里的身份换成受害者：集成 Okta 的应用把 stateToken/factorId 对应的第二次用户名/密码提交替换成受害者的凭据（配合无服务端锁定的密码爆破）即可拿到受害者的 JWT；集成 Symantec VIP 的应用把安全码校验请求里的 hidUserId 换成管理员的值即可直接以管理员登录。

## 原理

- **通用根因（原文）**：很多应用系统中，第二个因素的验证与第一个因素无关，导致可以把账号 A（已通过的第二因素）与账号 B 的身份混合——分别造成“绕过第二个因素”和“权限提升”。
- **应用一（Okta 集成）**：
  - 正常流程：`POST /api/auth/v1.0.0/auth/authenticateOktaUser`（JSON：username/password）→ 响应返回 `stateToken`、`status: MFA_REQUIRED`、`oktaUserID`、`factorID`（`sms…`）、`factorType: sms` 等第二步必要数据 → 前端自动发起 SMS → 用户输入短信码验证 → 再发起 `POST /api/auth/v1.0.0/auth/oktaToken`（再次提交 username/password）→ 服务器返回 JWT。
  - 漏洞组合：① 该应用的账户锁定只是前端 JavaScript 提示，后端没有锁定逻辑（刷新页面警告消失），可对他人密码不限次尝试；② MFA 验证结果（自己账号的 stateToken/factorId 与短信码）不绑定最终提交的 username/password——攻击者在自己账号通过 SMS MFA 后，拦截第二次用户名/密码请求（`oktaToken`），把 username/password 换成爆破得到的受害者凭据，服务器返回受害者身份的 JWT。
  - 原文指出：无法在 `.okta.com` 域复现，Okta 本身没问题，是其测试的特定应用集成 Okta 的实现有问题。
- **应用二（Symantec VIP 集成）**：
  - 正常流程：`POST /logon.aspx`（txtUserName/txtUserPass）→ 返回 `hidUserId` 与 `hidMfaId`——防篡改查询字符串，形如 `Mjc3OA==-5CBeGaUhkiA=`（`-` 左侧 base64 解码为数字 `2778`，右侧是签名；修改后重新编码签名就不对、会报错）；hidUserId 只是数字 id，hidMfaId 只是用户名，两者都做了防篡改编码 → 进入 Security Code 页面，提交安全码 + hidUserId + hidMfaId → 通过即登录。
  - 漏洞组合：① 有效用户名 + 错误密码登录两次可拿到任意用户（含管理员）的 hidUserId（见关联卡）；② 第二步只校验安全码，hidUserId 由客户端提交且不与安全码的主人绑定——用普通账号 `pentest_jake` 正常登录并提交自己的 VIP 安全码，拦截请求把 `hidUserId`（原 `Mjc3Mg==-b8yUddqrN+Y=`，解码 2772）换成管理员的 `Mjc3OA==-5CBeGaUhkiA=`（解码 2778），服务器即放行并以管理员身份登录（User: herman admin pentest）。
- **共同点**：第二因素验证通过后，服务端没有把“已认证用户”固定进可信服务端状态，或者最终提交时接受了客户端传来的身份字段；防篡改签名只保证“值合法”，不保证“身份与本次 MFA 的主人一致”。

## 触发条件

- 登录流程把用户名/密码（第一步）与第二因素（第二步）分开处理，第二步或最终提交中的身份字段（username/password、hidUserId 等）可由客户端修改；
- 服务端未把第二因素验证结果与最终登录的账号绑定（或不在服务端会话里固定待登录身份）；
- 应用一：无服务端账户锁定策略（可爆破目标密码）；
- 应用二：能拿到目标 hidUserId（泄露或可预测），且安全码校验步骤不校验 hidUserId 与安全码所属账号一致；
- 攻击者拥有一个能通过 MFA 的合法账号（应用一可自行注册）。

## 利用步骤

应用一（Okta 集成）：
1. 用自己的账号登录（`authenticateOktaUser`），拿到 stateToken/factorId，输入自己收到的短信码完成 MFA。
2. 拦截随后的 `POST /api/auth/v1.0.0/auth/oktaToken`（第二次 username/password 提交）请求。
3. 通过无锁定的登录接口爆破得到目标用户密码，把该请求的 username/password 替换为目标凭据。
4. 服务器返回 JWT → 以目标用户身份访问应用（图中登录后显示 User: mAAK）。

应用二（Symantec VIP 集成）：
1. 用有效用户名 + 错误密码登录两次，取得管理员（或其它目标）的 hidUserId（如 `Mjc3OA==-5CBeGaUhkiA=`）。
2. 用自己普通账号登录并进入 Security Code 页面，提交自己的安全码。
3. 拦截安全码提交请求，把自己的 hidUserId 替换为目标的 hidUserId（安全码仍用自己的）。
4. 服务器放行 → 以管理员身份登录（图中登录后显示 User: herman admin pentest）。

## PoC

```http
# 应用一：自己账号通过 MFA 后的第二次凭据提交（替换为受害者）
POST /api/auth/v1.0.0/auth/oktaToken HTTP/1.1
Content-Type: application/json

{"username":"<victim>","password":"<victim_password>"}
# 第一步 /api/auth/v1.0.0/auth/authenticateOktaUser 的响应提供 stateToken/oktaUserID/factorID 完成 MFA
# 替换后响应返回 JWT（受害者身份）

# 应用二：安全码校验请求替换 hidUserId（用自己的安全码 + 管理员的 hidUserId）
POST /logon.aspx HTTP/1.1
Content-Type: application/x-www-form-urlencoded

__VIEWSTATE=...&txtUserName=pentest_jake&txtUserPass=<own>&btnSubmitCredentials=Next
&hidUserId=Mjc3OA==-5CBeGaUhkiA=      # 管理员 id 2778 的防篡改值（原值 Mjc3Mg==-b8yUddqrN+Y=，2772）
&hidMfaIdentity=...&<security_code>=...
```

## 变体与关联

- [[web-generic-auth-login-retry-tamperproof-userid-leak]]：应用二的前置漏洞——有效用户名 + 错误密码重试可拿到任意用户的 hidUserId。
- [[web-generic-auth-2fa-user-parameter-tampering-code-bruteforce]]：2FA 验证接口直接接受客户端 username 参数篡改 + 验证码爆破；本卡是“先用自己的因素通过验证、再换身份字段”的思路，不依赖验证码爆破。
- [[web-generic-auth-payment-password-setup-cookie-sid-swap]]：同类的多步流程身份混淆（步骤间的身份来源不一致）。
- 变体：hidUserId 这类“防篡改签名标识”只保证不被篡改，不保证与提交者绑定——签名值本身合法即可被重放/换人。

## 检测与防御

- 服务端把 MFA 验证通过的结果绑定到服务端会话/待登录用户；最终提交只接受服务端会话中的身份，不接受客户端传来的用户名或 userId 重新指定身份；
- 第二步校验（安全码/短信码）必须校验该码所属账号与请求中目标身份一致；
- 服务端实施账户锁定/速率限制（不能只在 JS 前端做）；
- 审计检测：同一 MFA 流程之后身份字段发生变化；登录成功身份与 MFA 验证账号不一致的日志。
