---
id: web-generic-auth-profile-update-idor-email-change-reset-takeover
title: 资料更新接口按客户端 id 越权改他人邮箱 → 邮箱找回密码 → 账号接管
type: scenario
domain: web
path: web/generic/auth
technique: profile-update-idor-email-reset-takeover
tags:
- web
- auth
- idor
- horizontal-privilege-escalation
- account-takeover
- password-reset
- email
- business-logic
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V986
  verified_at: '2026-11-21T02:13:52+08:00'
  notes: 已对照原文及图片核对：modPersonInfo请求体id/email按body id越权改他人邮箱，改后仅邮箱找回密码触发重置邮件改道接管；与既有email-change-no-verification卡差异成立（本文为纯IDOR、攻击者自己的会话即可、无需受害者会话或CSRF），dedup_review理由成立；卡内核查无来源字段/原文链接/署名信息；原文无组件版本；未执行PoC。
url: /docs/web/generic/auth/web-generic-auth-profile-update-idor-email-change-reset-takeover/
draft: false
kb_aliases:
- 改他人邮箱越权
- modPersonInfo 越权
- 资料更新 IDOR
- 邮箱找回接管
- 个人信息接口改邮箱账号接管
---

## 一句话结论

当"修改个人信息"接口按请求体里的客户端 `id` 定位用户并允许更新邮箱、却不校验该 id 是否等于当前会话用户、也不要求旧邮箱/密码/验证码时，已登录的攻击者可用自己的会话把受害者 id 的绑定邮箱改成自己的地址，再触发"忘记密码-邮箱找回"，重置邮件发到攻击者邮箱，设置新密码后完全接管受害者账号。

## 原理

- 绑定邮箱是账号恢复渠道：忘记密码、找回账号都依赖它，修改邮箱等价于转移账号恢复控制权，应做二次验证并与当前用户绑定。
- 漏洞接口 `POST /api/bathRoom/modPersonInfo?time=...` 的请求体为 `{"id":"20627","email":"xxxx@qq.com"}`，服务端直接按 body 的 `id` 更新对应记录；同时请求头还带着攻击者自己的 `loginid`，两处身份不一致时服务端仍以 body 的 `id` 为准，且不校验归属。
- 系统里"修改密码"接口要求旧密码校验，看似安全，但"修改个人信息"这条旁路没有同等校验，安全控制只覆盖了被想到的入口，属于典型的不一致加固。
- 完整链：`modPersonInfo` 改邮箱是纯 IDOR，不需要受害者会话/交互；邮箱改为攻击者地址后，系统"忘记密码"只通过绑定邮箱找回，重置链接/验证码落入攻击者邮箱，攻击者据此设置新密码登录，账号接管闭环成立。
- 数字 id 自增且在登录响应中回显，使受害者 id 可直接枚举或由相邻账号推断。

## 触发条件

- 攻击者拥有任意可登录账号，且系统存在"修改个人信息"类接口。
- 接口从请求体/参数读取目标用户 `id` 更新邮箱，未与会话用户比对，也未要求旧邮箱确认、密码或验证码。
- 密码找回流程只信任资料中的绑定邮箱，且不区分邮箱是否经过验证。
- 目标用户 id 可获取或可枚举（自增、登录回显、列表接口泄露）。

## 利用步骤

1. 用自己的账号登录，抓取"修改个人信息"请求，确认请求体包含 `id` 与 `email`，请求头带自己的 `loginid`/token。
2. 先用自己的 id 提交修改邮箱，确认接口按 body `id` 生效且无二次验证。
3. 将 body 的 `id` 改为受害者 id、`email` 改为攻击者可控邮箱，重放；响应 code 200 即成功。
4. 以受害者账号（或登录页"忘记密码"）触发密码找回：系统把重置链接/验证码发到刚被篡改的绑定邮箱。
5. 攻击者邮箱收到重置邮件，打开链接/填入验证码设置新密码，用新密码登录受害者账号，确认接管。
6. 记录请求与响应；授权测试后恢复受害者邮箱并通知系统方，避免影响真实用户。

## PoC

```http
POST /brmclg/api/bathRoom/modPersonInfo?time=1598864035403 HTTP/1.1
Host: target.example:8082
token: <自己的有效 token>
loginid: 20627
Content-Type: application/json

{"id":"20626","email":"attacker@evil.com"}
```

```text
响应: {"message":"Ok","code":200,"data":{}}  → 受害者 20626 的绑定邮箱被改为攻击者邮箱
随后对受害者账号发起"忘记密码"，重置邮件发往 attacker@evil.com，
打开邮件设置新密码即可登录受害者账号。
```

## 变体与关联

- 变体：`id`/`userId` 可能出现在 query、JSON body、表单字段；`loginid` 请求头与 body id 不一致时以 body 为准，测试时两处都要改。
- 变体：可改字段换成手机号、备用邮箱、密保问题等恢复字段时，可接短信验证码/密保找回，形成同类接管链。
- 变体：若该接口同时能改昵称、头像等非敏感字段，先改无害字段确认越权，再改邮箱降低被审计发现概率。
- 关联：[[web-generic-auth-email-change-no-verification-password-reset-takeover]]（改自己邮箱无验证→重置接管；本文差异在于借助 IDOR 改他人邮箱，无需受害者会话/CSRF）。
- 关联：[[web-generic-auth-phone-bind-username-parameter-account-takeover]]（手机绑定接口信任 username 参数→短信找回接管，同一类"改恢复渠道→找回"链）。
- 关联：[[web-generic-auth-newbeemall-updateinfo-userid-idor]]（资料更新接口按请求体 userId 越权改他人资料）、[[web-generic-auth-authenticated-change-password-idor]]（认证后改密越权）。
- 影响边界：若修改邮箱要求旧邮箱确认/密码/验证码，或密码找回不信任未验证邮箱，则本条链不成立，只能停留在资料篡改。

## 检测与防御

- 检测：审计所有接受 `id`/`userId` 的资料更新接口，确认更新对象是否取自会话；监控同一 token 修改的 id 与会话用户不一致的请求。
- 检测：短时间"改邮箱 → 忘记密码 → 新密码登录"的连续行为；邮箱变更后立即触发找回的风险告警。
- 防御：更新对象必须从服务端会话获取，忽略客户端 id；管理员代改走独立接口 + 角色校验。
- 防御：修改绑定邮箱必须验证旧邮箱/密码/短信验证码之一，并向旧邮箱发送变更通知、提供撤回；变更后使其他会话失效。
- 防御：密码找回只向"已验证"的邮箱发送重置链接；重置令牌一次性、短时效、绑定用户与会话。
