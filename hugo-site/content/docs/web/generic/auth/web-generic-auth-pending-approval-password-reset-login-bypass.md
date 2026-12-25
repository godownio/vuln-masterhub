---
id: web-generic-auth-pending-approval-password-reset-login-bypass
title: 待审批账号经密码重置设密后直接登录：密码重置与登录链路均未校验激活/审批状态，绕过注册审批
type: scenario
domain: web
path: web/generic/auth
technique: pending-approval-password-reset-login-bypass
tags:
- web
- auth
- registration
- activation-bypass
- password-reset
- logic-flaw
- access-control
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1263
  verified_at: '2026-12-14T17:47:39+08:00'
  notes: 已对照原文核对：注册待审批（无密码未激活）状态下忘记密码仍收到设置密码链接、设密后可直接登录的流程与原文一致；原文未给出具体接口参数，卡片已如实注明并仅保留流程级 PoC；无 CVE、无 affected_versions
url: /docs/web/generic/auth/web-generic-auth-pending-approval-password-reset-login-bypass/
draft: false
kb_aliases:
- 注册激活绕过
- 密码重置绕过审批
- pending 账号重置密码登录
- activation bypass via password reset
- 未激活账号登录
---

## 一句话结论

应用注册后需管理员审批、账号尚未激活且没有密码时，"忘记密码"流程仍会为该账号签发设置密码链接；攻击者注册后直接走密码重置设好密码并登录，由于重置与登录链路都不校验审批/激活状态，从而绕过注册审批获得内部门户访问权限。

## 原理

- **注册与审批状态分离**：注册接口只创建账号记录（状态为待审批/未激活），审批由管理员后续完成；账号此时无可用密码，正常登录应被拒绝。
- **重置流程不查状态**：忘记密码功能按邮箱查找账号并签发重置 token（邮件中的设置密码 URL 带 id/唯一标识 hash），不检查账号是否已激活/已审批。因此待审批账号同样能拿到"设置密码"链接。
- **设置密码后凭据生效**：通过重置链接设置密码后，账号拥有有效凭据；登录逻辑只验证邮箱+密码，不校验审批标志（或重置流程顺带把账号置为可用），于是待审批账号可以正常登录进入门户。
- **危害升级面**：绕过审批进入内部功能后，可继续测试站内越权（原文由此进入后测出大量 IDOR 等），因此该逻辑缺陷常作为后续漏洞的入口。

## 触发条件

- 注册开放，且新账号需要管理员审批/邮件激活后才能使用。
- 密码重置接口对未激活/待审批账号可用（未校验账号状态）。
- 登录接口不强制检查审批/激活状态，或重置密码后账号状态被置为可用。
- 重置 token 未与账号状态绑定（如 token 生成时不检查 status）。

## 利用步骤

1. 用任意邮箱注册账号，记录应用返回的"等待批准/待激活"提示。
2. 在未收到审批通过通知的情况下，调用忘记密码/重置密码功能，填入同一邮箱。
3. 收到设置密码的链接（说明重置流程未校验审批状态）。
4. 打开链接设置新密码。
5. 用邮箱+新密码登录；若能进入门户，即绕过注册审批。进入后继续测试站内功能（如 IDOR）扩大危害。

## PoC

无具体请求 PoC（原文未给出接口参数）；验证流程为：

```text
1) 注册 victim@example.com -> 提示 pending approval
2) POST /account/forgot-password  email=victim@example.com
3) 收到 /account/password?id=<hash>&another_unique_id=<hash> 设置密码链接
4) 设置密码后 POST /login  email=victim@example.com  password=<new>
5) 登录成功进入门户 -> 审批绕过成立
```

## 变体与关联

- 关联：同为"未验证状态登录"但机制不同（TOCTOU 竞态窗口）的案例见 [[web-generic-race-condition-register-verified-login-window]]；本卡是密码重置流程不校验账号状态导致的逻辑绕过，无需竞态。
- 关联：密码重置实现缺陷的其他形态见 [[web-generic-auth-mantisbt-cve-2017-7615-empty-confirm-hash-password-reset]]（空确认哈希）与 [[web-generic-auth-wordpress-plugin-pravel-activation-code-bruteforce]]（激活码可爆破）。
- 变体：重置 token 对禁用/未验证账号签发；重置成功后账号被自动置为 active；登录只验证密码不查 status；审批邮件与激活链接可被重放/复用。
- 边界：重置接口校验账号状态、登录强制检查 approved、或重置 token 与激活状态绑定时不可利用。

## 检测与防御

- 检测：出现"待审批/未激活"账号的成功登录事件；重置密码请求来自未激活账号；同一账号在审批前收到重置邮件。
- 防御：密码重置与登录都校验账号状态（仅已激活/已审批账号可重置与登录）；重置 token 签发时绑定并复查账号状态；审批完成前不签发任何可用凭据；对 pending 账号的登录尝试告警。
