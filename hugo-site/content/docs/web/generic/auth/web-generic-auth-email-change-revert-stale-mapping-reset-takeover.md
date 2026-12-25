---
id: web-generic-auth-email-change-revert-stale-mapping-reset-takeover
title: 邮箱改回原值后历史映射未清除：用曾经绑定过的邮箱走密码重置即可永久接管账号
type: scenario
domain: web
path: web/generic/auth
technique: email-change-revert-stale-mapping-password-reset-takeover
tags:
- web
- auth
- account-takeover
- password-reset
- business-logic
- email
- access-control
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1344
  verified_at: '2026-12-17T04:34:24+08:00'
  notes: 已对照原文全文与11张截图核对：事例1 改邮箱无需密码/验证码确认（应提示密码但从未提示、也未发验证邮件/令牌）、改为攻击者邮箱再改回原邮箱后旧邮箱↔user id 映射未删除、用历史邮箱走密码重置仍收到有效链接并可用其+新密码登录且资料页显示受害者原邮箱、同一 user id 可映射多个邮箱（原文验证过三个）均与原文一致；原文未给原始 HTTP 报文，卡内 PoC 已注明为按流程还原的占位请求；未复跑。
url: /docs/web/generic/auth/web-generic-auth-email-change-revert-stale-mapping-reset-takeover/
draft: false
kb_aliases:
- 邮箱改回原值仍可重置密码
- 历史邮箱映射残留
- 一个用户 ID 映射多个邮箱
- 修改邮箱无需密码确认
- 密码重置接受历史绑定邮箱
- 永久账户接管
---

## 一句话结论

资料页的修改邮箱功能不要求密码或验证码确认，且后端在邮箱变更时**不删除旧邮箱与用户 ID 的映射**（一个 user id 可映射多个历史邮箱）：攻击者只需短暂接触已登录会话，把邮箱改成自己的、保存后再改回受害者原邮箱；之后在密码重置页输入攻击者邮箱仍会收到有效重置链接并重置该账号密码，受害者的资料邮箱看起来毫无变化，即使受害者再重置密码也无法清除这条残留映射，形成永久账户接管。

## 原理

- **账号恢复凭据是邮箱映射而非当前资料字段**：密码重置通常按“提交的邮箱 → 查找对应用户”发链接。若用户表/关联表把每次保存过的邮箱都持久映射到 user id，且改回原邮箱时不做删除，就会留下多条 email → user id 记录。
- **三处业务逻辑缺陷叠加**：
  1. 修改邮箱不需要二次验证（密码、旧邮箱确认、验证码都没有），拿到会话即可改；
  2. 邮箱变更时只覆盖/追加映射，不清理旧映射（“一个用户 ID 被映射到两个甚至多个邮箱”）；
  3. 密码重置接受任何历史上保存过的邮箱，不要求它等于用户当前已验证的资料邮箱。
- **为什么改回原邮箱能“隐身”**：资料页里受害者的 Email 字段最终显示的是原邮箱，受害者看不出被改过；但数据库中攻击者邮箱 → 受害者 user id 的映射仍然存在，密码重置时按该映射找到受害者账号并把链接发到攻击者邮箱。
- **为什么是永久接管**：受害者重置自己的密码不会影响这条映射；攻击者随时可再用自己的邮箱走一次找回密码改掉受害者密码。原文实测同一账号可被多个（验证过三个）邮箱同时登录，且每个曾保存过邮箱的人都能登录。
- **利用前提**：攻击者要先拿到一次已登录会话（原文为临时物理接触别人的已登录浏览器，也可等价为会话劫持/共享终端/XSS 窃取 Cookie），并完成“改为自己邮箱 → 保存 → 改回原邮箱 → 保存”两次提交。

## 触发条件

- 系统允许登录用户在资料/设置页修改邮箱，且提交时不要求密码、旧邮箱确认或验证码；
- 邮箱修改接口直接把新邮箱写入/追加到与 user id 的映射，改回时不删除旧记录；
- 密码重置流程按提交的邮箱查映射并发送重置链接（不校验该邮箱是否仍为当前资料邮箱或是否已验证）；
- 攻击者能获取受害者的已登录会话一次（物理接触未退出的浏览器、会话劫持、共享电脑等）。

## 利用步骤

1. 在受害者已登录的会话中打开资料编辑页，记录当前邮箱（受害者原邮箱）备用。
2. 将邮箱改为攻击者可控邮箱 A 并保存；若接口无密码/验证码校验则保存成功（原文观察不到任何验证邮件或令牌）。
3. 立即把邮箱改回受害者原邮箱并保存，使资料页恢复原样、受害者不易察觉。
4. 在登录页点“忘记密码”，输入攻击者邮箱 A 请求重置；即使 A 已不在资料资料中、甚至未注册，攻击者邮箱仍会收到有效重置链接。
5. 打开重置链接设置新密码；用“邮箱 A + 新密码”登录，登录后资料页显示的是受害者原邮箱——确认 A 已映射到受害者 user id。
6. 若 A 登录成功，可随时重复第 4-5 步重新改密；受害者自行重置密码无法恢复，需管理员清理映射。
7. 授权测试完成后立即删除遗留映射并在报告中说明清理方式。

## PoC

原文未给出原始 HTTP 报文，以下为按文中流程还原的请求序列（路径为占位符）：

```http
### 1) 把受害者邮箱改成攻击者邮箱（无密码/验证码字段）
POST /profile/email HTTP/1.1
Host: target.example
Cookie: SESSION=<victim-session>
Content-Type: application/x-www-form-urlencoded

email=attacker%40evil.example
```

```http
### 2) 改回受害者原邮箱（旧映射未被删除）
POST /profile/email HTTP/1.1
Host: target.example
Cookie: SESSION=<victim-session>
Content-Type: application/x-www-form-urlencoded

email=victim%40corp.example
```

```http
### 3) 用已不在资料中的攻击者邮箱请求密码重置
POST /password_reset/request HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded

email=attacker%40evil.example
# → 攻击者邮箱收到有效重置链接；提交新密码后可用 attacker@evil.example 登录受害者账号
```

```text
判定要点：
- 改邮箱请求只有 email 一个业务字段，没有 password / old_email / otp；
- 改回原邮箱后，用攻击者邮箱仍能收到重置链接（响应不回显账号是否存在，需查收邮箱）；
- 用攻击者邮箱 + 新密码登录成功，且资料页 Email 显示受害者原邮箱。
```

## 变体与关联

- 关联：[[web-generic-auth-email-change-no-verification-password-reset-takeover]]（改邮箱无二次验证后**不还原**，重置邮件直接改道到攻击者邮箱；本卡的关键差异是邮箱被改回原值、漏洞在于旧邮箱映射残留，受害者界面无异常）。
- 关联：[[web-generic-auth-profile-update-idor-email-change-reset-takeover]]（用 IDOR 改他人邮箱后走重置；本卡不需要 IDOR，需要一次受害者会话且依赖历史映射残留）。
- 关联：[[web-generic-auth-password-reset-username-tampering]]（重置流程信任客户端标识的另一类实现）。
- 变体：改绑手机号/备用邮箱后同样可能保留“历史手机号 → 用户”映射，短信重置可复用；修复后应检查所有历史绑定渠道是否存在残留映射。
- 变体：邮箱规范化不一致（大小写、前后空格、别名 +tag）可能让同一邮箱出现多条映射，扩大残留面。
- 边界：若改邮箱需要密码/验证码且变更时删除旧映射、重置只接受当前已验证邮箱并在变更后使旧重置链接失效，则该链不成立。

## 检测与防御

- 防御：修改邮箱/手机号属敏感操作，必须要求密码或旧邮箱/短信验证码二次确认，并向旧邮箱发送变更通知。
- 防御：邮箱与账号应是“当前唯一绑定”关系（或将历史邮箱单独存档且不参与找回）；换绑时原子地删除旧映射，禁止一个 user id 同时存在多条可用邮箱映射。
- 防御：密码重置只信任“当前已验证”的邮箱；任何邮箱/手机号变更后，使此前签发的所有重置链接与会话失效。
- 检测：同一账号短时间内连续两次修改邮箱（A→B→A）且两次之间无验证邮件；同一 user id 在数据库中关联多条 email；非当前资料邮箱触发的密码重置成功记录。
- 检测：用回归用例模拟“改为攻击者邮箱→改回原邮箱→用攻击者邮箱找回密码”，确认重置被拒绝；对密码重置日志按“目标邮箱 != 当前资料邮箱”告警。
