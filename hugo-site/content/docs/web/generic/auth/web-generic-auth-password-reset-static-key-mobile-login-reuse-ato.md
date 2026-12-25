---
id: web-generic-auth-password-reset-static-key-mobile-login-reuse-ato
title: 密码找回最后一步的 KEY 参数多次测试不变（用户相关标识），同一 KEY 又出现在移动 APP 登录请求中：组合两处即可按用户名重置任意用户密码
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-static-key-cross-app-login-reuse-ato
tags:
- web
- auth
- password-reset
- account-takeover
- logic-flaw
- key-reuse
- mobile
- information-disclosure
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1526
  verified_at: '2026-12-22T11:19:07+08:00'
  notes: 已对照原文文字核对：密码找回最后一步 KEY 参数多次测试不变（与用户身份绑定的固定标识），Web 端找不到用户 ID 与 KEY 的对应关系，移动 APP 登录请求中出现同一 KEY，组合两处请求可在仅知用户名时重置任意用户密码，均与原文一致；25 张外链图未下载，卡未依赖图内独有细节。未验证点：原文未给请求样例与参数名，卡内已注明无 PoC，未复跑。
url: /docs/web/generic/auth/web-generic-auth-password-reset-static-key-mobile-login-reuse-ato/
draft: false
kb_aliases:
- 密码找回 KEY 不变
- 找回密码 KEY 固定
- 重置 KEY 复用
- APP 登录 KEY 泄露
- 跨端 KEY 复用
- 任意用户密码重置 KEY
- 重置令牌固定
---

## 一句话结论

密码找回流程最后一步请求里携带的 `KEY` 参数在多次测试中保持不变，说明它不是随机令牌而是与用户身份绑定的标识；系统里找不到用户 ID 与 KEY 的对应关系时，转去查看移动 APP 的登录请求，发现同一个 KEY 也在其中出现，把两处请求组合起来，就能在只知道用户名的情况下重置任意用户的密码。

## 原理

- **正常设计**：找回密码链接/最后一步提交里的 `KEY`（重置令牌）应是随机生成、一次性、有时效并与本次重置流程绑定的值，攻击者无法从用户名推出来。
- **缺陷**：原文测试几次后发现 `KEY` 参数**不变**——它不是随机令牌，而是与用户身份相关的固定标识（如用户 ID 的变体、按用户生成的固定值）。只要拿到某用户对应的 KEY，就能替他走完重置。
- **找对应关系**：Web 端全站找不到「用户 ID ↔ KEY」的映射（如用户信息接口不返回 KEY）；但同一套账号体系下，移动 APP 的登录请求里也带着同一个 KEY，请求中同时有用户名/账号，于是可从此处建立用户名与 KEY 的对应。
- **组合利用**：用目标用户名查到（或按其规律构造）KEY，再向密码找回最后一步提交「目标用户名/账号 + KEY + 新密码」，即可重置任意用户（含管理员）的密码。
- **为什么成立**：重置接口只校验 KEY 与用户的绑定关系，而 KEY 固定且在同一账号体系的另一端（APP 登录）被回显，等于把每个用户的重置令牌公开给了任何能抓 APP 包的人。

## 触发条件

- 目标有「密码找回」流程，最后一步依赖客户端提交的 KEY 类参数完成重置；
- KEY 非随机（多次请求不变）或可由用户标识推算；
- 同一账号体系在 Web 与移动 APP 间复用，且 APP 的某个请求（如登录）回显了 KEY 与用户名；
- 重置接口不额外校验邮箱/短信验证码的完成状态（只认 KEY）。

## 利用步骤

1. 走一遍密码找回流程，在「输入新密码」的最后一步抓包，记录请求里的 `KEY` 参数。
2. 重复几次（换账号/多次发起），确认 KEY 是否变化：若始终不变，推断它是与用户身份相关的固定值。
3. 在 Web 端寻找用户 ID 与 KEY 的对应关系（用户信息接口、其他页面），找不到时转而抓移动 APP 的登录请求。
4. 在 APP 登录请求中找到同一 KEY 与用户名/账号同时出现的位置，建立对应关系（或找出 KEY 的生成规律）。
5. 用目标用户名（如管理员）对应的 KEY，构造密码找回最后一步请求，提交新密码，完成任意用户密码重置。
6. 用新密码登录目标账号验证。

## PoC

无 PoC（原文仅文字描述思路，未给出请求样例与具体参数名；KEY 的实际生成规律与请求格式需按目标自行抓包确认）。

## 变体与关联

- 关联：[[web-generic-auth-password-reset-forge-config-salt-file-read]]（重置 key 由固定盐加密生成，读配置后可自算）；[[web-generic-auth-password-reset-codesign-id-predictable-encryption-oracle]]（重置票据为可预测 id + 加密 oracle）；[[web-generic-auth-password-reset-step-param-final-skip-username-cookie]]（跳过步骤直接到最终步）；[[web-generic-auth-password-reset-response-code-echo-userid-takeover]]（验证码回显 + userIds 篡改）。
- 变体：KEY 若为固定盐/固定密钥加密的用户标识，可进一步由任意用户推算全站 KEY；APP 端若返回的是「用户信息 + KEY」，也可能在用户信息接口直接泄露。
- 边界：重置接口若还校验一次性验证码/邮件确认状态、或 KEY 绑定了时间窗口，则该链需结合其他步骤；KEY 不固定的随机令牌不适用。

## 检测与防御

- 重置令牌必须随机（足够熵）、一次性、短时效，并与本次重置会话绑定；重置接口在设置新密码前应校验「已通过邮箱/短信验证」的服务端状态。
- 不要在 APP 登录等无关请求中回显可用于重置密码的 KEY；不同端、不同用途的标识要隔离。
- 检测：同一 IP/账号短时间内多次发起找回；重置请求的 KEY 与历史值相同；来自非正常流程的重置请求。
