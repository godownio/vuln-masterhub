---
id: web-generic-auth-savepassword-email-newpassword-unverified-reset
title: 密码保存接口只凭邮箱+新密码直接改密：无邮件确认、令牌不绑定账号，枚举有效邮箱即可重置任意账号并登录后台
type: scenario
domain: web
path: web/generic/auth
technique: savepassword-email-unverified-password-reset
tags:
- web
- auth
- password-reset
- account-takeover
- email-enumeration
- csrf-token-misuse
- unauthorized
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V962
  verified_at: '2026-11-18T08:02:13+08:00'
  notes: 已对照原文与4张图核对：/forgotpassword 关联的 /savepassword POST、Intruder 随机邮箱+新密码+CSRF 令牌批量提交、302 跳登录页判定命中、改密后登录进入 UsersManagement 管理面板、Python 脚本输出 Password has been changed、Facebook 赏金邮件明确 password reset api 对任何人开放且无邮件确认（500），均与原文一致。图01请求体除 Email 与令牌外部分字段被马赛克，PoC 中 NewPassword/ConfirmPassword 字段名为按流程归纳，未逐字验证
url: /docs/web/generic/auth/web-generic-auth-savepassword-email-newpassword-unverified-reset/
draft: false
kb_aliases:
- savepassword 未授权改密
- 密码保存接口任意邮箱重置
- 无邮件确认的密码重置
- forgotpassword/savepassword 端点
- 邮箱枚举撞有效账号
- 密码重置 302 成功判定
---

## 一句话结论

当“忘记密码”流程背后的 `savepassword`（保存新密码）接口对任何人都开放，只要求提交邮箱和新密码、并用一个不与账号/邮箱绑定的 CSRF/RequestVerificationToken 过形式校验，而没有邮件确认或一次性 reset token 时，攻击者只需枚举出有效邮箱，就能把任意账号的口令改成自己设定的值并用它登录——本文用 Burp Intruder 对随机邮箱批量提交，凭 302 跳转判定命中，成功进入管理面板。

## 原理

- **密码重置的信任边界**：正常的忘记密码流程必须证明“攻击者拥有该邮箱/手机号”，常见实现是发送一次性 token 到邮箱并要求回填，或把“已通过验证”写进服务端会话。本案的 `savepassword` 接口把“邮箱”与“新密码”都当作客户端提交的普通参数，服务端直接执行改密，等于把“谁能改这个账号”完全交给调用者声明。
- **CSRF token 不等于身份校验**：页面里确实有 `RequestVerificationToken`，但 CSRF 防护只保证“请求来自本站页面”，不证明“请求者拥有该邮箱”；攻击者从登录/忘记密码页获取一个合法 token，再把它与任意邮箱、任意新密码拼在同一个 POST 中即可通过校验。token 与会话/邮箱无绑定是漏洞成立的关键。
- **302 是成功 oracle**：失败请求返回错误页/错误消息，命中有效邮箱时返回 302 重定向到登录页（典型的“改密成功后跳登录”行为）。这一状态码差异让批量枚举可行：用随机邮箱字典跑 Intruder，出现 302 的邮箱即“该账号存在且已被改密”。
- **为什么危害放大到后台**：这类内部系统/子域的员工账号往往复用企业身份，攻击者拿到其中一个账号即可进入管理面板并接触更多内部数据和集成配置；本案管理员面板还包含用户管理与权限等入口，账号接管直接升级为业务面控制。
- **限制**：影响范围取决于该接口所在产品/子域本身（本例仅限该产品），以及邮箱是否可枚举/猜测；邮箱不可枚举时只能针对已知目标邮箱定向重置。

## 触发条件

- 存在忘记密码/保存密码类接口（如 `/auth/identity/user/savepassword`），接受邮箱与新密码参数并直接落库。
- 接口未要求邮箱确认链接、短信验证码或服务端一次性 reset token；CSRF token 存在但与邮箱/会话无绑定。
- 目标账号邮箱可获取或可枚举（员工邮箱规律、前端泄露、公开信息、字典）。
- 登录入口使用同一套账号体系，改密后可直接登录（无二次校验/邮件通知阻断）。

## 利用步骤

1. 对目标站点做目录/端点 fuzz，收集 403/302 目录与静态资源；查看 JS 找出忘记密码流程实际调用的接口（本例由 `/forgotpassword` 页面关联到 `/savepassword` 的 POST）。
2. 用浏览器正常走一遍忘记密码流程，抓取 `savepassword` 请求，确认必需字段：邮箱、新密码、RequestVerificationToken 等。
3. 用 Burp Repeater 手工替换邮箱为新密码对应的目标邮箱，观察响应：成功时通常是 302 跳转到登录页，失败时为 200 错误页或特定错误 JSON。
4. 将请求放入 Intruder，把邮箱设为 payload 位置，加载随机/常见员工邮箱字典批量提交；筛出响应为 302 的邮箱，即有效且已被改密的账号。
5. 用该邮箱 + 新密码登录；验证是否进入管理面板/更高权限页面，并评估可访问的数据与功能。
6. 若目标是已知邮箱但接口返回错误，检查 token 是否需先刷新、密码是否需满足复杂度、或是否需附带其他必填字段。

## PoC

```http
POST /tapprd/auth/identity/user/savepassword HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded

Email=<victim@example.com>&NewPassword=<attacker_chosen>&ConfirmPassword=<attacker_chosen>&__RequestVerificationToken=<token_from_page>
```

```text
# 批量枚举（Burp Intruder 等价流程）
1) 从忘记密码页获取合法 RequestVerificationToken
2) 用随机邮箱字典作为 Email payload，新密码固定
3) 发送后筛选 HTTP 302 → 命中有效账号
4) 用 <命中邮箱> + <新密码> 登录
```

## 变体与关联

- **同类“任意用户重置”的其他形态**：重置接口按 username/userId 直接改密（见 [[web-generic-auth-ignoreauth-resetpass-username-hardcoded-password]]、[[web-generic-auth-yccms-admin-update-password-noauth]]）；前端流程/响应码可篡改（见 [[web-generic-auth-password-reset-response-code-echo-userid-takeover]]）；token 可预测或泄露（见 [[web-generic-auth-password-reset-token-unix-timestamp-md5-bruteforce]]、[[web-generic-auth-password-reset-referer-token-leak]]）。
- **其他改密信任错误**：修改绑定邮箱无二次验证后走密码重置（见 [[web-generic-auth-email-change-no-verification-password-reset-takeover]]）；未登录后台接口重置密码（见 [[web-generic-auth-js-unauth-backend-admin-reset-ato]]）。
- **信息收集**：目录 fuzz 与 JS 分析定位隐藏接口是发现该类端点的常规路径；员工邮箱规律可作为枚举字典来源。

## 检测与防御

- **检测**：
  - 短时间内同一 IP/接口出现大量 `savepassword`/重置类请求，且邮箱参数来自字典（大量 404/302 混合响应）；
  - 改密成功后随即从新 IP 登录的账号行为异常；
  - 邮件系统无对应“密码重置确认”邮件却发生改密（业务侧对账）。
- **防御**：
  - 重置接口必须走“发送一次性 token 到绑定邮箱/手机 → 校验 token → 才允许设置新密码”的服务端流程，token 与账号、会话绑定且一次性；
  - 不接受客户端直接提交新密码即落库；改密前要求旧密码或第二因素；对接口做速率限制与账号枚举防护（统一响应、验证码、限流）；
  - 员工账号与内部系统启用 SSO/MFA，改密后强制全端下线并发送通知；
  - CSRF token 不能替代身份校验，接口层必须校验操作者与目标账号的归属关系。
