---
id: web-generic-auth-password-reset-sendemail-email-param-session-registerid
title: 找回密码 sendEmail.do 收件邮箱取自请求参数 customer.email、registerId 与提交手机号存入当前会话：任意账号密码重置
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-email-recipient-param-session-token-takeover
tags:
- web
- auth
- password-reset
- account-takeover
- email
- parameter-tampering
- session
- business-logic
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:45:27+08:00'
  notes: 已对照原文及截图（UserManageAction.sendEmail 源码：toMail=customer.getEmail、registerName=customer.getCode、registerId=Math.random()*Math.random、session.setAttribute(registerId, registerName)、setMaxInactiveInterval(600)、frontLogin.do?registerId 链接发往 toMail）核对，原文明确给出 sendEmail.do?customer.code&customer.email 构造请求；未贴最终重置成功截图，置信 medium 已在卡内如实标注；原文未给受影响版本，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/web/generic/auth/web-generic-auth-password-reset-sendemail-email-param-session-registerid/
draft: false
kb_aliases:
- 找回密码邮箱参数可控
- 密码重置邮件改道
- customer.email 任意账号重置
- registerId 会话重置
- sendEmail.do 任意密码修改
- 重置链接发往攻击者邮箱
---

## 一句话结论

某商城前台找回密码的 `sendEmail.do` 直接用请求提交的 `customer.code`（注册手机号）与 `customer.email` 作为账号标识和收件人：服务端把随机 `registerId` 与该手机号 `setAttribute` 进当前会话，再把 `<a href='.../frontLogin.do?registerId=...'>` 的重置链接发往 `customer.email`，而不是数据库里该账号的绑定邮箱。攻击者用受害者手机号 + 自己的邮箱请求，即可在自己的邮箱收到重置链接，凭同一会话打开链接，把该手机号对应账号的密码改成任意值。

## 原理

- **正常流程**：按账号查库得到绑定邮箱 → 生成一次性 token 绑定账号 → 只向绑定邮箱发链接 → 凭 token 重置。
- **漏洞实现（`UserManageAction.sendEmail()`，前台 action）**：
  - `this.customer = getSessionCustomerInfo();` 后取 `String toMail = this.customer.getEmail(); String registerName = this.customer.getCode();`——原文说明这两个值来自提交的手机号码与邮箱地址（请求参数 `customer.code` / `customer.email`）；
  - `String registerId = Math.random() * Math.random();`
  - 把 `registerId → registerName` 写入请求者自己的会话：`request.getSession().setAttribute(registerId, registerName); request.getSession().setMaxInactiveInterval(600);`
  - 拼链接 `http://.../frontLogin.do?registerId=<registerId>`，邮件正文 `<a href='...'>点击...` 发往 `toMail`；
  - 之后 `frontLogin.do?registerId=` 从会话取这个键，得到手机号 `registerName`，进入重置密码步骤。
- **为什么成立**：账号身份只由一个客户端提供的手机号 `code` 决定，服务端不校验请求里的邮箱是否属于该手机号，也不核对收件邮箱是否为绑定邮箱；token 只存在于发起者自己的会话里。攻击者保持同一 Cookie（JSESSIONID）发 `sendEmail.do` 并打开邮件中的 `frontLogin.do?registerId=`，会话就把 token 映射到受害者手机号，从而给该账号设置新密码。
- **手机号来源**：原文指出找回密码入口先进行一次账号验证（原文举例为校验邮箱地址是否正确），随后会返回注册手机号码，可直接作为 `customer.code` 使用。
- **附带弱点**：token 由 `Math.random() * Math.random()` 生成，非密码学随机源（原文未利用）。

## 触发条件

- 找回密码接口无需登录即可访问，且 `sendEmail.do` 与 `frontLogin.do?registerId=` 同在找回密码流程内；
- 重置邮件收件人取自请求参数 `customer.email`，而非按账号从数据库查出的绑定邮箱；
- 待重置账号由客户端提交的 `customer.code`（手机号）决定，且入口的账号验证步骤会回显注册手机号（或攻击者已知受害者手机号）；
- `registerId → 手机号` 映射存在发起者会话中，攻击者必须在同一浏览器会话（保留 Cookie）内完成发信与打开链接。

## 利用步骤

1. 访问找回密码页面/接口，完成账号验证，记下返回的注册手机号（`customer.code`）。
2. 在同一浏览器会话（保留 JSESSIONID）直接请求：
   `GET /sendEmail.do?customer.code=<受害者手机号>&customer.email=<攻击者邮箱>`
3. 服务端把 `registerId → 受害者手机号` 存入该会话，并把含 `frontLogin.do?registerId=<registerId>` 的链接发到攻击者邮箱。
4. 从邮箱取出该链接，用同一会话（同一 Cookie）访问。
5. 页面把重置权限映射到该手机号对应账号，直接设置新密码后用新密码登录目标账号。

## PoC

```http
GET /sendEmail.do?customer.code=135xxxxxxx6&customer.email=attacker@example.com HTTP/1.1
Host: target
Cookie: JSESSIONID=<保持回话>
```

```text
# 邮件正文由代码拼接（原文截图）：
<a href='http://<host>/frontLogin.do?registerId=<registerId>'>点击http://<host>/frontLogin.do?registerId=<registerId></a>
# 用同一 Cookie 打开该链接 → 进入设置新密码页 → 重置该手机号对应账号
```

（原文直接给出 `sendEmail.do?customer.code=...&customer.email=...` 的构造请求并称"直接构造和修改邮箱，即可修改密码"，未贴出最终重置成功的截图。）

## 变体与关联

- 变体：把 `customer.email` 换成任意可控邮箱即可改道；若入口不校验 `customer.code` 是否存在/属于该邮箱，可遍历手机号批量重置。
- 关联：[[web-generic-auth-email-change-no-verification-password-reset-takeover]]（先改绑邮箱再触发重置）；[[web-generic-auth-email-change-revert-stale-mapping-reset-takeover]]；[[web-generic-auth-mail-config-credential-reset-email-takeover]]。差异：本卡无需登录或改绑，收件邮箱直接来自本次请求参数，账号仅由提交的手机号决定。
- 边界：若服务端按 `customer.code` 查库、只向库内绑定邮箱发信，或 token 由服务端记录绑定账号并为一次性短时效，则改道不成立；`Math.random()` token 的可预测性属另一弱点，原文未展开。

## 检测与防御

- 检测：同一会话先走找回密码验证（回显手机号）再请求 `sendEmail.do`，且 `customer.email` 与账号绑定邮箱不一致；重置邮件发往与账号无关联的邮箱域名；同一手机号短时间多次触发；`frontLogin.do?registerId=` 的访问会话与发信会话相同但邮箱不同。
- 防御：收件邮箱一律按账号从数据库读取，并在生成 token 前完成账号所有权验证（短信/邮箱验证码）；重置 token 用 CSPRNG 生成、服务端存储并绑定账号、一次性、短时效；重置状态不要放在请求者可改写的会话值里；不回显注册手机号；敏感接口加限频与风控。
