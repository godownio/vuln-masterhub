---
id: web-generic-auth-password-reset-referer-token-leak
title: 密码重置页第三方社交链接经 Referer 泄露含 token 的重置 URL：第三方日志即可拿到重置凭证
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-token-referer-leak
tags:
- web
- auth
- password-reset
- token-leak
- referer
- account-takeover
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T13:54:02+08:00'
  notes: 已对照原文第六节与图06-08核对：重置页URL含token(/profiles/password_reset/MjU1Njc/)，点击页脚外部社交链接(图07为facebook.com)后Referer携带完整重置URL；卡片明确要求攻击者可控/可读第三方日志，并给出Referrer-Policy边界，比原文严谨；与dedup top候选(setcookie回显token+user_token参数)泄露通道不同，非同一条链，append_scenario理由成立；未验证点：原文未演示第三方日志实取与token改密闭环(PoC为合理推演)
url: /docs/web/generic/auth/web-generic-auth-password-reset-referer-token-leak/
draft: false
kb_aliases:
- Referer 泄露密码重置 token
- 重置链接 Referer 外带
- 第三方链接泄露重置凭证
- password reset token referer leak
---

## 一句话结论

密码重置页面把 token 放在 URL 中，页面上又存在指向第三方站点（Twitter/Facebook/LinkedIn 等）的链接；用户点击这些链接时浏览器会把完整的重置页 URL 放进 `Referer` 头发给第三方，控制或能读取第三方访问日志的人即可拿到 token，随后在真实站点重置该用户密码。

## 原理

- 重置流程通常把一次性 token 放在链接路径/查询串中，如 `https://site/profiles/password_reset/<token>/`。打开重置页后，token 一直存在于浏览器地址栏与页面 URL 中。
- 同页第三方链接（社交登录/分享按钮等）会让浏览器向第三方发起跨站请求；按当时的 Referer 策略（https→https 默认发送完整 URL），请求头 `Referer` 就是当前重置页完整 URL，token 随之外带。
- 第三方收到的是自己的正常访问日志/统计中的 Referer 字段；攻击者若控制该第三方域名、或能读取其日志/流量（例如自己注册的分享/统计服务、可控子域），就能从 Referer 中提取 token。
- 拿到 token 后攻击者在真实站点访问重置链接或调用重置接口，把受害者密码改成自己的值，完成账号接管；token 若是多用途/未绑定会话则更直接。
- 修复方向是页面加 `Referrer-Policy: no-referrer`（或 `same-origin`）、把 token 从 URL 移到 POST 体/一次性会话、重置页不引入第三方链接。

## 触发条件

- 重置链接的 token 出现在页面 URL 中，页面包含第三方外链（社交、统计、客服组件等）。
- 浏览器/站点未设置限制性 Referrer-Policy，跨站请求会携带完整 URL（现代浏览器默认 strict-origin-when-cross-origin 时仅泄露源，需结合实际环境确认）。
- 攻击者控制或能读取 Referer 接收方的日志/流量。
- 受害者会点击页面上的第三方链接，且 token 在点击时仍有效。

## 利用步骤

1. 用自己的账号走一遍找回密码，打开重置链接，确认 token 在 URL 中且页面有第三方链接。
2. 点击任一第三方链接，用 Burp/代理拦截请求，检查 `Referer` 是否包含完整重置 URL（本卡案例中为 `.../profiles/password_reset/<token>/`）。
3. 若第三方是攻击者可控服务，读取其请求日志获得 token；否则寻找可读取日志的第三方或 XSS/开放重定向等放大点。
4. 在 token 有效期内访问真实站点的重置链接，设置新密码并登录验证。
5. 修复验证：给重置页加 `Referrer-Policy: no-referrer` 后重复步骤 2，确认 Referer 不再携带 token。

## PoC

```http
GET /v1.1/... HTTP/1.1
Host: api.twitter.com
Referer: https://target.example/profiles/password_reset/<TOKEN>/
```

```text
# 从第三方请求日志的 Referer 中提取 <TOKEN>，再访问：
https://target.example/profiles/password_reset/<TOKEN>/
```

## 变体与关联

- 变体：token 在查询串而非路径；第三方资源用 `<img>`/`<script>` 加载同样会带 Referer。
- 关联：Host 头投毒与邮箱参数污染同样是把受害者重置链接的凭证外带到攻击者可控位置，属于同类 token 外带链。
- 边界：Referrer-Policy 为 no-referrer/same-origin、token 与浏览器会话绑定、点击时 token 已过期时失效；单纯泄露不等于必然接管，需要攻击者接触 Referer 接收方。

## 检测与防御

- 检测：重置页外链与 Referer 策略审计；第三方日志中出现指向本站重置页的 Referer；同一 token 从不同来源 IP 被使用。
- 防御：`Referrer-Policy: no-referrer`；token 放 POST 体并绑定会话、短时效一次性；重置页避免第三方外链；重置成功后立即失效 token 并通知用户。
