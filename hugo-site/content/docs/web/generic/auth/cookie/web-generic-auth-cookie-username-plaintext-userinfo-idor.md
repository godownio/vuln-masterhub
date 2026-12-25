---
id: web-generic-auth-cookie-username-plaintext-userinfo-idor
title: Cookie UserName 明文决定查询对象：改 Cookie 为他人用户名，用户中心表单回显其真实姓名/电话/邮箱
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-username-plaintext-userinfo-idor
tags:
- web
- auth
- cookie
- idor
- horizontal-privilege-escalation
- pii
- business-logic
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:23:15+08:00'
  notes: 已对照原文与截图核对：Cookie UserName=test2/PassWord=81dc9bdb... 改 UserName 为 test1/test3 后 /user/baojiaadd.php 表单回填对方 truename/tel（18222222222、18333333333）/email 与截图一致；演示环境无版本信息，已 clear
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-username-plaintext-userinfo-idor/
draft: false
kb_aliases:
- Cookie 用户名越权
- UserName Cookie IDOR
- 平行越权查看他人资料
- 用户中心 Cookie 身份
- 改 Cookie 查看他人信息
---

## 一句话结论

用户中心页面（如发布报价 `/user/baojiaadd.php`）直接读取明文 Cookie `UserName` 作为当前用户标识并据此查询、回填个人资料；已登录的普通用户把 Cookie 中的 `UserName` 改成他人用户名后重放请求，响应表单里就回显对方的真实姓名、电话、E-mail 等敏感信息，形成平行越权（IDOR）。

## 原理

- **身份来源错误**：正常实现应从服务端会话（session/token 绑定）取当前用户 ID；案例中页面以客户端 Cookie `UserName` 的明文值作为“我是谁”，服务端未把 Cookie 与已认证会话绑定，也未校验该用户名是否等于会话用户。
- **明文可改**：Cookie 形如 `UserName=test2; PassWord=81dc9bdb52d04dc20036dbd8313ed055`，`UserName` 没有任何签名/加密；攻击者只需在 Burp 中把 `UserName` 改为 `test1`、`test3` 等，其它字段保持不变。
- **查询与回填**：服务端按 Cookie 中的用户名查询用户表，把真实姓名（truename）、电话（tel）、E-mail 等字段填进发布表单的 `value`。因此响应差异直接暴露目标用户资料。
- **为什么成立**：开发者把 Cookie 当作“客户端保存的登录信息”直接信任，把身份选择权交给了用户；密码哈希字段即便存在，也没有与目标用户名做绑定校验（或仅用于其他层），不足以阻止改用户名读取。
- **危害**：可批量枚举/遍历用户名读取全站用户的真实姓名、手机号、邮箱等 PII，为社工、撞库、诈骗提供数据；若对应保存接口同样信任该 Cookie，还可能进一步篡改他人资料。

## 触发条件

- 登录后的用户中心/资料页从明文 Cookie（如 `UserName`）取当前用户标识。
- Cookie 无签名/加密，或签名不覆盖用户名字段。
- 服务端未校验 Cookie 用户名与会话身份一致，查询接口也未做对象级授权。
- 攻击者持有任意普通账号会话并能改包。

## 利用步骤

1. 用普通账号登录，打开用户中心发布页（演示 `/user/baojiaadd.php`），抓取 GET 请求，确认 Cookie 中存在明文 `UserName=<自己用户名>`。
2. 把 `UserName` 改为目标用户名（如 `test1`、`test3`），其余 Cookie/请求保持不变，重放。
3. 查看响应 HTML：表单的 `truename`、`tel`、`email` 等 `value` 已变为目标用户的数据。
4. 用用户名字典批量遍历，收集 PII；如页面同时提供保存接口，进一步测试能否以同样方式修改他人资料。

## PoC

```http
GET /user/baojiaadd.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<自己的会话>; UserName=test1; PassWord=81dc9bdb52d04dc20036dbd8313ed055
```

```text
# 响应（节选）：表单被目标用户数据回填
<input name="truename" ... value="test1">
<input name="tel" ... value="18222222222">
<input name="email" ... value="...">
# 改 UserName=test3 则回填 test3 的真实姓名与 18333333333 等
```

说明：原文以 test2 登录后，分别把 Cookie `UserName` 改为 test1/test3，响应表单回填了对方真实姓名、电话与邮箱（截图）；本 worker 未复跑。

## 变体与关联

- 变体：Cookie 可能存 `uid`/`userid`/`username`，或以 base64/序列化形式保存，解码后同样可改；签名不覆盖身份字段时也可篡改。
- 变体：同一身份来源若被保存接口使用，可从“读他人资料”升级为“改他人资料/密码”。
- 关联：[[web-generic-auth-cookie-login-response-splice-username-cookie]]（cookieUsername 明文导致登录绕过，本卡是登录后的平行越权）；[[web-generic-auth-cookie-aspnet-userinfo-userid-roles-plaintext-forgery]]（明文身份 Cookie 改 userid/roles 提权）；[[web-generic-auth-registration-username-check-endpoint-enumeration]]（枚举用户名后批量遍历读取资料）。
- 边界：服务端从会话取用户、Cookie 仅作展示或签名覆盖用户名、接口做对象级授权（只能读自己）时失效。

## 检测与防御

- 检测：同一会话的 Cookie 用户名频繁变化；同一 IP 用不同 `UserName` 请求用户中心；响应中回填的姓名/电话与登录账号不一致。
- 防御：当前用户一律从服务端会话/Token 获取，Cookie 只存不可伪造的会话 ID；如必须用 Cookie 承载身份，需加密并签名且绑定会话；所有资料读取/保存接口做对象级授权（只能操作本人数据）。
- 加固：敏感 PII 脱敏展示、访问审计与异常遍历告警；会话与设备绑定、定期轮换。
