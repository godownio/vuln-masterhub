---
id: web-generic-auth-sms-code-length-param-one-digit-reset
title: 找回密码接口 codeNum 参数可控：短信验证码被缩短为 1 位，10 种组合即可重置任意用户密码
type: scenario
domain: web
path: web/generic/auth
technique: sms-code-length-param-tamper-reset
tags:
- web
- auth
- password-reset
- sms-code
- parameter-tamper
- brute-force
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V918
  verified_at: '2026-11-17T18:43:59+08:00'
  notes: 已对照 content.md 与 15 张图核对：图13 codeNum=6 发码请求、图14 收到 6 位码 468579、图15 先后收到 468579 与单个数字 6 的短信、图12/文字 图形验证码位数随 codeNum（默认4）变化，均与原文一致。补充边界：原文仅实测 1 位码下发，未截图受害者最终校验/重置/登录（站点敏感），失败次数限制未实测，confidence=medium 恰当；severity=high 合理。dedup 现最高仅 0.1246（响应码回显/userIds、换绑手机号等卡），非同链；MSSQL newpass 堆叠注入仅原语未打通、FOFA 页脚反查 merge 到 pentest-recon-supplier-tech-support-body-fofa 合理。未验证点：未实测爆破/重置；frontmatter 无 sources/source_url；技术卡无产品版本。
url: /docs/web/generic/auth/web-generic-auth-sms-code-length-param-one-digit-reset/
draft: false
kb_aliases:
- codeNum 参数
- 验证码长度可控
- 一位短信验证码
- 任意用户密码重置
---

## 一句话结论

找回密码/短信验证码接口把“验证码位数”交给客户端参数（如 `codeNum`）控制，服务端按该值生成并校验短信码；攻击者把 `codeNum` 改为 1 后，目标手机收到的验证码只有 1 位数字，取值空间从 10^6 降为 10，配合接口无失败次数限制即可在受害者手机号上爆破出验证码并重置其密码。

## 原理

- 正常流程前端传 `codeNum=6`，服务端据此生成 6 位随机码并发送、校验；该参数未在服务端做范围/固定值校验，属于“客户端决定安全强度”。
- 攻击者改包把 `codeNum` 设为 1，服务端仍按参数生成并下发 1 位验证码（原文实测收到短信内容为单个数字 6），同时图形验证码也变为 1 位，说明该参数贯穿了验证码生成/校验链路。
- 1 位纯数字只有 0–9 共 10 种可能；若验证码在有效期内不变、失败不锁定、不要求重新过图形验证，攻击者用受害者手机号触发发码后穷举 10 次即可命中。
- 验证通过后即可设置新密码，完成对受害者账户的密码重置与接管。
- 本质是服务端信任客户端传入的安全参数，且验证码熵过低，属于认证逻辑缺陷而非加密问题。

## 触发条件

- 存在短信验证码找回密码/登录流程，请求中包含控制验证码长度或类型的参数（`codeNum`、`length`、`codeType` 等）。
- 服务端未校验该参数为固定值，按客户端值生成/校验验证码。
- 验证码有效期内可多次提交，无失败次数限制/锁定/人机验证。
- 攻击者知道受害者手机号（登录页、个人信息、公开名单等）。

## 利用步骤

1. 在 APP/网页找回密码处用自己手机号走一遍流程，抓包记录发码与校验请求。
2. 找到控制验证码位数的参数（本例 `codeNum`），把 6 改为 1 后重放发码请求。
3. 确认收到的短信验证码变为 1 位（原文收到“6”），图形验证码也同步变为 1 位。
4. 换成受害者手机号发码；由于只有 10 种可能，按 0–9 逐个提交校验（或先尝试一次正常流程观察失败响应/限速）。
5. 命中后提交新密码，用新密码登录受害者账户验证接管。

## PoC

```http
# 发码请求：把 codeNum=6 改为 1
GET /app/...?phone=13800000000&codeNum=1&business=... HTTP/1.1
Host: target
Cookie: <普通会话>
```

```text
# 原文实测短信内容
您好，您的验证码为 6，我们绝不会以任何名义索取...
```

```text
# 校验时仅需尝试 0-9 共 10 个值
verifyCode=6
```

## 变体与关联

- 变体：同类参数还可能控制验证码有效期、字母/数字类型、图形验证码位数；改成更短或纯数字都会降低熵。
- 关联：[[web-generic-auth-sms-login-4digit-code-bruteforce-account-takeover]]（固定 4 位码爆破）、[[web-generic-auth-sms-4digit-code-bruteforce-arbitrary-registration]]（注册码爆破）、[[web-generic-auth-password-reset-sms-phone-swap-account-takeover]]（发码手机号可篡改）。
- 边界：若服务端把 1 位码校验额外绑定会话/设备，或失败一次即作废，则需重新发码；若验证码参数被服务端 clamp 到最小值 4/6，本手法失效。原文证据边界：只实测了 `codeNum=1` 时收到 1 位短信码（短信截图），未截图用受害者手机号完成校验、重置并登录的最终结果（作者称站点敏感未放登录截图），失败次数限制是否存在亦未实测，故置信度 medium。

## 检测与防御

- 检测：发码/校验请求中 `codeNum`/长度参数出现异常小值；同一手机号短时间大量校验请求；验证码长度分布异常。
- 防御：验证码位数、有效期、类型由服务端固定，绝不信任客户端参数；至少 6 位并限制单号/IP 失败次数与频率；失败后作废当前码并要求重新人机验证；敏感操作二次校验。
