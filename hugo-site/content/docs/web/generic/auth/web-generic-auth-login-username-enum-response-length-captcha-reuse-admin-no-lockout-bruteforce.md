---
id: web-generic-auth-login-username-enum-response-length-captcha-reuse-admin-no-lockout-bruteforce
title: 后台登录口：响应长度差异枚举用户名 + 验证码可沿用 + admin 账号不锁号 → top10000 与单位拼音组合字典爆破
type: scenario
domain: web
path: web/generic/auth
technique: username-enum-response-length-captcha-reuse-admin-no-lockout-bruteforce
tags:
- web
- auth
- username-enumeration
- captcha-reuse
- brute-force
- weak-password
- lockout
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T10:56:49+08:00'
  notes: 已对照原文全文与 9 张截图核对：登录测试清单、删验证码参数无效但验证码可沿用（有效期短）、Burp Intruder 响应长度分层 121/371/674（截图 payload 列 livei/lina/test/admin/system/zhangmin，admin 高亮）、admin 提示『92次失败--(失败3次将被锁号)』仍不锁号、top10000 与单位名称拼音缩写+123456 字典爆破均与原文/截图一致；已把示例账号列表按截图改为 livei 等并说明 admin 为被验证的真实账号。原文未给受影响版本，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/靶场名/来源 URL/文章 ID；未在本机复跑。
url: /docs/web/generic/auth/web-generic-auth-login-username-enum-response-length-captcha-reuse-admin-no-lockout-bruteforce/
draft: false
kb_aliases:
- 响应长度 枚举用户名
- 验证码沿用
- admin 不锁定
- 单位拼音 密码字典
- 登录口 测试清单
- 后台弱口令爆破
---

## 一句话结论

面对只有一个登录框的后台，按「验证码能否绕过/沿用 → 账号能否遍历 → 密码能否爆破（是否锁号）→ 注入 → JS 敏感目录」逐项测试：该站删验证码参数不行，但同一个验证码在有效期内可重复提交；用 Burp Intruder 跑用户名字典时，不存在的账号与存在账号的响应长度明显不同（121 vs 371/674 字节）从而枚举出 admin 等账号；登录框虽写「失败3次将被锁号」，admin 却连错 92 次仍未锁定；最后用 top10000 常见密码 + 单位名称拼音缩写拼 123456 的字典爆破出 admin 口令，登录后台。

## 原理

- **登录页测试清单**：只有一个登录界面的系统，先逐项验证——验证码是否可绕过（删参数）/沿用（同码重复用）；账号是否可遍历（登录提示是否区分用户名不存在）；密码是否可爆破（超过失败阈值是否禁用）；是否存在注入（万能钥匙）；JS 中是否有敏感目录/登录绕过。这些决定了后续走哪条路。
- **用户名枚举（响应长度差异）**：前台提示统一是「账号或密码不正确」，但服务端实际响应会分层：不存在的用户名与「用户存在但密码错」的响应长度不同（原文 Intruder 结果：121 字节一批、371 与 674 字节另一批）。用 Burp Intruder 跑 top500 用户名，按响应 Length 分层即可筛出候选用户名（截图 payload 列可见 livei、lina、test、admin、system、zhangmin 等；其中 admin 随后被原文验证为真实账号）。
- **验证码可沿用**：删除验证码参数会被拒（服务端确实在验），但同一验证码在有效期内可重复提交（有效期较短）——拿一个验证码即可配合 Intruder 连续试一批，短时间窗口内可继续爆破或周期性刷新验证码。
- **锁定策略缺陷**：登录框提示「失败3次将被锁号」，但用 admin 账号密码错误连试时提示「92次失败--(失败3次将被锁号)」仍未锁号——从开发者角度可以理解：若其他账号/功能出问题需要紧急重置时，有人故意输错把 admin 锁死，系统会一直停滞，所以对管理员账号不做锁定（或锁号逻辑有例外）。结果是可以对 admin 放心做字典爆破。
- **口令字典**：top10000 常见密码 + 单位名称拼音缩写组合 123456 等「本地化弱口令」，命中 admin 口令后顺利进入后台。
- **为什么成立**：可区分的用户名响应 + 可复用验证码 + 管理员不锁号 + 弱口令，四者叠加使在线爆破可行。

## 触发条件

- 登录接口对「用户不存在」与「密码错误」的响应可区分（长度/内容/状态码不同）。
- 验证码可沿用（同码有效期内多次提交有效）或可被绕过/识别。
- 目标账号（尤其是 admin）多次失败后不被锁定（或锁定可绕过）。
- 口令较弱或可按单位信息构造（top 口令、单位名拼音 + 常见后缀等）。

## 利用步骤

1. 抓登录包：先试删验证码参数（被拒）；再试同一验证码重复提交（成功 → 验证码可沿用，有效期短）。
2. 固定验证码，用 Burp Intruder 跑用户名 top500 字典；按响应 Length 分层（如 121 vs 371/674 字节）筛出存在的用户名（含 admin 等）。
3. 用 admin + 错误口令反复尝试，观察提示：「92次失败--(失败3次将被锁号)」仍未锁号 → 确认管理员不锁号、可爆破。
4. 构造密码字典：top10000 常见密码 + 单位名称拼音缩写 + 123456 等组合，对 admin 发起爆破（注意验证码有效期，必要时小批量刷新）。
5. 命中口令登录后台，继续测试后台功能（如录入/上传点）。

## PoC

无自动化 PoC，Burp Intruder 流程要点：

```text
1) 删验证码参数 → 失败；同一验证码重复提交 → 成功（验证码可沿用，有效期短）
2) Intruder：POST 登录（固定验证码） / username=§top500 字典§ / password=任意
   结果按 Length 排序：121 字节（用户不存在） vs 371/674 字节（用户存在）
   → 枚举出 admin 等真实账号
3) admin 连续错误密码：提示「92次失败--(失败3次将被锁号)」仍不锁号
4) 密码字典：top10000 + "<单位名称拼音缩写>123456" 等组合 → 爆破 admin → 登录成功
```

## 变体与关联

- 验证码类：[[web-generic-auth-captcha-client-refresh-session-reuse]]、[[web-generic-auth-captcha-binding-id-client-controlled-replay]]、[[web-generic-auth-captcha-ocr-username-enum-bruteforce]]、[[web-generic-auth-captcha-cookie-nonempty-skip-bruteforce]]。
- 用户名枚举与口令爆破：[[web-generic-auth-captcha-ocr-username-enumeration-same-password]]、[[web-generic-auth-captcha-unset-but-hash-token-nonreuse-weak-password-username-enum]]、[[web-generic-auth-default-password-account-format-cas-bruteforce]]。
- 变体：验证码不能沿用但可 OCR/打码平台识别；锁号可改用撞库/密码喷洒绕开单账号阈值；管理员不锁号时可低频慢速防告警。
- 边界：响应不可区分、验证码一次性、全账号统一锁定、口令足够强时该链不成立。

## 检测与防御

- 登录响应统一（同一文案、同一长度/状态码、恒定时间），不暴露用户名是否存在。
- 验证码一次性使用（提交即失效）并绑定会话；对同一账号+IP 做速率限制与锁定（管理员账号同样受保护，紧急重置走独立渠道）。
- 强制强口令策略与 MFA；监控短时间内的高频失败登录与多账号喷洒。
- 检测：同一验证码被多次提交；同一 IP 对大量用户名快速尝试；admin 账号高频失败仍放行。
