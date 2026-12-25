---
id: web-generic-auth-password-reset-rand-smallspace-captcha-reuse-bruteforce
title: 密码找回仅凭用户名+邮箱即重置为 rand(10000,99999) 随机口令：9 万空间结合验证码复用爆破接管账号
type: scenario
domain: web
path: web/generic/auth
technique: password-reset-smallspace-random-bruteforce
tags:
- php
- auth
- password-reset
- weak-random
- bruteforce
- captcha
- account-takeover
- code-audit
cve:
- CVE-2019-11332
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1195
  verified_at: '2026-12-13T22:56:21+08:00'
  notes: 已对照原文全文与7张图片核对：repass.php用户名+邮箱匹配即rand(10000,99999)重置并md5入库（图05）、验证码仅在system/verifycode.php赋值且失败后不轮换（图03）、sqlmap对name注入（图04）、DATA_NAME=movie与备份路径（图06/07）。已修正：验证码复用演示入口标注为后台/admin/cms_login.php，/ucenter/login.php字段名为示例。未验证点：原文未实际跑完9万次爆破，未给受影响版本区间
url: /docs/web/generic/auth/web-generic-auth-password-reset-rand-smallspace-captcha-reuse-bruteforce/
draft: false
kb_aliases:
- 随机初始密码爆破
- rand(10000,99999) 重置密码
- 找回密码随机口令空间小
- 重置密码后爆破登录
- 用户名邮箱匹配即重置
- mkcms repass 重置
---

## 一句话结论

密码找回接口只校验「用户名与邮箱在库中对应」就直接把口令重置为 `rand(10000,99999)` 的随机数（仅 9 万种可能）并 md5 入库，攻击者用 OSINT 拿到的用户名+邮箱即可触发重置，再结合「验证码在登录失败后不被消费/轮换」的复用缺陷，对登录口枚举 9 万个候选口令即可接管账号。

## 原理

- **重置入口没有归属验证**：`/ucenter/repass.php` 收到 `submit` 后执行 `select u_id from mkcms_user where u_name='$username' and u_email='$email'`，只要用户名与邮箱这对组合在库中存在，就进入重置分支——不要求提供旧密码、邮箱验证码或安全问题答案；知道公开信息（员工姓名/常用 ID + 企业邮箱）的攻击者即可替他人触发重置。
- **新口令空间只有 9 万**：重置代码为 `$num=rand(10000,99999)`，把 `md5($num)` 写回数据库，并把明文通过邮件发给注册邮箱。攻击者虽然收不到邮件，但新口令只可能是 10000–99999 的整数，登录口按此区间枚举最多 9 万次即可命中。
- **验证码复用让在线爆破可行**：登录页面的图形验证码答案存在 session，校验失败后服务端不删除、不轮换（原文演示入口为后台 `/admin/cms_login.php`），只有浏览器跟随失败提示的 JS 跳转重新加载页面时才刷新；用代理（不执行 JS）或脚本保持同一 Cookie，一次识别即可连续提交，验证码的防爆破作用失效。
- **为什么成立**：口令重置把「随机性」当作安全性，但 `rand()` 的输出空间远小于安全口令所需；一旦重置入口本身不验证归属，攻击者就能把账号密码重置到自己可枚举的空间内。两条缺陷（无归属校验 + 低熵随机口令）叠加验证码复用，构成完整接管链。
- **边界**：若重置后强制用户首次登录改密、或新口令为高熵随机串（长度≥12 的字母数字混合）、或找回入口要求邮箱/短信令牌，则爆破不可行；若登录口有账号锁定与 IP 限速，9 万次在线尝试也会被阻断。

## 触发条件

- 目标 CMS/应用存在「用户名+邮箱匹配即重置」的找回密码逻辑（原文为 MKCMS，历史同类问题对应 CVE-2019-11332，原文审计源码版本为 V6.2）。
- 重置后的新口令由 `rand(10000,99999)` 一类小空间随机函数生成并 md5 存储。
- 登录口验证码答案存 session 且失败后不轮换/不消费，可用同一 Cookie 与同一验证码连续尝试。
- 攻击者已知目标用户名与注册邮箱（可通过公开信息、员工邮箱格式推导、泄露数据获得）。

## 利用步骤

1. 收集目标的用户名与邮箱：员工邮箱格式推导（如 `firstname.lastname@company.com`）、公开资料、泄露情报平台。
2. 向 `/ucenter/repass.php` 提交 `name=<用户名>&email=<邮箱>&submit=...`，触发密码重置；服务端把新口令（10000–99999）写入数据库并邮件通知用户。
3. 确认验证码可复用：同一会话只获取一次验证码图片并识别，连续提交错误口令，观察返回「验证码错误」还是「密码错误」；后者说明验证码未被消费。
4. 保持同一 Cookie 与验证码答案，用 Intruder/脚本在 10000–99999 区间枚举登录口令，按响应长度/跳转/状态码筛出成功项。
5. 用命中的口令登录目标账号；若应用有会话固定或权限提升面，继续后续测试。

## PoC

```http
# 1) 触发重置（用户名+邮箱匹配即可，无需旧口令/验证码归属证明）
POST /ucenter/repass.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

name=victim&email=victim@example.com&submit=submit

# 2) 验证码只取一次，保持同一 Cookie 连续尝试
GET /system/verifycode.php?<random> HTTP/1.1
Cookie: PHPSESSID=<fixed>
# 识别图片得到 code=abcd

POST /ucenter/login.php HTTP/1.1
Host: target
Cookie: PHPSESSID=<fixed>
Content-Type: application/x-www-form-urlencoded

username=victim&password=10000&verifycode=abcd&submit=submit
# 密码参数在 10000-99999 区间枚举，最多 9 万次
```

说明：原文审计源码为 MKCMS V6.2，重置分支见 `ucenter/repass.php`（`$num=rand(10000,99999)`、`md5($num)` 入库并邮件发送）；原文只演示了验证码复用与注入，未实际跑完 9 万次爆破，本卡将其作为可推算的完整链记录。原文演示验证码复用的登录口为后台 `/admin/cms_login.php`（表单含 `a_password`/`verifycode` 字段），PoC 中 `/ucenter/login.php` 及字段名为示例，需按目标实际登录口调整。

## 变体与关联

- **低熵重置秘密的其他形态**：重置令牌只比较 hash 低位（[[web-generic-auth-password-reset-hash-low12-bruteforce]]）、4 位 OTP 无尝试限制（[[web-generic-auth-otp-bruteforce-password-reset-ato]]）——本卡的区别是「重置后的新口令本身空间小」，爆破目标是正常登录口而非校验接口。
- **验证码复用机制**见 [[web-generic-auth-captcha-client-refresh-session-reuse]]：失败后不消费 session 验证码，刷新由客户端控制；本卡中刷新由失败提示的 JS 跳转触发，代理不执行 JS 即不刷新。
- 任意用户重置的其他入口形态见 [[web-generic-auth-password-reset-username-tampering]]（隐藏 username 可篡改）与 [[web-generic-auth-savepassword-email-newpassword-unverified-reset]]（只凭邮箱+新密码改密）。
- 同一 CMS 的找回密码入口还存在全局 addslashes 被 stripslashes 抵消导致的 SQL 注入，见 [[web-generic-sqli-mkcms-ucenter-stripslashes-active-reg]]。
- 边界：原文未给出受影响版本区间（源码标注 V6.2），CVE-2019-11332 对应 5.0 的同类重置问题。

## 检测与防御

- **重置流程**：重置前必须验证账号归属（邮箱/短信一次性令牌、旧密码或强安全问题）；重置令牌一次性、短有效期、绑定账号与会话。
- **口令生成**：初始口令使用密码学安全随机源（`random_bytes`/`random_int`）生成高熵值，禁止 `rand()` 小空间数字；首次登录强制改密。
- **验证码与限速**：验证码校验后立即失效（无论成败），服务端轮换；登录/重置按账号+IP+设备限速并锁定异常尝试。
- **检测**：同一账号短时间内触发多次找回、同一会话多次登录尝试但只取一次验证码、来自同一出口对 5 位数字口令的密集枚举；结合邮件通知与用户告警。
