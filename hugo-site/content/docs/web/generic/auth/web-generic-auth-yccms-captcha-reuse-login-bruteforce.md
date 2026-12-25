---
id: web-generic-auth-yccms-captcha-reuse-login-bruteforce
title: YCCMS 3.4 登录验证码只校验一次且不刷新：同一会话复用验证码配合 Burp Intruder 爆破 admin 口令（响应 2/1 判定）
type: scenario
domain: web
path: web/generic/auth
technique: yccms-captcha-reuse-bruteforce
tags:
- php
- yccms
- cms
- captcha
- brute-force
- login
- auth
cve: []
severity: medium
confidence: medium
affected_versions: YCCMS v3.4
status: verified
created: '2021-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V894
  verified_at: '2026-11-17T07:16:37+08:00'
  notes: 已对照原文与截图核对：img19 登录页含图片验证码；img20/21 Burp Intruder 对 /yccms/admin/?a=login&m=ajaxLogin 发送 user=admin&pass=<字典>，响应体分别为 2（成功）与 1（失败），与原文『验证成功响应 2 / 失败响应 1』一致；文章仅简述『验证码只验证一次，之后不再刷新』，卡内已标 confidence medium 并据此阐述，未夸大截图证据。affected_versions 按原文 v3.4 源码包设置。判重：与既有一卡通版 web-generic-auth-captcha-client-refresh-session-reuse（客户端触发刷新、mallKaptcha 案例）机制相近，但本卡为 YCCMS 特有 ajaxLogin 端点/2-1 响应判定且来源不同，按产品化并列保留，dedup 判 related、dup-scan 无 pair。未复现。
url: /docs/web/generic/auth/web-generic-auth-yccms-captcha-reuse-login-bruteforce/
draft: false
kb_aliases:
- YCCMS 验证码绕过
- 验证码只验证一次
- YCCMS 暴力破解
- ajaxLogin 爆破
- 响应 2 成功 1 失败
---

## 一句话结论

YCCMS 3.4 后台登录的图片验证码只在首次提交时校验、之后不再刷新也不与会话一次性绑定，同一会话可以用同一个验证码继续提交登录请求；`/admin/?a=login&m=ajaxLogin` 返回体 `2` 表示账号口令正确、`1` 表示失败，配合 Burp Intruder 即可对默认账号 `admin` 做字典爆破并拿到后台口令。

## 原理

- **验证码生命周期缺陷**：服务端在第一次登录尝试时校验验证码后没有立即作废/轮换，后续请求继续用同一会话中的验证码值即可通过校验（原文表述为"验证码只验证一次，之后就不再刷新"）。
- **可区分的登录响应**：`ajaxLogin` 的处理结果直接写在响应体里——成功返回 `2`，失败返回 `1`；这给了爆破明确的判定谓词，无需依赖跳转或页面差异。
- **默认账号**：YCCMS 默认管理员为 `admin/admin`，多数部署不会修改，爆破字典只需围绕弱口令即可命中。
- **为什么可行**：验证码本应作为"每次尝试都需重新识别"的反自动化措施；复用后其防护价值归零，攻击者只需一次人工识别即可无限重放；服务端也没有登录失败次数限制/锁定。
- **利用条件**：目标登录页可访问；攻击者能维持同一 PHPSESSID；用户名已知（默认 admin）。

## 触发条件

- 目标为 YCCMS v3.4（原文标注）。
- 后台登录接口 `/admin/?a=login&m=ajaxLogin` 可达，验证码机制存在但只校验一次。
- 目标未限制登录失败次数/未做账号锁定，或限制远高于字典规模。
- 使用默认或可猜的管理员用户名（如 `admin`）。

## 利用步骤

1. 打开后台登录页，输入任意账号、口令与当前验证码提交一次（完成验证码校验）。
2. Burp 抓取 `/admin/?a=login&m=ajaxLogin` 请求，确认 body 含 `user`、`pass`（验证码已通过首次校验）。
3. 将 username 固定为 `admin`、password 设为字典变量，发送到 Intruder Sniper 模式。
4. 按响应体过滤：长度为 1 且内容 `1` 为失败，内容 `2` 为成功。
5. 命中后使用该口令登录后台；若默认 `admin/admin` 未改则直接命中。
6. 登录后按后台功能继续利用（文件管理/模板编辑等）。

## PoC

```http
POST /yccms/admin/?a=login&m=ajaxLogin HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<同一会话>

user=admin&pass=admin1
```

响应判定：正确口令 → body `2`；错误口令 → body `1`（原文截图）。用 Burp Intruder 对 `pass` 变量爆破，固定同一 PHPSESSID 与已校验的验证码。

## 变体与关联

- 其他"验证码只在首次/客户端校验""验证码可重复使用""验证码不随会话刷新"的登录接口均可套用同一爆破方法。
- 无验证码但有响应差异（状态码/长度/文案）的登录爆破同理（库内已有通用登录爆破卡）。
- 若验证码可被 OCR/固定值，也可先做验证码识别再爆破。

## 检测与防御

- 检测：同一 PHPSESSID 短时间内大量 `ajaxLogin` 请求且验证码参数不变；单一用户名多口令尝试；响应 `1/2` 高频交替。
- 防御：验证码一次性使用，校验后立即失效并刷新；验证码绑定会话与时间窗口；登录失败计数 + 延迟/锁定 + IP/账号双维度限速；强制管理员使用强口令并修改默认账号；对异常登录行为告警。
