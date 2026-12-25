---
id: web-generic-auth-captcha-cookie-nonempty-skip-bruteforce
title: zzzcms 后台登录验证码仅在 adminname Cookie 为空时读取：Set-Cookie 名泄露前缀，置为非空即可无验证码爆破口令
type: scenario
domain: web
path: web/generic/auth
technique: captcha-adminname-cookie-nonempty-skip-bruteforce
tags:
- php
- zzzcms
- captcha
- cookie
- auth-bypass
- brute-force
- login
- set-cookie
cve: []
severity: high
confidence: high
affected_versions: 1.7.5
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1217
  verified_at: '2026-12-14T05:26:59+08:00'
  notes: 已对照原文与19张截图核对：login.php三元判断、Set-Cookie泄露zzz920_前缀、Intruder 302命中均一致；已按截图修正实测描述（code=xhhc请求未携带adminname Cookie，成功登录请求携带zzz920_adminname=1且无验证码字段）；近邻卡为删除Cookie与session未初始化场景，非同一链
url: /docs/web/generic/auth/web-generic-auth-captcha-cookie-nonempty-skip-bruteforce/
draft: false
kb_aliases:
- adminname cookie 验证码绕过
- cookie 非空跳过验证码
- zzzcms 验证码绕过
- Set-Cookie 名推断 cookie 前缀
- 后台无验证码爆破
---

## 一句话结论

zzzcms 后台登录只有在 `get_cookie('adminname')` 为空时才读取提交的验证码，非空时 `$code` 保持空值且后续校验放行；登录尝试的响应会种下带配置前缀的 `zzz920_adminpass`/`zzz920_adminname` Cookie，泄露 Cookie 命名规则，攻击者携带 `zzz920_adminname=任意非空值` 即可跳过验证码，对后台口令进行无验证码字典爆破，直至返回 302 登录成功。

## 原理

- **验证码读取被客户端状态控制**：`admin371/login.php` 的 `loginon` 分支中写有 `get_cookie('adminname')=='' ? $code=getform('code','post','code') : '';`——只有 adminname Cookie 为空时才读取 POST 的 `code`；Cookie 非空时 `$code` 为空，后续验证码校验对空值不拦截。原文实测：先提交 `adminpass=111111&code=xhhc` 的请求，响应 200 且 `Set-Cookie: zzz920_adminpass=1`（暴露带前缀 Cookie 名与弱口令判定 oracle）；随后携带 `zzz920_adminname=1`（任意非空值）、请求体不再带验证码字段，用正确口令提交即返回 302 并种下 `zzz920_admintime`，说明非空 adminname Cookie 使验证码分支不执行、登录成功。
- **Cookie 名从响应泄露**：`get_cookie()` 读取的是带配置前缀的真实 Cookie（本例 `zzz920_`）。登录逻辑根据提交口令是否命中弱口令数组 `$lowpass` 执行 `set_cookie('adminpass','1')` 或 `set_cookie('adminpass','0')`，响应 `Set-Cookie` 中出现 `zzz920_adminpass`（同响应还有 `zzz920_adminname=admin`），据此可知 adminname 对应的 Cookie 名为 `zzz920_adminname`，攻击者可自行构造。
- **为什么构成完整绕过**：服务端没有“验证码必须存在且非空”的强制校验，是否校验取决于攻击者可控的 Cookie 状态；同时响应把内部 Cookie 前缀与名称暴露给客户端，使伪造条件变得可发现。
- **附带信息泄露**：`adminpass=1/0` 这一 Cookie 本身是“提交口令是否属于常见弱口令列表”的判定 oracle，可在不登录的情况下判断口令弱度。
- **危害**：验证码这一防爆破手段完全失效，后台管理员口令可被字典/Intruder 持续尝试，原文在第 4 条请求即命中口令并拿到 302 跳转。

## 触发条件

- 目标为 PHP CMS（原文 zzzcms 1.7.5），后台登录页可达。
- 登录代码以 `get_cookie('adminname')` 是否为空作为是否读取/校验验证码的条件，且对空 `$code` 不强制拒绝。
- 响应会种下带前缀的 Cookie 或存在其他方式推断出 adminname Cookie 的真实名称。
- 后台无账号锁定、IP 限速或失败次数阈值（或限速可绕过）。

## 利用步骤

1. 向登录接口发送一次普通登录请求，观察响应 `Set-Cookie` 中的带前缀 Cookie 名（如 `zzz920_adminpass`、`zzz920_adminname`），推断 adminname Cookie 的完整名称。
2. 携带 `Cookie: zzz920_adminname=admin`（任意非空值即可），验证码随意填写或不填，提交错误口令：若响应为「用户名或密码错误」而非「验证码错误」，说明验证码校验已被跳过。
3. 保持该 Cookie，用 Burp Intruder/脚本对 `adminpass` 跑字典；按状态码 302 与 `Location: /admin371/` 判定成功登录。
4. 登录后可继续利用后台功能（文件读取等，见关联卡）。

## PoC

```http
# 1) 普通登录尝试：响应 Set-Cookie 泄露带前缀的 cookie 名
POST /admin371/login.php?act=loginon HTTP/1.1
Content-Type: application/x-www-form-urlencoded

adminname=admin&adminpass=test&code=xxxx
# 响应 Set-Cookie: zzz920_adminpass=0; zzz920_adminname=admin; ...

# 2) 伪造 adminname cookie 为非空，验证码填错也不再校验
POST /admin371/login.php?act=loginon HTTP/1.1
Cookie: zzz920_adminname=admin
Content-Type: application/x-www-form-urlencoded

adminname=admin&adminpass=111111&code=xhhc
# 响应：登录失败，用户名或密码错误（不是“验证码错误”）→ 校验分支被跳过

# 3) Intruder 对 adminpass 跑字典，命中返回 302 + Location /admin371/
```

说明：Cookie 前缀与字段名以目标配置为准；原文以 Burp 截图证明第 2 步响应文案变化与第 3 步 302 命中。

## 变体与关联

- 同族手法：[[web-generic-auth-captcha-cookie-missing-skip]]（删除 Cookie/验证码字段使校验分支不执行）、[[web-generic-auth-captcha-unset-session-empty-bypass]]（PHP session 未初始化 + 空值弱比较通过）。本卡差异是反向利用——把客户端可控状态置为“非空”让服务端不读取验证码，并多一步从 Set-Cookie 泄露带前缀 Cookie 名。
- 同文章弱点：验证码只在请求生成接口时刷新、不刷新不过期，同一验证码可重放（已由 [[web-generic-auth-captcha-client-refresh-session-reuse]] 覆盖）。
- 变体：响应回显验证码明文、验证码与用户名弱绑定、固定验证码等，可进一步降低爆破成本。
- 边界：服务端无条件校验验证码并要求 `code` 非空、Cookie 名无法推断、或登录有严格限速/锁定时，本手法失效或需结合限速绕过。

## 检测与防御

- 验证码校验无条件执行：不依赖任何客户端 Cookie/参数是否为空，缺失验证码字段直接拒绝；答案只存服务端会话、一次性、用后销毁。
- 不要把内部 Cookie 前缀、弱口令判定等状态通过 `Set-Cookie` 暴露给未认证用户；Cookie 名不应携带可被推断的安全语义。
- 登录防护：账号+IP+设备维度限速、失败锁定、验证码升级与告警，使单点绕过不足以支撑爆破。
- 检测：同一来源短时间大量登录尝试；同一会话/来源从未请求验证码图片却持续提交登录；响应从「验证码错误」变为「用户名或密码错误」的探测行为。
