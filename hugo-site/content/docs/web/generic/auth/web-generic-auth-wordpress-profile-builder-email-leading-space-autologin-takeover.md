---
id: web-generic-auth-wordpress-profile-builder-email-leading-space-autologin-takeover
title: WordPress Profile Builder 注册邮箱前导空格：校验用 trim 而查重用原值，自动登录再 trim 命中已有账号接管（CVE-2024-6695）
type: scenario
domain: web
path: web/generic/auth
technique: email-trim-parser-differential-autologin-account-takeover
tags:
- web
- php
- wordpress
- auth-bypass
- parser-differential
- trim
- account-takeover
- cve-2024-6695
cve:
- CVE-2024-6695
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1112
  verified_at: '2026-12-13T03:42:42+08:00'
  notes: 已对照原文全文核对，wppb_check_email_value 与 wppb_log_in_user 代码及 PoC 响应一致；原文无图片；原文未标注受影响版本故未填
url: /docs/web/generic/auth/web-generic-auth-wordpress-profile-builder-email-leading-space-autologin-takeover/
draft: false
kb_aliases:
- 邮箱前导空格注册绕过
- 注册邮箱 trim 校验与原值查重不一致
- Profile Builder 自动登录账号接管
- 注册解析差异账号接管
- autologin uid _wpnonce 登录
- CVE-2024-6695 账号接管
---

## 一句话结论

WordPress Profile Builder 插件在注册表单里先用 `is_email(trim($email))` 校验邮箱合法性，却用未 trim 的原始值去数据库查“邮箱是否已存在”；给已存在的目标邮箱加一个前导空格提交，即可通过合法性校验且查重查不到，插件误判注册成功后进入“注册后自动登录”逻辑，该逻辑再用 `trim(sanitize_email(...))` 规范化邮箱去 `get_user_by('email')`，正好命中真实存在的目标账号（如管理员）并签发 autologin nonce——攻击者从注册响应中取出带 `uid` 与 `_wpnonce` 的跳转链接访问即可被 `wp_set_auth_cookie` 设为该账号，未认证接管包括管理员在内的任意已知邮箱账号。

## 原理

- **第一处差异（格式校验 vs 查重）**：`wppb_check_email_value` 中 `is_email(trim($request_data['email']))` 对 trim 后的值做格式校验，`" admin@site.com"` trim 后合法通过；随后查重用 `SELECT * FROM wp_users WHERE user_email = %s` 直接绑定 `$request_data['email']` 原值，带前导空格的字符串查不到任何行，插件据此认为邮箱未被占用，继续注册流程。校验与查重不在同一数据表示上做，这是整个漏洞的起点。
- **第二处差异（注册结果 vs 成功分支）**：实际建号时邮箱会经 WordPress 用户创建流程规范化并做唯一性检查，带空格的地址要么因规范化后与已有账号冲突而建号失败，要么即使建号也因数据库中带空格而不会被后续 trim 后的查询命中；两种情况下插件都未正确中断，仍按“注册成功”执行自动登录分支。
- **第三处差异（自动登录再规范化）**：开启“注册后自动登录”时调用 `wppb_log_in_user`，其中 `get_user_by('email', trim(sanitize_email($_POST['email'])))` 再次 trim + sanitize，得到不带空格的真实邮箱，正好命中已存在的目标账号，取得其 `$user->ID`。
- **nonce 签发与消费**：`wp_create_nonce('autologin-'.$user->ID.'-'.(int)(time()/60))` 生成绑定用户 ID 与当前分钟的一次性 nonce，拼进返回给浏览器的跳转 `...?autologin=true&uid=<ID>&_wpnonce=<nonce>`；挂在 `init` 钩子上的 `wppb_autologin_after_registration` 校验 nonce（接受当前或前一分钟）后直接 `wp_set_auth_cookie($uid)`，不再要求任何密码。nonce 明文回显在注册响应里，攻击者无需邮箱收件权限即可拿到。
- **为什么成立**：同一输入在三条代码路径上被以三种方式规范化（trim 后 / 原值 / trim+sanitize 后），校验结论与业务决策不基于同一表示，攻击者只需选择一个“仅在某一表示下合法/不存在”的输入，即可让每一层判断都朝有利方向走——这是解析差异（parser differential）在业务逻辑上的典型形态。
- **边界**：`wppb_log_in_user` 在当前已登录、开启邮箱确认（emailConfirmation=yes）、或 `$_POST['email']` 为空时提前返回，因此必须“注册后自动登录”开启且邮箱确认关闭，才会生成带 nonce 的跳转；nonce 有效期约两分钟，需及时使用。

## 触发条件

1. 站点启用 Profile Builder 注册表单（如含 `[wppb-register]` shortcode 的页面/文章）且允许匿名访问。
2. 后台“注册后自动登录”（login_after_register）为 Yes，且邮箱确认（emailConfirmation）未开启。
3. 攻击者知道目标账号的邮箱（管理员邮箱常可从作者页、邮件通知或公开信息获取），且该邮箱在 wp_users 中已存在。
4. 目标插件版本存在该逻辑缺陷（对应 CVE-2024-6695）。

## 利用步骤

1. 找到站点注册表单页面，按正常流程填表并抓取 registration 的 multipart POST。
2. 把 `email` 字段改为目标邮箱前加一个空格（如 `" admin@example.com"`），其余必填字段正常。
3. 提交并观察响应：自动登录开启时，响应体/跳转里会出现类似 `3;url=http://host/page/?autologin=true&uid=1&_wpnonce=xxxxxxxxxx` 的地址（uid 为目标账号 ID，uid=1 即管理员）。
4. 直接访问该地址（或自行请求 `/?autologin=true&uid=<ID>&_wpnonce=...`），服务端校验 nonce 后下发认证 Cookie。
5. 以目标账号（如管理员）身份登录成功，完成账号接管。

## PoC

```
POST /<注册页路径>/ HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----b

------b
Content-Disposition: form-data; name="email"

 admin@example.com
------b
Content-Disposition: form-data; name="username"

attacker
------b
Content-Disposition: form-data; name="password"

Passw0rd!
------b--
```

响应中的跳转（nonce 由响应直接给出，无需爆破）：

```
3;url=http://target/<注册页>/?autologin=true&uid=1&_wpnonce=7f0d2c68db
```

访问该 URL 即获得 uid=1 的登录态。

## 变体与关联

- 任意能被 `trim()` 去除的字符（前导/尾随空格、制表符 `\t`、`\0`、`\x0B` 等）且 `is_email(trim(x))` 仍合法，都可作为差分输入。
- 通用模式：同一邮箱在“格式校验 / 查重 / 二次读取”三处分别使用 trim 后值、原值、trim+sanitize 值；任一处与其他处不一致即可能绕过。审计时搜索 `trim(`、`sanitize_email(` 混用，以及同一参数在请求内多次取值的位置。
- 与“参数名前导空格解析差异”类问题不同：那类利用的是 PHP 把表单参数名中的前导空格转成下划线；本卡利用的是参数**值**在业务代码中被不同方式规范化。
- 与“短信验证码未绑定手机号”“重置流程 step 可跳步”等账号接管思路同属一类：服务端在不同步骤对同一身份的判定不一致。

## 检测与防御

- 升级到修复该 CVE 的插件版本。
- 输入边界统一规范化：入口处对邮箱做一次 `trim()`（必要时小写化），此后校验、查重、建号、自动登录全部使用该规范化值，禁止再次直接读取原始 POST。
- 关闭“注册后自动登录”或开启邮箱确认，使未验证邮箱无法触发自动登录；若必须保留，autologin nonce 不应对注册响应回显，或绑定一次性会话。
- 监控注册接口中邮箱字段带前导/尾随空白的请求，以及注册请求后紧随 `autologin=...&uid=...&_wpnonce=...` 访问的日志序列，并对管理员会话的 IP/UA 突变告警。
