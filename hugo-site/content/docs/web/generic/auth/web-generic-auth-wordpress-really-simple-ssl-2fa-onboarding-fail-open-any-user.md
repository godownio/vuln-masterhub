---
id: web-generic-auth-wordpress-really-simple-ssl-2fa-onboarding-fail-open-any-user
title: WordPress Really Simple SSL 插件 2FA onboarding 鉴权失败不中止：任意 user_id 进入 token 校验并爆破接管（CVE-2024-10924）
type: scenario
domain: web
path: web/generic/auth
technique: fail-open-nonce-check-2fa-onboarding-token-bruteforce-any-user-login
tags:
- web
- wordpress
- php
- plugin
- rest-api
- auth-bypass
- 2fa
- nonce
- fail-open
- bruteforce
- account-takeover
- cve-2024-10924
cve:
- CVE-2024-10924
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T04:57:43+08:00'
  notes: 已对照原文全文核对（无图）；根因、路由名、token 生成与 15 分钟 TTL、wp_hash salt 回显与限制条件均与原文一致；原文未明确受影响版本区间，未填 versions 符合规则；无比赛名与泄漏字段；未做端到端验证（原文当时无可用 PoC）
url: /docs/web/generic/auth/web-generic-auth-wordpress-really-simple-ssl-2fa-onboarding-fail-open-any-user/
draft: false
kb_aliases:
- CVE-2024-10924
- Really Simple SSL 认证绕过
- Really Simple Security 认证绕过
- validate_email_setup 任意用户登录
- check_login_and_get_user 返回值未校验
- WordPress 2FA onboarding 绕过
- rsssl two factor on board api
---

## 一句话结论

WordPress 插件 Really Simple SSL（Really Simple Security）的 2FA onboarding REST 接口 `validate_email_setup` 在调用 `check_login_and_get_user()` 校验 `user_id` 与 `login_nonce` 后，既不检查返回值也不中止流程，直接用请求参数里的 `user_id` 继续做 email token 校验；未认证攻击者用任意无效 nonce 即可跳过登录态校验，再借 onboarding 接口为目标用户生成 8 位数字 token，在 15 分钟有效期内爆破（或结合 wp-config 泄露离线匹配 hash），最终以任意用户（如管理员）身份登录。

## 原理

- `check_login_and_get_user(int $user_id, string $login_nonce)` 在 `verify_login_nonce` 失败时返回一个 `WP_REST_Response` 错误对象，而不是抛异常、返回 `false` 或直接终止请求；调用方必须自己判断返回值是否合法。
- `validate_email_setup`（`security/wordpress/two-fa/class-rsssl-two-factor-on-board-api.php`）把返回值赋给 `$user` 后完全不使用，直接以 `$parameters->user_id` 继续执行 `validate_token($parameters->user_id, sanitize_token($parameters->token))`。因此 nonce 校验处于 fail-open 状态：失败路径没有强制中断，`user_id` 完全由攻击者控制。
- 同文件的 `verify_2fa_code_totp`、`skip_onboarding` 也调用同一 checker，但后续使用 `$user->id`；nonce 无效时取不到真实用户，传给 `authenticate_and_redirect()` 的用户为空，所以不可利用。唯独 `validate_email_setup` 不依赖 `$user`，成为唯一可利用入口。
- token 由 `generate_token()` 生成：`get_code()` 产生 8 位数字，`update_user_meta` 写入 `wp_hash($token)`（md5 + salt，salt 来自 wp-config 中的常量如 NONCE_SALT 等），有效期 15 分钟。
- `generate_token()` 被 `resend_email_code` 和 `start_email_validation` 调用；后者可经 onboarding 路由 `save_default_method_email` / `save_default_method_email_profile`（`set_profile_email`、`set_as_email`）触发，攻击者可对任意 `user_id` 生成新 token，且 `set_as_email` 会把 hash 后的 token 回显到页面。
- 攻击链完整成立：为任意 `user_id` 生成 token → 用无效 nonce 调 `validate_email_setup` 逐值校验 → 命中后 `authenticate_and_redirect($parameters->user_id, $parameters->redirect_to)` 写入登录 Cookie 并跳转，即获得目标账户会话。

## 触发条件

- 目标安装受影响版本的 Really Simple SSL / Really Simple Security 插件（原文分析环境为 9.0.0），2FA onboarding REST 接口可达。
- 站点启用 email 作为 2FA 手段（`provider=email` 才会进入 token 校验分支）。
- 攻击者能确定或枚举目标 `user_id`（管理员通常为 1）。
- token 为 8 位数字、TTL 15 分钟：纯在线爆破约需 10^8 次请求，需高并发/分布式并抢在过期前完成；若同时拿到 wp-config.php（salt 已知）及 token hash，可离线匹配后回到接口验证。

## 利用步骤

1. 请求 `/wp-json/` 索引，确认插件 REST 命名空间与 `two_fa` 路由（`save_default_method_email`、`validate_email_setup`）存在。
2. 调 `save_default_method_email`（或 `save_default_method_email_profile`），传目标 `user_id`、任意 `login_nonce`、`provider=email`，触发 `start_email_validation` → `generate_token()`，为该用户写入新 token（15 分钟有效）；响应可能包含 token 的 hash。
3. 对 `validate_email_setup` 提交 `user_id=<目标>`、`provider=email`、`token=<候选值>`、任意 `login_nonce`；nonce 无效不会阻断流程。
4. 按响应区分成败：失败为 401 + invalid code 文案；成功为重定向并下发 `wordpress_logged_in_*` Cookie，即已以目标用户身份登录。
5. 若有 wp-config.php 与第 2 步的 hash：本地用同款 md5+salt 枚举 10^8 个 8 位数字匹配 hash（离线、不受 15 分钟窗口约束），命中后回到第 3 步用明文 token 完成登录。
6. 以管理员身份进入后台后，结合主题/插件编辑器等常规途径进一步持久化。

## PoC

参数名取自源码 `Rsssl_Request_Parameters`（`user_id`/`login_nonce`/`provider`/`token`/`redirect_to`），JSON body 或表单形式以实际插件版本为准；路由前缀先经 `/wp-json/` 确认。

```http
# 1. 为任意用户生成 email token（无效 login_nonce 不会中止）
POST /wp-json/<namespace>/two_fa/save_default_method_email HTTP/1.1
Host: target
Content-Type: application/json

{"user_id":1,"login_nonce":"x","provider":"email"}
```

```http
# 2. 用任意无效 nonce 进入 token 校验并爆破 8 位 token
POST /wp-json/<namespace>/two_fa/validate_email_setup HTTP/1.1
Host: target
Content-Type: application/json

{"user_id":1,"login_nonce":"x","provider":"email","token":"00000000","redirect_to":"/wp-admin/"}
```

```text
失败: 401 {"error":"Code was was invalid, try \"Resend Code\""}
成功: 30x + Set-Cookie: wordpress_logged_in_*（以 user_id=1 身份）
```

## 变体与关联

- 变体（根因模式）：PHP 中对象恒为 truthy，鉴权函数返回错误对象而调用方不判断返回值、不 `return`，等价于鉴权直接失效；审查插件时搜索“校验函数的返回值被赋值后从未使用”的模式。
- 变体（离线化）：token hash 回显（`set_as_email`）+ wp-config.php 泄露（备份文件、.svn、配置读取漏洞）= 8 位数字空间离线可穷举，再用明文 token 在线验证一次。
- 变体（任意用户）：`user_id` 来自请求参数而非会话，任何“以参数定位用户、以会话外的 nonce 保护”的 REST 接口都应测试参数替换。
- 关联：[[web-generic-auth-2fa-user-parameter-tampering-code-bruteforce]]（2FA 用户参数篡改 + 验证码爆破）。
- 关联：[[web-generic-auth-wordpress-plugin-pravel-activation-code-bruteforce]]（WP 插件短数字码无速率限制爆破）。
- 关联：[[web-generic-auth-wordpress-rest-route-missing-permission-callback]]（WP REST 鉴权缺失类）。
- 边界：在线 8 位爆破在 15 分钟窗口内需约 10^5 级并发请求速率，资源成本高；未启用 email 2FA 时该链不成立；token 一旦过期需重新生成。

## 检测与防御

- 防御：鉴权失败必须中止。`check_login_and_get_user` 失败返回 `WP_Error`/`false`，调用方必须 `if ( ! $user instanceof WP_User ) { return new WP_REST_Response( ..., 403 ); }`，且后续操作一律使用校验通过的 `$user->ID` 而不是请求参数 `user_id`。
- 防御：token 与用户+登录会话绑定、一次性使用、短 TTL，并对每个 user/IP 限制失败次数（如 5 次失败即作废并要求重新登录）。
- 防御：不要把 token hash 回显到任何响应；8 位数字 token 改为 `random_int` 生成足够长度的随机串；2FA 接口纳入 REST 权限回调统一校验。
- 检测：REST 访问日志中同一 IP 对 `validate_email_setup` 的大量 401；`user_id` 与当前登录会话不匹配的 2FA 请求；先调 `save_default_method_email` 再紧跟高频 `validate_email_setup` 的未认证访问序列。
- 排查：全局搜索插件代码中 `check_login_and_get_user(` 的调用点，核对每个调用是否判断返回值；确认 `validate_email_setup` 等 handler 未直接使用请求参数中的 `user_id` 做敏感操作。
