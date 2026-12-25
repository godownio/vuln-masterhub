---
id: defense-detection-avideo-loginwordpress-sso-identity-lint-detect-mitigate
title: 外部认证同名选号三段式（AVideo LoginWordPress）静态检测与排查：sso_identity_lint 按 external_auth → username_lookup → no_pass_login 三段匹配 PHP 登录插件，配合 externalOptions/emailVerified/日志 IOC 与临时封堵
type: scenario
domain: defense
path: defense/detection
technique: avideo-loginwordpress-sso-identity-lint-detect-mitigate
tags:
- defense
- detection
- sast
- avideo
- loginwordpress
- wordpress
- sso
- auth-bypass
- cve-2026-145051
cve:
- CVE-2026-145051
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
affected_versions: AVideo < 29.9.0（LoginWordPress 插件路径；29.9.0 修复后插件标记 DEPRECATED）
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:30:34+08:00'
  notes: 已对照原文与图 01/16/44/46 核对：CVE-2026-145051、GHSA-9wm7-g9h5-92xq、AVideo < 29.9.0、修复提交 32290391b9ae、29.9.0 标 DEPRECATED、机制、步骤、实测响应与矩阵输出一致。
url: /docs/defense/detection/defense-detection-avideo-loginwordpress-sso-identity-lint-detect-mitigate/
draft: false
kb_aliases:
- AVideo LoginWordPress 检测
- sso_identity_lint.py
- SSO 同名选号三段式静态扫描
- LoginWordPress 认证绕过排查
- AVideo 认证绕过 加固
- CVE-2026-145051 检测
- 外部认证 同名账号 静态检测
- LoginWordPress login(true) 检测
---

## 一句话结论

针对 AVideo LoginWordPress 同名账户认证绕过（CVE-2026-145051）及同型「外部认证 + 站内选号 + 无本地密码登录」三段式 SSO 插件，可用静态扫描 + 库/日志 IOC + Web 层封堵做检测与缓解：`sso_identity_lint.py` 对 PHP 登录插件按 `external_auth`（向外部站请求用户信息的调用）、`username_lookup`（用请求里的用户名字符串查/建本地账号）、`no_pass_login`（`login(true)` 之类跳过本地密码的调用）三段命中即 HIT——29.8.0 插件返回 `[HIT]`（`$WPAPI = $wpSite . 'wp-json/wp/v2/users/me'`、`$users_id = User::createUserIfNotExists($user, ...)`、`$userObject->login(true, false, true)`），29.9.0 因出现 `getBoundUserId`/`externalOptions` 绑定标记返回 `[OK]`。排查面：`plugins` 表 `dirName='LoginWordPress'` 且 `customWordPressSite` 非空、`users.externalOptions` 绑定、`users.emailVerified` 异常 0→1、日志 `LoginWordPresslogin: success` 与 `_session_regenerate_id` 的 script 为 `/plugin/LoginWordPress/view/login.json.php`。

## 原理

- **三段式模式**：外部认证成功（向 WP `/wp-json/wp/v2/users/me` 发 Basic 请求并返回 `id`）→ 用请求中的 `WPuser` 字符串在本地 `users` 表选号（`createUserIfNotExists`/`find`）→ `login(true, false, true)` 跳过本地密码。检测点就是这三段同时存在且缺绑定校验；三段式不限于 AVideo，可迁移到其他「外部认证 + 站内选号」的 PHP 登录插件。
- **静态扫描规则（sso_identity_lint.py）**：对插件目录递归读 PHP 源码，匹配三类证据——`external_auth`：`wp-json/wp/v2/users/me`（或外部用户信息 API 调用）；`username_lookup`：`createUserIfNotExists($user, ...)` / `find($user, ...)` 用请求参数选号；`no_pass_login`：`login(true, ...)` 传 `$noPass=true`；另要求缺少绑定标记（`getBoundUserId` / `externalOptions` / `loginWordPressUser`），命中即 `[HIT]` 并输出来源文件与行号；29.9.0 目录因存在 `getBoundUserId` / `externalOptions` 标记返回 `[OK]`。
- **实测输出**：`python3 sso_identity_lint.py <AVideo-29.8.0 插件目录>` → `[HIT] .../plugin/LoginWordPress`，列出 `external_auth: .../LoginWordPress.php:104: $WPAPI = $wpSite . 'wp-json/wp/v2/users/me';`、`no_pass_login: .../LoginWordPress.php:160: $userObject->login(true, false, true);`、`username_lookup: .../LoginWordPress.php:153: $users_id = User::createUserIfNotExists($user, $pass, $name, $email, $photoURL, false, true);`、`request_source: .../view/login.json.php:19: $resp = LoginWordPress::login($_POST['WPuser'], $_POST['WPpass']);`、`reason: external auth success + username-based account selection + login() without a local password; no binding marker`。
- **库侧 IOC**：`plugins` 表 `dirName='LoginWordPress'` 且 `object_data` 里 `customWordPressSite` 非空（插件在用）；`users.externalOptions` 是否含 `loginWordPressUser` 绑定（无绑定的旧账号可被同名接管）；`users.emailVerified` 被异常从 0 置 1（`createUserIfNotExists` 命中已有同名行时会 `setEmailVerified(1)`，攻击后的 `admin` 行为 `1 admin 1 1 a`）。
- **日志侧 IOC**：AVideo 日志 `AVideoLog::DEBUG: LoginWordPresslogin: success <user> ... SCRIPT_NAME: /plugin/LoginWordPress/view/login.json.php`、`Update user user=<user> ...`（调用栈落在 `LoginWordPress.php:153 createUserIfNotExists`）、`_session_regenerate_id` 的调用栈落在 `LoginWordPress.php:160 login`；三条连起来即「外部认证成功 → 命中站内同名行 → 站内免密建会话」。
- **响应侧信号**：入口 `POST /plugin/LoginWordPress/view/login.json.php` 返回 `{"isLogged":true,"isAdmin":true,...}` 而请求里只有 `WPuser`/`WPpass`（WP 应用密码），没有 AVideo 站内密码；`/admin/` 带 cookie 200、无 cookie 302。
- **临时缓解（拿不到补丁时）**：Web 层拒绝 `/plugin/LoginWordPress/view/login.json.php` 或删除 `plugin/LoginWordPress` 目录；清空 `plugins` 行 `customWordPressSite`（实测把 `status` 改成 `inactive` 后同一请求仍成功，因为入口未检查 `getObjectDataIfEnabled()` 返回值、`getDataObject()` 也不看 `status`）；不要依赖 `customWordPressSiteSavePassword=false`（实测不缓解）；必须保留 WP SSO 时临时关闭 WP 自助注册并限制应用密码（降低攻击面，不是修复）。
- **边界**：静态扫描依赖特征字符串，换变量名/封装（如 `login(1, ...)`、间接调用）需人工复核；29.9.0 修复后仍存在「禁用插件也照样建号绑定新用户」的尾巴（端点没关）；扫描工具只做三段式模式识别，不替代动态验证。

## 触发条件

- 防守方要排查/加固部署了 AVideo 且有 WordPress SSO 插件（LoginWordPress）的站点，或审计其他「外部认证→本地选号→免密 login」的 PHP 登录插件。
- 能读取插件目录源码并运行 Python 3 脚本；或能查询 AVideo 数据库（`plugins`/`users` 表）与日志。
- 待检测 / 被加固目标为 AVideo < 29.9.0，插件启用且 `customWordPressSite` 非空。

## 利用步骤

1. 把插件目录传给 `sso_identity_lint.py` 扫描（`python3 sso_identity_lint.py /path/to/AVideo/plugin/LoginWordPress`），`[HIT]` 表示三段式命中且无绑定标记；`[OK]` 表示存在 `getBoundUserId`/`externalOptions` 绑定标记。
2. 对 `[HIT]` 的站点查库确认插件在用与未绑定状态：`SELECT id,uuid,status,dirName,object_data FROM plugins WHERE dirName='LoginWordPress';` 与 `SELECT id,user,externalOptions FROM users WHERE user='admin';`（29.9.0 修复前 `admin.externalOptions` 为 NULL）。
3. 查 `users.emailVerified` 是否异常 0→1、日志是否出现 `LoginWordPresslogin: success` 及 `_session_regenerate_id` 的 script 为 `/plugin/LoginWordPress/view/login.json.php`。
4. 临时处置：Web 层拒绝 `/plugin/LoginWordPress/view/login.json.php` 或删插件目录；清空 `plugins.object_data` 里的 `customWordPressSite`；不要只改 `status='inactive'` 或依赖 `savePassword=false`。
5. 根治：升级 AVideo >= 29.9.0（绑定 WordPress 用户 id）；升级前保持 WP 自助注册关闭、应用密码受限。

## PoC

静态扫描输出（29.8.0 插件目录）：

```
$ python3 sso_identity_lint.py /opt/avlab/AVideo-29.8.0/plugin/LoginWordPress
[HIT] /opt/avlab/AVideo-29.8.0/plugin/LoginWordPress
  external_auth: .../LoginWordPress.php:104: $WPAPI = $wpSite . 'wp-json/wp/v2/users/me';
  no_pass_login: .../LoginWordPress.php:160: $userObject->login(true, false, true);
  username_lookup: .../LoginWordPress.php:153: $users_id = User::createUserIfNotExists($user, $pass, $name, $email, $photoURL, false, true);
  request_source: .../view/login.json.php:19: $resp = LoginWordPress::login($_POST['WPuser'], $_POST['WPpass']);
  reason: external auth success + username-based account selection + login() without a local password; no binding marker
```

排查 SQL / 日志关键字（示意）：

```sql
SELECT id,user,externalOptions,emailVerified FROM users WHERE user='admin';   -- 是否无绑定、emailVerified 是否被置 1
SELECT id,uuid,status,dirName,object_data FROM plugins WHERE dirName='LoginWordPress';
```

```
LoginWordPresslogin: success admin ... SCRIPT_NAME: /plugin/LoginWordPress/view/login.json.php
Update user user=admin ... LoginWordPress.php:153 createUserIfNotExists
_session_regenerate_id ... LoginWordPress.php:160 login
```

## 变体与关联

- 攻击链与漏洞原理见 [[web-generic-auth-avideo-loginwordpress-same-username-sso-account-takeover]]。
- 同型三段式判断可迁移到其它外部认证（OAuth/OIDC/SAML/LDAP 代理）插件：凡「外部认证成功 → 用请求中的用户名/邮箱字符串选本地账号 → `login(true)` / 跳过本地密码」且无「外部用户 id 与本地账号绑定」标记的，都值得按 `sso_identity_lint` 的规则人工复核。
- 固定的绑定值 `scheme://host[:port]path:wpUserId`（如 `http://192.168.204.127:18080:4`）与 `externalOptions` 键 `loginWordPressUser` 是 29.9.0 的判定标记；修复后禁用插件仍会为新 WP 用户建号绑定（端点没关闭）。
- 边界：工具为静态字符串/模式匹配，`[OK]` 不等于绝对安全（可先动态复核），`[HIT]` 也需人工确认数据流（是否真用请求参数选号）。

## 检测与防御

- **静态检测**：`sso_identity_lint.py` 三段式规则（`external_auth` / `username_lookup` / `no_pass_login`，缺绑定标记即 HIT）；同类站点批量巡检时先扫插件目录再查库。
- **日志检测**：`LoginWordPresslogin: success` + `Update user user=...` + `_session_regenerate_id` 落在 `/plugin/LoginWordPress/view/login.json.php`；同一 `WPuser` 反复登录失败/成功；管理员账号 `emailVerified` 0→1。
- **数据库检测**：`plugins` 表 `dirName='LoginWordPress'` 且 `customWordPressSite` 非空；`users.externalOptions` 为空/无 `loginWordPressUser` 绑定的管理员账号为高风险；`emailVerified` 异常变更。
- **临时缓解**：Web 层封 `/plugin/LoginWordPress/view/login.json.php` 或删除插件目录；清空 `customWordPressSite`；勿依赖 `status='inactive'` 或 `savePassword=false`；关闭 WP 自助注册、限制应用密码。
- **根治**：升级 AVideo >= 29.9.0（`externalOptions` 绑定 WP 用户 id + `UserAccountMutationLock` + legacy 校验），或停用/移除 LoginWordPress 插件（29.9.0 已标 DEPRECATED）。
