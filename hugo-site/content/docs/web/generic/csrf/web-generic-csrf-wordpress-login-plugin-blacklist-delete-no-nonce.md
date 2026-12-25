---
id: web-generic-csrf-wordpress-login-plugin-blacklist-delete-no-nonce
title: 某 WordPress 登录安全插件管理页删除 IP 黑/白名单缺 nonce 校验：admin.php 的 GET 参数 bdelid/delid 直接 unset + update_option 写回，跨站 GET 表单即可借管理员会话删除封禁 IP（CVE-2017-12651）
type: scenario
domain: web
path: web/generic/csrf
technique: wordpress-login-plugin-blacklist-delete-no-nonce-csrf
tags:
- web
- csrf
- wordpress
- plugin
- nonce
- admin
- brute-force
- cve-2017-12651
cve:
- CVE-2017-12651
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: < 1.3.6（原文 diff：1.3.5 无 nonce 校验，1.3.6 加入 check_admin_referer）
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:07:55+08:00'
  notes: 已对照原文与图 05-07 核对：CVE-2017-12651、admin.php 后台页 bdelid/delid 在 1.3.5 无 nonce 校验、unset+update_option 写回、1.3.6 加入 check_admin_referer、Burp 生成的 GET CSRF 表单均与原文一致；插件品牌名在标题/别名/id 已匿名（某 WordPress 登录安全插件），正文代码标识保留复现所需；affected_versions 依据原文 diff；dedup 仅 related；未本地复现。
url: /docs/web/generic/csrf/web-generic-csrf-wordpress-login-plugin-blacklist-delete-no-nonce/
draft: false
kb_aliases:
- WordPress 登录插件 CSRF
- bdelid delid CSRF 删除 IP
- 删除 IP 黑名单 CSRF
- CVE-2017-12651
- check_admin_referer 缺失 CSRF
---

## 一句话结论

某 WordPress 登录安全插件（面向 wp-login.php 的限速/黑白名单插件）在 1.3.6 之前对“删除 IP 名单条目”的后台操作不做 nonce/来源校验：加载 `wp-admin/admin.php?page=loginizer_brute_force` 时，只要 `$_GET['bdelid']`（黑名单下标）或 `$_GET['delid']`（白名单下标）存在，就用 `(int)` 取值并 `unset` 对应条目、`update_option` 写回。攻击者页面里一个默认 GET 的跨站表单即可让已登录的 WordPress 管理员删掉指定黑名单/白名单 IP 记录（CVE-2017-12651）；1.3.6 的修复是在两个分支条件上加 `check_admin_referer('loginizer-options')`。

## 原理

- WordPress 后台以登录 Cookie（`wordpress_logged_in_*`）识别管理员；跨站页面发出的请求会自动携带它，服务端只凭 Cookie 认人。
- 插件把删除逻辑挂在后台菜单页的处理流程里：`admin.php?page=loginizer_brute_force` 被访问时，`init.php` 直接判断 `isset($_GET['bdelid'])`（黑名单）/ `isset($_GET['delid'])`（白名单），没有 `check_admin_referer()` / `wp_verify_nonce()`，也没有其它 CSRF Token。
- 取消链：`$delid = (int) lz_optreq('bdelid'); $blacklist = $loginizer['blacklist']; unset($blacklist[$delid]); update_option('loginizer_blacklist', $blacklist);` —— 用整数下标从数组删一项后写回 option，效果持久化；白名单分支同理写 `loginizer_whitelist`。
- 攻击者构造 `action="http://target/wp-admin/admin.php"` 的 GET 表单，隐藏域 `page=loginizer_brute_force`、`bdelid=<下标>`；管理员在登录态下访问或提交，服务端即以管理员身份删除该条目。
- 影响：删除“暴力破解黑名单”里攻击者 IP 的记录，绕过插件的登录封禁继续对 wp-login.php 爆破；也可删除白名单条目破坏管理员的访问策略。
- WordPress 的 nonce 机制（`check_admin_referer($action)` → `wp_verify_nonce($_REQUEST['_wpnonce'], $action)`，期望值取 `wp_hash($i . '|' . $action . '|' . $uid . '|' . $token, 'nonce')` 末 10 位、`$token` 来自登录 Cookie 第三段、`hash_equals` 比较）就是用来堵这类纯 CSRF 的；插件没调用它，所以跨站表单成立。

## 触发条件

- 目标 WordPress 安装该登录安全插件，版本 < 1.3.6（原文 diff：1.3.5 无校验 → 1.3.6 加入 `check_admin_referer('loginizer-options')`）。
- 受害者是已登录的 WordPress 管理员，会访问攻击者页面（自动提交或诱导点击）。
- 目标存在可删的黑名单/白名单条目，且攻击者能枚举其数组下标（`bdelid` / `delid` 为整数，可从 0 起遍历）。
- 该插件后台页对当前管理员可访问。

## 利用步骤

1. 确认站点启用该插件，并让管理员处于登录状态。
2. 确定要删除的条目下标（`bdelid=0,1,2…` 遍历；`delid` 同理删白名单）。
3. 构造并投递 CSRF 页面（默认 GET 表单，可用 JS 自动提交），字段 `page=loginizer_brute_force` 与 `bdelid=<下标>`。
4. 管理员浏览器带 Cookie 请求 `admin.php?page=loginizer_brute_force&bdelid=<下标>`，插件执行 unset + update_option，条目被删。
5. 黑名单条目被删后，相应 IP 的登录封禁解除，可继续对 wp-login.php 做口令爆破。

## PoC

```html
<!-- 原文 PoC：Burp Suite Professional 生成的 CSRF 表单（无 method 属性，默认 GET） -->
<form action="http://target/wp-admin/admin.php">
  <input type="hidden" name="page" value="loginizer_brute_force" />
  <input type="hidden" name="bdelid" value="1" />
  <input type="submit" value="Submit request" />
</form>
```

```php
// init.php（1.3.5 漏洞代码，无 nonce 校验）
if ( isset( $_GET['bdelid'] ) ) {
    $delid = (int) lz_optreq( 'bdelid' );
    $blacklist = $loginizer['blacklist'];
    unset( $blacklist[ $delid ] );
    update_option( 'loginizer_blacklist', $blacklist );
}
// 1.3.6 修复：if ( isset( $_GET['bdelid'] ) && check_admin_referer( 'loginizer-options' ) ) { ... }
// 白名单分支同理：delid → unset($whitelist[$delid]) → update_option('loginizer_whitelist', ...)
```

## 变体与关联

- 关联：[[web-generic-csrf-wordpress-rtfr-global-replace-stored-xss]]、[[web-generic-csrf-wordpress-siteorigin-live-editor-panels-data-csrf-xss]]、[[web-generic-csrf-wordpress-comment-csrf-rel-nofollow-attribute-concat-xss]] —— 同为 WordPress 插件/后台动作缺 `check_admin_referer` / nonce 的 CSRF；本卡是删 IP 名单（GET 参数直接驱动 `update_option`），其它卡是改设置或写内容。
- 关联：[[web-generic-csrf-missing-token-state-changing-endpoint]] —— 通用“状态变更接口无 CSRF Token”模式。
- 变体：`delid` 参数删除白名单条目（同一段代码的另一个分支）；下标可用 `bdelid=0..n` 遍历。
- 边界：1.3.6 起两个分支都要求 `check_admin_referer('loginizer-options')`，无有效 `_wpnonce` 的跨站请求被拒。

## 检测与防御

- 修复：升级到 1.3.6+；插件所有状态变更补 `check_admin_referer()` / `wp_verify_nonce()`。
- 检测：Web 日志中出现外部来源的 `GET /wp-admin/admin.php?page=loginizer_brute_force&bdelid=`（或 `delid`）请求；option `loginizer_blacklist` / `loginizer_whitelist` 被非后台操作修改。
- 加固：会话 Cookie 设 `SameSite=Lax/Strict`；后台管理动作要求二次确认；管理员开启 2FA、强口令；限制管理员数量。
