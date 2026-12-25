---
id: web-generic-xss-wordpress-idx-broker-recaptcha-update-option-stored-xss
title: WordPress IMPress for IDX Broker 订阅者可控 recaptcha Site Key 经 update_option 原样入库并在后台回显：存储型 XSS（CVE-2020-11512）
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-ajax-missing-capability-update-option-stored-xss
tags:
- web
- xss
- stored-xss
- wordpress
- plugin
- ajax
- update-option
- missing-capability
- php
- cve-2020-11512
cve:
- CVE-2020-11512
severity: medium
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
affected_versions: <= 2.6.1（原文标记）
verification:
  verified_by: verifier-V1009
  verified_at: '2026-11-22T23:02:48+08:00'
  notes: 已对照原文全文与图01/05/08/09核对：idx_update_recaptcha_key 第277行读取 $_POST[idx_recaptcha_site_key] 后 update_option(..., autoload:false) 并 echo 1；wp_protect_special_option 仅拦截 alloptions/notoptions、不处理自定义 option 值；订阅者 POST 后响应 1（图08 原 payload 为 alert(/\~xss\~/)）；管理员打开 IMPress 设置页弹窗 /\~xss\~/、Site Key 输入框被属性逃逸（图09）均一致。核对中把卡内 PoC 的 alert(/xss/) 修正为原文 alert(/\~xss\~/) 以与回显一致。affected_versions <=2.6.1 与 CVE-2020-11512 为原文明确，保留。未验证点：未搭建 WordPress 复现；update_option 内部 sanitize_option 细节为按 WP 源码补全。与 REST 权限卡、draftlist XSS 卡非同一链，独立保留。
url: /docs/web/generic/xss/web-generic-xss-wordpress-idx-broker-recaptcha-update-option-stored-xss/
draft: false
kb_aliases:
- CVE-2020-11512
- IMPress for IDX Broker XSS
- idx_update_recaptcha_key
- update_option 存储型 XSS
- WordPress 订阅者存储型 XSS
---

## 一句话结论

IMPress for IDX Broker 插件的 `wp_ajax_idx_update_recaptcha_key` 回调只判断是否登录、不校验能力，就把 `idx_recaptcha_site_key` 直接写进 `update_option()`；WordPress 的 `update_option()` 只保护 option 名、不对自定义 option 的值做净化，管理员打开插件设置页时该值被原样回显到 input 属性，订阅者账号即可写入 `"><svg onload=...>` 实现管理员会话内的存储型 XSS（CVE-2020-11512）。

## 原理

- WordPress 的 `admin-ajax.php` 对已登录用户执行 `do_action("wp_ajax_{$_REQUEST['action']}")`，此前只有 `is_user_logged_in()` 判断，它只回答“有没有登录”，不回答“有没有权限”。任何角色（含订阅者）都能触发插件用 `wp_ajax_` 注册的回调，权限校验必须由回调自己完成。
- 插件的 `idx_update_recaptcha_key()`（initiate-plugin.php 第 277 行）读取 `$_POST['idx_recaptcha_site_key']` 后直接调用 `update_option('idx_recaptcha_site_key', $_POST['idx_recaptcha_site_key'], false)`，函数内外都没有 `current_user_can('manage_options')` 或 nonce 校验。
- `update_option()` 内部只对 option **名**调用 `wp_protect_special_option()`（仅拦截 `alloptions`/`notoptions`），对值的处理是 `sanitize_option($option, $value)`——只有为 `sanitize_option_{$option}` 注册过过滤器才会生效；`idx_recaptcha_site_key` 是插件自定义 option，没有任何过滤器，因此 `$wpdb->update()` 把含引号与标签的值原样写进 `wp_options` 表（原文在数据库中查到了完整 payload）。
- 存储型 XSS 的引爆点在后台：管理员进入插件设置页时，该 option 被输出到 “Site Key” 输入框 `value="..."` 位置且未做 `esc_attr()` 转义，payload 中的 `"` 提前闭合属性，`<svg onload=...>` 作为新标签插入 DOM 执行。
- 根因组合：AJAX 回调“信任已登录身份” + WordPress option 机制“只保护名字不保护值” + 后台模板“信任 option 内容不转义”，三者叠加把低权限用户可控数据送进了管理员页面的 HTML 上下文。

## 触发条件

- 目标安装并启用 IMPress for IDX Broker <= 2.6.1（原文标记）；
- 攻击者持有任意已登录账号，订阅者（Subscriber）即可；
- 存储的值会在管理员访问插件设置页（IMPress Initial Settings）时回显执行；
- 站点开放注册或已有低权限账号，攻击者可获得登录态。

## 利用步骤

1. 以订阅者身份登录，抓取自己的 `wordpress_logged_in_*` Cookie。
2. 向 `/wp-admin/admin-ajax.php` 发送 POST，`action=idx_update_recaptcha_key`，`idx_recaptcha_site_key` 填属性逃逸 payload；响应 `1` 表示写入成功。
3. 在数据库中确认 `wp_options` 的 `idx_recaptcha_site_key` 值已为完整 payload（原文截图验证 MEMO 字段）。
4. 诱使管理员打开 IMPress 插件设置页；页面渲染 “Site Key” 输入框时 payload 逃逸属性，`onload` 在管理员会话中执行，可进一步以管理员身份改插件/建账号等。

## PoC

```http
POST /wordpress/wp-admin/admin-ajax.php HTTP/1.1
Host: target
Cookie: wordpress_logged_in_<hash>=user1%7C...（订阅者会话）
Content-Type: application/x-www-form-urlencoded

action=idx_update_recaptcha_key&idx_recaptcha_site_key=a22212322123"><svg onload=alert(/~xss~/)>'
```

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8

1
```

管理员访问设置页后弹出 `/~xss~/`；后台 “Site Key” 输入框显示为 `a22212322123`，其余 payload 已逃逸出属性。

## 变体与关联

- 变体：任何 `wp_ajax_` 回调缺少能力校验并调用 `update_option()` 保存请求参数，且该 option 之后在管理页面未转义输出的，都是同一模式；常见于插件设置类 AJAX 接口。
- 变体：若插件对输入做了黑名单但输出仍未转义，可换 `<svg onload>`、`<img src=x onerror>`、`<details open ontoggle>` 等载体，或利用单引号/无引号属性上下文。
- 关联：[[web-generic-auth-wordpress-rest-route-missing-permission-callback]]（同为 WordPress 插件忘记权限校验，但入口是 REST 而非 admin-ajax）。
- 关联：[[web-generic-xss-wordpress-draftlist-kses-before-placeholder]]（WordPress 插件存储型 XSS 的另一根因：过滤顺序/上下文错误）。
- 影响放大：XSS 运行在管理员会话内，可静默调用管理员 AJAX（安装插件、创建管理员、修改站点地址），从“订阅者”升级为站点接管。

## 检测与防御

- 防御：在 `idx_update_recaptcha_key()` 等回调内加 `current_user_can('manage_options')` 与 nonce 校验（原文补丁正是如此），并升级到 2.6.2+。
- 防御：输出侧对该 option 使用 `esc_attr()`/`esc_html()` 按上下文转义；输入侧 `sanitize_text_field()` 等白名单净化。
- 检测：审计插件源码中所有 `wp_ajax_` 注册点，筛选回调内无 `current_user_can`/`check_ajax_referer` 且写入 `update_option`/`update_user_meta` 的代码；监控低权限账号向 `admin-ajax.php` 发送 `action=idx_update_recaptcha_key` 等设置类请求。
- 检测：定期检查 `wp_options` 中自定义 option 值是否含引号、尖括号、`on*=` 等 XSS 特征；后台设置页出现弹窗或异常脚本加载。
