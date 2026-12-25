---
id: web-php-wordpress-woocommerce-remove-log-handle-path-traversal-unlink
title: WooCommerce shop manager 任意文件删除：remove_log 把 $_REQUEST["handle"] 直接拼到 wp-content/wc-logs/ 后 unlink 无路径校验，handle=../../plugins/woocommerce-3.4.5/woocommerce.php 删插件主文件禁用插件（3.4.6 修复）
type: scenario
domain: web
path: web/php
technique: woocommerce-remove-log-handle-path-traversal-unlink
tags:
- wordpress
- woocommerce
- arbitrary-file-delete
- path-traversal
- unlink
- shop-manager
- authorization
- php
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
affected_versions: WooCommerce 3.4.5 及之前版本（原文：3.4.6 修复）
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:35:52+08:00'
  notes: 已对照原文 remove_log/remove 代码与 handle 穿越路径核对；affected_versions 依原文 3.4.6 修复；未复现。
url: /docs/web/php/web-php-wordpress-woocommerce-remove-log-handle-path-traversal-unlink/
draft: false
kb_aliases:
- WooCommerce remove_log 任意文件删除
- wc-logs handle 路径穿越 unlink
- WC_Log_Handler_File remove handle
- 删 woocommerce.php 禁用插件
- shop_manager 任意文件删除
---

## 一句话结论

WooCommerce 后台日志删除功能 `WC_Admin_Status::remove_log()` 把 `wp_unslash($_REQUEST['handle'])` 原样交给 `WC_Log_Handler_File::remove($handle)`；后者 `$file = trailingslashit(WC_LOG_DIR) . $handle; unlink($file);` 没有任何 `basename()`/`realpath()` 校验，`handle` 里塞 `../` 即可路径穿越删除服务器可写任意文件。持有 shop_manager（店铺管理员）权限的用户即可用 `handle=../../plugins/woocommerce-3.4.5/woocommerce.php` 删掉 WooCommerce 主文件使插件无法加载（被禁用），进而触发后续提权（见关联卡）。原文：3.4.6 修复。

## 原理

- **入口**：`woocommerce/includes/admin/class-wc-admin-status.php` 的 `WC_Admin_Status::remove_log()`：
  ```php
  $log_handler = new WC_Log_Handler_File();
  $log_handler->remove(wp_unslash($_REQUEST['handle']));
  ```
  `handle` 以 GET/POST 参数提交（`$_REQUEST`），`wp_unslash` 只是去掉 WP 对 GPC 的转义加斜杠，不做路径清洗。
- **sink**：`woocommerce/includes/log-handlers/class-wc-log-handler-file.php` 的 `WC_Log_Handler_File::remove($handle)`：
  ```php
  $file = trailingslashit(WC_LOG_DIR) . $handle;
  ...
  unlink($file);
  ```
  `WC_LOG_DIR` 默认是 `wp-content/wc-logs/`，`$handle` 直接字符串拼接后交给 `unlink()`，没有 `basename`、没有 `realpath` 前缀校验、没有文件名白名单。
- **穿越**：`handle=../../plugins/woocommerce-3.4.5/woocommerce.php` → `unlink('wp-content/wc-logs/../../plugins/woocommerce-3.4.5/woocommerce.php')` = 删除 `wp-content/plugins/woocommerce-3.4.5/woocommerce.php`。
- **危害放大（禁用插件）**：删掉插件主文件后 WordPress 无法加载 WooCommerce（相当于禁用插件）；而 shop_manager 角色及其 `edit_users` capability 仍持久化在数据库里，WooCommerce 只在插件启用时挂出的 `map_meta_cap` 限制随之失效 → shop manager 可编辑 admin 账户改密码 → 接管站点。这是“任意文件删除通常只算 DoS、此处却升级为 RCE”的关键。
- **边界/前置**：需要 shop_manager（或具备调用该日志删除功能能力的后台用户）会话；日志以 `.log` 形式存于 `wp-content` 下的 `wc-logs`，删除日志功能对 shop manager 开放；Web 进程对目标文件有写权限（`wp-content/plugins` 一般可写）；若 `open_basedir` 等限制导致 `../` 逃不出则不成立。原文只说“该漏洞在 3.4.6 版本中进行了修复”，旧版本（PoC 用 3.4.5）受影响。
- **其它目标**：可删任意可写文件（删 `index.php` 这类只导致 DoS、删其它插件主文件/`.htaccess`/`wp-config.php` 等有不同后果），原文强调删插件主文件可以“禁用安全检查”。

## 触发条件

- WooCommerce <= 3.4.5（3.4.6 修复），日志目录 `wp-content/wc-logs/` 存在。
- 攻击者拥有 shop_manager 权限（或能调用 `remove_log` 的后台会话）——shop manager 是管理订单/商品/客户的员工角色，可经 XSS/钓鱼/凭据泄露获得。
- Web 进程对要删除的文件有写权限；`handle` 经 `$_REQUEST` 可控且没有其它层拦截 `../`。
- 删除目标存在（插件目录名按实际版本，如 `woocommerce-3.4.5`）。

## 利用步骤

1. 取得 shop_manager 会话（登录店铺管理后台）。
2. 确认 WooCommerce 版本/目录名（如 `woocommerce-3.4.5`）。
3. 调用日志删除功能（`WC_Admin_Status::remove_log`），以 GET 参数提交 `handle=../../plugins/woocommerce-3.4.5/woocommerce.php`。
4. `unlink` 删除插件主文件 → 插件无法加载（被禁用）。
5. 趁插件 `map_meta_cap` 过滤器消失，用 shop manager 的 `edit_users` 编辑 admin 用户改密码 → 管理员登录 → getshell（见关联卡）。
6. 记录/清理。

## PoC

```text
GET 请求（日志删除功能处）提交参数：
handle = ../../plugins/woocommerce-3.4.5/woocommerce.php

# 等价路径：
unlink('wp-content/wc-logs/../../plugins/woocommerce-3.4.5/woocommerce.php')
# = 删除 wp-content/plugins/woocommerce-3.4.5/woocommerce.php
```

```php
// class-wc-admin-status.php
$log_handler = new WC_Log_Handler_File();
$log_handler->remove(wp_unslash($_REQUEST['handle']));

// class-wc-log-handler-file.php
$file = trailingslashit(WC_LOG_DIR) . $handle;   // wp-content/wc-logs/ + handle
unlink($file);
```

## 变体与关联

- **利用本删除完成提权**：[[web-generic-auth-wordpress-woocommerce-shop-manager-edit-users-plugin-disabled-admin-takeover]]（删主文件禁用插件后 shop_manager 的 edit_users 解禁 → 改 admin 密码）。
- **PHP 任意文件删除/路径穿越 unlink 同族**：[[web-php-wordpress-edit-post-meta-attached-file-arbitrary-delete]]（CVE-2018-12895）、[[web-php-dedecms-v6-file-manage-delete-path-traversal]]、[[web-php-zzcms-dl-data-filename-traversal-arbitrary-file-delete]]、[[web-php-tinyshop-admin-back-del-uninstall-widget-arbitrary-file-delete]]、[[web-generic-file-inclusion-yxcms-oldheadpic-unlink-path-traversal]]。
- **变体**：删 `wp-config.php`（触发重装/DoS）、删其它插件主文件、删 `.htaccess`、删其它可写配置；多层 `../` 指向 wp-content 之外的路径受 open_basedir/文件权限约束。

## 检测与防御

- **修代码**：`remove()` 必须 `basename($handle)` 或 `realpath()` 后校验结果仍在 `WC_LOG_DIR` 前缀内，拒绝 `../`、斜杠、数组；只允许白名单后缀 `.log` 文件；删除功能加 nonce + 能力校验（`manage_woocommerce` 且限定文件归属）。
- **降权**：不要把日志删除这类带文件路径参数的功能开放给 shop_manager 这类低权角色。
- **检测**：`handle` 参数含 `../`、`%2e%2e`、`/`；`wc-logs` 目录外文件（尤其 `woocommerce.php` 等插件主文件）被 unlink 的事件，以及随后管理员账户密码被修改的关联告警。
- **响应**：升级 WooCommerce 至 3.4.6+，恢复被删文件，重置管理员密码并审计角色表与 wp-content。
