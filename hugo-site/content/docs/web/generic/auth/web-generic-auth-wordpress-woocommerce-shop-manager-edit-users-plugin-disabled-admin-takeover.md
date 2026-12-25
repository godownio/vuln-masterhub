---
id: web-generic-auth-wordpress-woocommerce-shop-manager-edit-users-plugin-disabled-admin-takeover
title: WordPress 角色 capability 持久化在数据库、限制只靠插件运行时 map_meta_cap 过滤器：WooCommerce 的 shop_manager 自带 edit_users，插件被禁用后过滤器消失，shop manager 即可编辑 admin 账户改密码接管站点
type: scenario
domain: web
path: web/generic/auth
technique: wordpress-persisted-role-capability-map-meta-cap-plugin-disabled-escalation
tags:
- wordpress
- woocommerce
- privilege-escalation
- role-capability
- edit-users
- map-meta-cap
- plugin-disabled
- authorization
- design-flaw
- php
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:35:50+08:00'
  notes: 已对照原文源码片段核对 add_role/edit_users、map_meta_cap 过滤器（wc-user-functions.php:408）与禁用插件后失效逻辑；未复现。
url: /docs/web/generic/auth/web-generic-auth-wordpress-woocommerce-shop-manager-edit-users-plugin-disabled-admin-takeover/
draft: false
kb_aliases:
- WooCommerce shop_manager 提权
- shop manager 编辑管理员 改密码
- edit_users 禁用插件 过滤器失效
- map_meta_cap 过滤器 角色持久化
- WordPress 角色权限设计缺陷
---

## 一句话结论

WordPress 把角色与 capability 存在数据库里，插件 `add_role()` 写入的角色在插件禁用后依然存在；WooCommerce 给 `shop_manager` 角色授予了 `edit_users`，却只在插件运行时用 `map_meta_cap` 过滤器把 shop manager 的编辑权限限制在 customer 账户上。一旦 WooCommerce 被禁用（如插件主文件被删），过滤器不再执行，而 `edit_users` 默认允许编辑包括 admin 在内的任意用户——shop manager 直接编辑 admin 账户改密码即可接管站点。

## 原理

- **角色 capability 落库、与插件生命周期解耦**：`woocommerce/includes/class-wc-install.php` 安装时执行
  ```php
  add_role('shop_manager', 'Shop manager', array( ... 'read_private_posts' => true, 'edit_users' => true, 'edit_posts' => true ... ));
  ```
  角色由 WordPress 核心设置保存在数据库（`wp_user_roles` 等）；原文强调“用户角色是不依赖插件的，即使插件不启用，用户角色也是存在的”。
- **capability 原语义过宽**：WordPress 的 `edit_users` 默认允许持有者编辑任意用户（含管理员）——重置密码、改邮箱等。`current_user_can('edit_user', $target_user_id)` 的判定是“当前用户能否对 ID `$target_user_id` 执行编辑用户的动作”。
- **安全边界来自插件运行时的 meta cap 过滤器**：WooCommerce 用 `add_filter('map_meta_cap', 'disallow_editing_of_admins')` 这类钩子（原文真实钩子在 `woocommerce/includes/wc-user-functions.php` 第 408 行）在 `current_user_can()` 内做二次判断：`$capability == "edit_user"` 且目标是 admin（原文抽象示例 `user_is_admin($target_user_id)`）→ 返回 `false`，否则 `true`。即“shop manager 只能编辑 customer”并不是数据库里的 capability，而是插件启用时才注册的 PHP 过滤器。
- **设计缺陷**：过滤器只在插件启用时执行，而角色/权限持久存在。禁用 WooCommerce 后：`shop_manager` 角色仍在、`edit_users` 仍在，但 map_meta_cap 过滤器没了 → `current_user_can('edit_user', 1)` 回落到核心默认逻辑 → 使用 `edit_users` → 返回 true → shop manager 可编辑 admin 账户。
- **利用链**：取得 shop_manager 会话（店铺管理员负责订单/商品/客户，可经 XSS、钓鱼或凭据泄露获得）→ 让 WooCommerce 失效（最直接：shop manager 自己用任意文件删除漏洞删 `woocommerce.php`，见关联卡）→ 通过任何走 `current_user_can('edit_user', 1)` 的用户编辑入口把 ID 1 的 admin 密码改成已知值（或改邮箱后走找回）→ 用 admin 登录 → 后台插件/主题编辑器或上传插件 zip 执行任意代码（原文称接管管理员账户并可执行任意代码）。
- **边界**：需站点启用 WooCommerce 且 `shop_manager` 角色保留 `edit_users`（安装时写库；若站点自行移除该 capability 则无效）；需能先让 WooCommerce 失效（管理员停用是管理员操作，低权攻击者要靠删插件文件类漏洞等其它途径）；若站点在 mu-plugin/安全插件里另有常驻 `map_meta_cap` 兜底或收回 capability，则失效。

## 触发条件

- 站点装有 WooCommerce，`shop_manager` 角色含 `edit_users`（安装时写入数据库，原文场景）。
- 攻击者能取得 shop_manager 账户或会话（员工账号、XSS、钓鱼、凭据泄露）。
- 能让 WooCommerce 失效（停用插件、插件主文件被删、更新失败等）。
- 没有其它常驻插件/核心策略收紧 `edit_user` 映射或撤销该 capability。

## 利用步骤

1. 取得 shop_manager 会话（确认 `current_user_can('edit_users')` 为真）。
2. 禁用 WooCommerce：仅有 shop manager 权限时用任意文件删除删 `wp-content/plugins/woocommerce-3.4.5/woocommerce.php`（见关联卡，`handle=../../plugins/woocommerce-3.4.5/woocommerce.php`），WordPress 无法加载该插件即视为失效；管理员停用等途径亦可。
3. 通过任意用户编辑入口（后台用户编辑功能、`wp_update_user` 调用链、REST/XML-RPC 对应用户编辑端点）编辑 `ID 1` 的 admin 账户，把密码改成已知值——此时 `current_user_can('edit_user', 1)` 因 map_meta_cap 过滤器消失而通过。
4. 用新密码登录管理员账户 → 插件/主题编辑器、上传插件 zip 或改主题模板执行 PHP → RCE（见关联卡）。
5. 记录并清理。

## PoC

```php
// 过滤器仅在 WooCommerce 启用时注册（woocommerce/includes/wc-user-functions.php:408 附近）：
//   add_filter('map_meta_cap', ...) —— shop_manager 编辑 admin 目标（$capability == "edit_user"）时返回 false

// WooCommerce 被禁用后，同一调用回落到核心 map_meta_cap：
current_user_can('edit_user', 1);   // shop_manager 持有 edit_users -> true
// 随后即可对 ID 1 的 admin 账户执行编辑（改密码 / 改邮箱）
```

```text
# 让 WooCommerce 失效的前置步骤（shop_manager 权限，原文 PoC 见关联卡任意文件删除）：
handle=../../plugins/woocommerce-3.4.5/woocommerce.php
# unlink('wp-content/wc-logs/../../plugins/woocommerce-3.4.5/woocommerce.php') -> 插件无法加载 = 被禁用
```

## 变体与关联

- **本链前置-禁用插件的文件删除**：[[web-php-wordpress-woocommerce-remove-log-handle-path-traversal-unlink]]（shop_manager 任意文件删除删 woocommerce.php）。
- **WordPress 能力/权限校验同族**：[[web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability]]、[[web-generic-auth-wordpress-rest-route-missing-permission-callback]]、[[web-generic-auth-wordpress-is-admin-misuse-subscriber-ajax-zip-rce]]、[[web-generic-auth-wordpress-rankmath-updatemeta-unauth-metadata-escalation]]。
- **WordPress 任意文件删除**：[[web-php-wordpress-edit-post-meta-attached-file-arbitrary-delete]]（CVE-2018-12895）。
- **管理员接管后的 RCE**：[[web-generic-file-upload-wordpress-admin-plugin-zip-upgrade-webshell]]、[[web-generic-file-upload-wordpress-admin-malicious-plugin-file-put-contents-webshell]]、[[web-generic-file-upload-wordpress-misc-allow-php-extension-upload]]。
- **变体**：其它插件用 `add_role` 分配高危 capability（`edit_users`/`manage_options`/`install_plugins`）并仅靠运行时过滤器收敛，插件被停用/主文件被删/更新失败后权限回退到 capability 原语义；若站点用 `remove_role`/收回 capability 或在 mu-plugin 中常驻 `map_meta_cap` 兜底则失效。

## 检测与防御

- **插件/站点侧**：不要给非管理员角色授予 `edit_users` 这类核心高权 capability；需要“shop manager 只能管理 customer”时应把限制做成角色自身的能力边界（自定义 capability + 独立检查）或置于 must-use 插件常驻校验，而不是只在插件运行时挂 `map_meta_cap` 过滤器。
- **持久化教训**：角色定义写库后独立于插件生命周期，停用/升级插件不会撤销 capability；定期审计“角色-能力”矩阵（关注 `edit_users`、`manage_options`、`install_plugins`）。
- **检测**：告警 shop_manager 对 `ID=1`/管理员账户的编辑、密码修改、邮箱变更；`wc-logs` 日志删除的 `handle` 含 `../`；插件主文件消失（`woocommerce.php` 被 unlink）后短时间内管理员密码变更的关联事件。
- **响应**：重置管理员密码并检查管理员账户变更记录、恢复插件文件、审计 wp-content 与用户角色表。
