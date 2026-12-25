---
id: web-generic-auth-wordpress-is-admin-nopriv-ajax-csv-import
title: WordPress 插件把 is_admin() 当权限校验且注册 wp_ajax_nopriv_：admin-ajax.php 下 is_admin() 恒真，未认证用户可调 CSV 导入创建任意事件（EventON）
type: scenario
domain: web
path: web/generic/auth
technique: wordpress-is-admin-nopriv-ajax-csv-import
tags:
- wordpress
- plugin
- authorization
- is-admin
- admin-ajax
- nopriv
- unauth
- csv-import
- php
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:33:47+08:00'
  notes: 已对照原文核对：evocsv_001 同时挂 wp_ajax_ 与 wp_ajax_nopriv_、回调 if(!is_admin()) exit、admin-ajax.php 下 is_admin() 恒真、未认证创建事件均与原文一致；原文未给 CSV 具体格式，卡片已如实标注；未运行 PoC
url: /docs/web/generic/auth/web-generic-auth-wordpress-is-admin-nopriv-ajax-csv-import/
draft: false
kb_aliases:
- is_admin 误用
- is_admin 不是权限检查
- wp_ajax_nopriv 未授权
- admin-ajax is_admin 恒真
- WordPress CSV 导入未授权
- EventON evocsv_001
- WordPress 未认证事件创建
---

## 一句话结论

WordPress 插件把 AJAX 动作注册到 `wp_ajax_nopriv_`（未登录可调），回调里只用 `if(!is_admin()) exit;` 做「权限检查」就往下执行导入逻辑——但 `is_admin()` 只判断请求是否针对后台界面（对 `admin-ajax.php` 的请求恒为 true），并不检查用户角色；结果未认证用户可直接 POST CSV 数据触发导入、创建任意事件（原文为例：EventON 的 `evocsv_001`）。

## 原理

- **`is_admin()` 的真实语义**：WordPress 文档写明 “Whether the current request is for an administrative interface page. […] Does not check if the user is an administrator; current_user_can() for checking roles and capabilities.” 请求 `wp-admin/admin-ajax.php` 时它返回 true（admin-ajax.php 定义了 `WP_ADMIN`）。
- **注册方式**：插件 `includes/class-ajax.php` 用循环把 `evocsv_001` 同时挂到 `wp_ajax_evocsv_001` 与 `wp_ajax_nopriv_evocsv_001` —— nopriv 让未登录用户也能触发该 action。
- **回调**：`evocsv_001()` 先 `if(!is_admin()) exit;`，随后处理 `$_POST['events']`，逐条 `import_event($processedDATA)` 导入事件。`is_admin()` 恒真使这道检查形同虚设，且没有 `current_user_can`/`check_ajax_referer` 之类的真鉴权。
- **为什么是「未授权」而非「越权」**：动作挂在 `wp_ajax_nopriv_` 上，未登录访客也能走到回调；与只在 `wp_ajax_`（需登录）下漏能力校验的订阅者越权不同。
- **影响**：任何未认证者可向站点批量创建事件（内容注入/SEO 污染/业务滥用）。原文结论：`这个插件能允许任何没有身份验证的用户在您的WordPress实例上创建事件。`

## 触发条件

- WordPress 站点启用 EventON CSV 导入插件（同款 `wp_ajax_nopriv_` + 回调内 `is_admin()` 检查模式）。
- `wp-admin/admin-ajax.php` 可达；该 action 注册在 nopriv。
- 攻击者知道或枚举到 action 名（可从插件源码或公开信息得知）。

## 利用步骤

1. （审计侧）`grep -rain "add_action([ ]*['\"]wp_ajax_"` 可看到 `wp_ajax_...` 与 `wp_ajax_nopriv_...` 成对注册，记录 action 名（如 `evocsv_001`）。
2. 看 handler：`if(!is_admin()) exit;` 之后直接处理 `$_POST['events']` 并 import → `is_admin()` 在 admin-ajax 请求下恒 true，检查无效。
3. 未登录向 `wp-admin/admin-ajax.php` POST：`action=evocsv_001&events=<CSV 内容>`。
4. 服务端导入事件成功（原文：创建事件成功）。

## PoC

```http
POST /wp-admin/admin-ajax.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

action=evocsv_001&events=<CSV 数据>
```

（原文未给出 `events` 的 CSV 具体格式；`$_POST['events']` 为入口，`import_event()` 逐条创建事件。）

## 变体与关联

- 同族卡：[[web-generic-auth-wordpress-is-admin-misuse-subscriber-ajax-zip-rce]]（Crelly Slider：`is_admin()` 包住 ajax 加载，订阅者可调 `wp_ajax_` 上传 ZIP → getshell）。本卡差异：入口是 `wp_ajax_nopriv_`（未认证），检查在回调内的 `if(!is_admin()) exit;`，影响是越权写入业务数据（创建事件）而非 RCE。
- 相关：[[web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability]]（wp_ajax 缺能力校验）、[[web-generic-auth-wordpress-rest-route-missing-permission-callback]]（REST 漏 permission_callback）。
- 边界：若 nopriv 未注册（只挂 `wp_ajax_`）则需登录账号；若回调有 `current_user_can`/nonce 校验则无效；action 是否挂在 nopriv 需以目标源码/行为为准。

## 检测与防御

- 检测：`admin-ajax.php` 上未登录请求调用 `evocsv_*` 等导入类 action；无 Cookie 的 admin-ajax 请求批量创建事件；日志中出现可疑 `events=` 大参数 POST。
- 防御：移除不必要的 `wp_ajax_nopriv_` 注册；权限检查用 `current_user_can('manage_options')` + `check_ajax_referer`，不要用 `is_admin()`；审计所有 AJAX/REST 回调中的 `is_admin()` 用法。
