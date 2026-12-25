---
id: web-php-wordpress-plugin-admin-entry-menu-slug-url-construction
title: WordPress 插件后台入口定位：沿 include 链与 add_action('admin_menu')/add_menu_page/add_submenu_page 的 menu_slug 构造 admin.php?page= 可达 URL
type: scenario
domain: web
path: web/php
technique: wordpress-plugin-admin-menu-entry-url-construction
tags:
- web
- php
- wordpress
- plugin
- source-audit
- admin-menu
- entry-point
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T20:05:55+08:00'
  notes: 已对照原文核对：adverts-edit.php 经 adrotate_manage 的 view==addnew/edit 分支 include（adrotate.php 274 行）、add_menu_page menu_slug=adrotate、add_submenu_page menu_slug=adrotate-ads 且 function=adrotate_manage、add_action('admin_menu','adrotate_dashboard') 挂载链均与原文截图一致，admin.php?page=adrotate-ads&view=edit 入口构造成立；原文直接访问该文件报 Undefined variable 亦已核对。原文 PoC 的 UNION 注入属于另一条已被库内同 sink 卡覆盖的链路，本卡仅记录入口定位方法，未复现。
url: /docs/web/php/web-php-wordpress-plugin-admin-entry-menu-slug-url-construction/
draft: false
kb_aliases:
- WP 插件后台入口定位
- add_submenu_page menu_slug 构造 URL
- admin.php?page= 触发插件回调
- WordPress 插件源码审计入口
---

## 一句话结论

审计 WordPress 插件时，后台 PHP 文件（如 dashboard/publisher/adverts-edit.php）常因缺少引导变量而无法直接 URL 访问；沿 include 链找到包含它的回调函数，再在插件代码中定位 `add_menu_page`/`add_submenu_page` 注册该回调时使用的 `menu_slug`（以及 `add_action('admin_menu', ...)` 的挂载点），即可构造 `wp-admin/admin.php?page=<menu_slug>`（按回调分支补 `view` 等参数）把不可达的疑似漏洞代码变成可测试入口。

## 原理

- **WordPress 后台页面分发**：`wp-admin/admin.php` 读取 `$_GET['page']`，查注册表得到对应页面的 hook，再调用 `add_menu_page`/`add_submenu_page` 注册时传入的 `$function` 回调；回调执行时插件引导已完成（常量、数据库、当前用户与权限均已就绪），才会 include 具体页面文件。
- **直接访问为何失败**：`wp-content/plugins/<plugin>/dashboard/publisher/adverts-edit.php` 这类文件自身不定义/初始化变量、不加载 WordPress 引导，直接请求会报错或输出空白；必须经 admin.php 的回调路径进入。
- **注册链**：插件通常在某函数中调用 `add_menu_page($page_title,$menu_title,$capability,$menu_slug,$function,...)` 建顶级菜单、`add_submenu_page($parent_slug,...,$menu_slug,$function)` 建子菜单，并把该函数用 `add_action('admin_menu', '<dashboard_fn>')` 挂到 `admin_menu` 钩子——管理员加载管理菜单前触发，完成注册。
- **入口 URL**：菜单 slug 就是 URL 的 `page` 参数值；若回调内再按 `$_GET['view']` 等分支 include 不同文件，需同时带上对应参数。例如子菜单 `menu_slug=adrotate-ads` → `/wp-admin/admin.php?page=adrotate-ads`，回调在 `view=edit` 分支包含 `adverts-edit.php`。
- **为什么值得记录**：很多后台文件看似“不可达/无入口”，实际只是没找对注册点；从 include 反向追到注册调用是 WP 插件审计的通用定位方法，找到入口后才能对参数做注入/越权/XSS 测试。

## 触发条件

- 目标插件在后台注册了菜单页（`add_menu_page`/`add_submenu_page`），且回调会 include 目标文件；
- 审计者可获得插件源码（源码泄露、备份下载、本地副本或官方包）；
- 目标文件的功能由 GET 参数（view/ad 等）分支进入；
- 需要具备访问 `wp-admin/admin.php` 的会话（通常为管理员；低权限能否访问取决于 `$capability`）。

## 利用步骤

1. 在插件目录中搜索目标文件名，找到被 `include`/`require` 的位置及其所在函数（如 `adrotate_manage` 的 if 分支）。
2. 在插件代码中搜索 `add_menu_page`/`add_submenu_page`，找到以该函数为 `$function` 参数的注册调用，记录 `$menu_slug`（如 `adrotate-ads`）与 `$capability`。
3. 若注册发生在某个 dashboard 函数内，确认该函数被 `add_action('admin_menu', ...)` 挂载（也可在 `admin_init` 等其他钩子，按实际代码确认）。
4. 构造 URL：`/wp-admin/admin.php?page=<menu_slug>`，按回调内的分支条件补充 `view` 等参数。
5. 携带登录态访问，确认目标文件被执行（页面输出/报错变化），再对参数（如 `$_GET['ad']`）进行注入、越权、XSS 等测试。

## PoC

```text
/wp-admin/admin.php?page=adrotate-ads&view=edit&ad=-1+UNION+SELECT+1,USER(),...
```

说明：URL 形态由插件注册代码（`add_submenu_page` 的 menu_slug 与回调内 `view` 分支）推导；目标文件为 `wp-content/plugins/adrotate/dashboard/publisher/adverts-edit.php`，由 `adrotate_manage` 在 `view=edit` 分支包含。

## 变体与关联

- 变体：顶级菜单 `add_menu_page` 的 slug 直接作为 `page`；AJAX 入口走 `wp-admin/admin-ajax.php?action=<hook>`；表单提交走 `admin-post.php?action=<action>`；REST 入口走 `/wp-json/<namespace>/<route>`。
- 关联：WP 入口转义（add_magic_quotes/addslashes）的盲区——数字型未加引号拼接 [[web-generic-sqli-kkcms-numeric-cid-id-del-injection]]、数组键名不转义 [[web-generic-sqli-php-arr2sql-array-key-update-injection]]；后台参数直拼 SQL [[web-generic-sqli-wordpress-slickquiz-get-quiz-by-id]]。
- 边界：回调内 `$capability`/nonce 校验会限制低权限调用；部分页面注册在其他钩子（admin_init、admin_notices）；多站点/自定义 admin 路径会改变 URL。

## 检测与防御

- 审计侧：对直接访问报错的后台文件不要放弃，沿 include 链与菜单注册代码定位入口，再测试参数。
- 防御侧：后台页面文件顶部加 `defined('ABSPATH') || exit;`；所有后台操作加 `current_user_can()`/nonce 校验；参数按 SQL 预处理与输出编码处理。
