---
id: web-generic-auth-wordpress-is-admin-misuse-subscriber-ajax-zip-rce
title: WordPress 插件把 is_admin() 当权限校验：订阅者可调后台 AJAX，ZIP 解压到 Web 目录 getshell（Crelly Slider ≤1.3.4）
type: scenario
domain: web
path: web/generic/auth
technique: wordpress-is-admin-misuse-subscriber-ajax-upload
tags:
- wordpress
- plugin
- authorization
- is-admin
- admin-ajax
- subscriber
- file-upload
- zip
- webshell
- php
cve: []
severity: high
confidence: high
affected_versions: Crelly Slider ≤ 1.3.4（原文标记；1.3.5 修复）
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:26:41+08:00'
  notes: 已对照原文全文与15张图核对：crellyslider.php if(is_admin()) 包住 require ajax.php、ajax.php 注册 wp_ajax_crellyslider_importSlider、admin-ajax.php 定义 WP_ADMIN=true、核心 is_admin() 文档注释明确不检查管理员、订阅者账号调用 importSlider 上传 webshell.zip 解压到 crelly-slider/wordpress/temp/webshell.php、修复版 1.3.5 新增 CS_MIN_CAPABILITY=manage_options 与 current_user_can/check_ajax_referer 均一致。原文明确『1.3.4 及更低版本』受影响、1.3.5 修复，卡内 affected_versions 已按原文设置，核对无误。dedup 重跑 top 候选均 related（IDX Broker 缺能力校验、admin zip 升级上传等非同链）。PoC 未本机复跑；frontmatter 无 sources/source_url。
url: /docs/web/generic/auth/web-generic-auth-wordpress-is-admin-misuse-subscriber-ajax-zip-rce/
draft: false
kb_aliases:
- is_admin 误用
- is_admin 不是权限检查
- WordPress 订阅者调 admin-ajax
- wp_ajax 缺能力校验
- Crelly Slider 任意文件上传
- importSlider ZIP 上传
- admin-ajax 越权
---

## 一句话结论

WordPress 插件在 admin-ajax 入口用 `is_admin()` 判断“当前用户是管理员”，但 `is_admin()` 只判断请求是否针对后台界面（看 `WP_ADMIN` 常量/当前 screen），不校验用户角色；而 `admin-ajax.php` 自己就定义了 `WP_ADMIN=true`，`wp_ajax_` 钩子又对所有已登录用户开放——结果订阅者也能调用插件的 `crellyslider_importSlider` 动作，上传含 PHP 的 ZIP 解压到插件目录下的 Web 可访问 temp 目录，直接 getshell（Crelly Slider ≤1.3.4）。

## 原理

- **`is_admin()` 的真实语义**：WordPress 核心实现是「若 `$GLOBALS['current_screen']` 存在则返回 `in_admin()`，否则若定义了 `WP_ADMIN` 常量则返回 `WP_ADMIN`」。核心文档明确写着 “Does not check if the user is an administrator; use `current_user_can()` for checking roles and capabilities.”
- **admin-ajax.php 使 is_admin() 恒真**：`wp-admin/admin-ajax.php` 在入口处执行 `if (!defined('WP_ADMIN')) define('WP_ADMIN', true);`，因此对 admin-ajax.php 的任何请求里 `is_admin()` 都返回 true。插件在 `crellyslider.php` 里写 `if (is_admin()) { ... require_once CS_PATH.'wordpress/ajax.php'; }`，本意是“只有管理员进后台才加载 AJAX”，实际是所有对 admin-ajax.php 的请求都会加载。
- **`wp_ajax_` 钩子的权限模型**：admin-ajax.php 只做 `is_user_logged_in()` 判断（未登录走 `wp_ajax_nopriv_`），然后执行 `do_action('wp_ajax_'.$action)`；动作回调里的权限完全由插件自己负责。`crellyslider_importSlider_callback` 既没有 `current_user_can()` 也没有 `check_ajax_referer()`，任何登录用户（订阅者）都能触发。
- **上传解压链**：回调把 `$_FILES['file']['tmp_name']` 交给 `crellyslider_importSlider()`；该函数用 `ZipArchive->open()` + `extractTo(CS_PATH.'wordpress/temp/')` 把 ZIP 内全部条目解压，没有后缀/内容/路径校验；`wordpress/temp/` 位于插件目录、Web 可访问，PHP 文件被 Web 服务器解析执行。
- **为什么是开发者误用**：函数名 `is_admin` 极易被理解为“是管理员”，但它属于条件标签（conditional tag），只描述请求上下文；判断角色能力必须用 `current_user_can('manage_options')` 这类 capability 检查，并对状态变更动作校验 nonce。
- **修复方式（1.3.5）**：定义 `CS_MIN_CAPABILITY='manage_options'`，在 AJAX 回调内用 `current_user_can(CS_MIN_CAPABILITY)` 拒绝低权限用户，并加 `check_ajax_referer` 校验 nonce。

## 触发条件

- 目标安装并启用 Crelly Slider ≤ 1.3.4（原文标记）；
- 攻击者持有任意已登录账号，订阅者（subscriber）即可；
- `wp-admin/admin-ajax.php` 可达，插件目录下 `wordpress/temp/` 对 Web 进程可写且可通过 URL 访问；
- Web 服务器按 `.php` 后缀解析该目录（默认部署即如此）。

## 利用步骤

1. 注册或获得一个订阅者账号并登录，取得有效 Cookie；
2. 制作 `webshell.zip`，内含 `webshell.php`（如 `<?php phpinfo();?>` 或一句话）；
3. 以订阅者 Cookie 向 `wp-admin/admin-ajax.php?action=crellyslider_importSlider` 发送 multipart 请求，文件字段携带 `webshell.zip`；
4. 服务端把 ZIP 解压到 `wp-content/plugins/crelly-slider/wordpress/temp/webshell.php`；
5. 访问该路径，PHP 执行；把探针换成命令马/反弹 shell 继续利用。

## PoC

```http
POST /wordpress/wp-admin/admin-ajax.php?action=crellyslider_importSlider HTTP/1.1
Host: target
Cookie: <订阅者会话 Cookie>
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="file"; filename="webshell.zip"
Content-Type: application/zip

<ZIP 二进制：内含 webshell.php>
------X--
```

```php
<?php phpinfo(); ?>
```

解压后访问：

```text
/wordpress/wp-content/plugins/crelly-slider/wordpress/temp/webshell.php
```

## 变体与关联

- **同类误用**：任何把 `is_admin()` 当权限检查的 WordPress 插件/主题（常见于 `if (is_admin())` 包住 AJAX 注册或功能加载）；修复一律换成 `current_user_can()` + nonce。
- **缺能力校验**：`wp_ajax_` 回调完全没有权限检查是另一形态（见 [[web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability]]）；REST 路由漏写 `permission_callback` 亦同（见 [[web-generic-auth-wordpress-rankmath-updatemeta-unauth-metadata-escalation]]）。
- **上传解压落地**：ZIP 解压到 Web 目录且不校验包内文件是通用问题（见 [[web-generic-file-upload-extension-zero-check]]、[[web-generic-file-upload-wordpress-admin-plugin-zip-upgrade-webshell]]）；本卡的差异是入口权限被 `is_admin()` 误判打开到订阅者。
- **边界**：若插件在回调内已做 `current_user_can`/nonce，或 temp 目录禁止 PHP 执行，则链不成立。

## 检测与防御

- **代码审计**：全局搜索 `is_admin()` 与 `wp_ajax_`/`wp_ajax_nopriv_` 的组合；检查每个 AJAX/REST 回调是否有 `current_user_can()` 与 `check_ajax_referer()`/`permission_callback`。
- **检测**：订阅者/低权限会话调用插件管理类 AJAX 动作（如 import/upload/install）；插件 temp/upload 目录新增 `.php` 并被访问；上传请求携带 ZIP 且响应 200。
- **修复**：升级 Crelly Slider 到 1.3.5+；能力检查统一用 `current_user_can('manage_options')` 等 capability，不用 `is_admin()`；AJAX 动作加 nonce；ZIP 解压前校验条目后缀/路径，temp 目录禁止脚本执行。
- **加固**：最小权限运行 Web 进程；对插件目录的脚本执行做白名单；监控 `admin-ajax.php` 的低权限敏感 action 调用。
