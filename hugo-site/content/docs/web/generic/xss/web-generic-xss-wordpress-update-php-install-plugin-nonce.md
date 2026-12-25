---
id: web-generic-xss-wordpress-update-php-install-plugin-nonce
title: WordPress 后台 XSS 借 update.php?action=install-plugin + _wpnonce 让 WP 自动从插件库安装插件（恶意外挂插件在库中即自动落站，再启用）
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-update-php-install-plugin-nonce-xss
tags:
- xss
- wordpress
- update-php
- install-plugin
- nonce
- wp-admin
- plugin-install
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T07:17:49+08:00'
  notes: 已对照原文核对：update.php?action=install-plugin 带 _wpnonce 自动安装插件再启用的简化链与原文一致；原文未给 nonce 页面来源与正则，卡片已如实标注；示例 URL 参数按原文保留。
url: /docs/web/generic/xss/web-generic-xss-wordpress-update-php-install-plugin-nonce/
draft: false
kb_aliases:
- WordPress 安装插件 update.php
- action=install-plugin XSS
- wp update.php 安装插件
- WordPress 自动安装插件
---

## 一句话结论

WordPress 后台 XSS 不必走 plugin-editor 写文件：只要带对 `_wpnonce`，让管理员会话访问 `wp-admin/update.php?action=install-plugin&plugin=<slug>&_wpnonce=<nonce>`，WordPress 就会自动从其插件库下载并安装该插件（原文：访问后 wp 就会自动安装插件）；攻击者若把含恶意代码的插件放上插件库，再发这条请求自动安装、再启用插件，就能简化整条 WordPress 后台接管链。

## 原理

- **update.php 安装入口**：`wp-admin/update.php` 是 WordPress 后台的更新/安装执行器；`action=install-plugin&plugin=<slug>` 会按 slug 从官方插件库下载安装（原文示例 URL：`wp-admin/update.php?action=install-plugin&updraftplus_noautobackup=1&plugin=wp-crontrol&_wpnonce=391ece6c0f`）。
- **需要 nonce**：走 update.php 需要 `_wpnonce`；wp-admin 同源 XSS 可从插件安装/市场页面读到 nonce 再拼 URL。
- **XSS 场景**：XSS 在管理员上下文 GET 该 URL 即自动安装；原文称“wp 就会自动安装插件”。
- **前提**：原文的前提是“如果我们将包含恶意代码的模块上传到插件库中”——插件库中要有对应恶意插件（或选库中历史漏洞插件）；安装后还要再启用插件。
- **对比**：相比“plugin-editor 写 hello.php 后门”不需要编辑器权限，但依赖插件库里有可用 slug 且能通过安装流程。

## 触发条件

- WordPress 后台同源 XSS 在管理员会话执行。
- 目标插件已在官方插件库（slug 可知），或攻击者已把恶意插件提交上架插件库。
- 能拿到 `action=install-plugin` 对应的 `_wpnonce`（同源页面可读）。
- 站点可访问插件库（或本地缓存/代理）。

## 利用步骤

1. XSS 在管理员上下文运行。
2. 取到 `action=install-plugin` 的 `_wpnonce`（从同源插件安装页面读取），拼出 `wp-admin/update.php?action=install-plugin&plugin=<slug>&_wpnonce=<nonce>`。
3. GET 该 URL 触发自动安装（原文给出带 nonce 的示例 URL）。
4. 安装完成后到 `plugins.php` 找到该插件并启用（或按其安装流程）。
5. 恶意插件代码在站点加载 → 后门/RCE。

## PoC

```text
http://target.example/wp-admin/update.php?action=install-plugin&updraftplus_noautobackup=1&plugin=wp-crontrol&_wpnonce=391ece6c0f
```

（把 `plugin=` 换成目标插件 slug、`_wpnonce` 换成当前管理员会话对应的 nonce；原文未展开该 nonce 的页面来源与正则。）

## 变体与关联

- 变体：同源 XSS 也可用 `update.php` 的其它 action（如上传 zip 的 `action=upload-plugin`，见 [[web-generic-file-upload-wordpress-admin-plugin-zip-upgrade-webshell]] 一类）；install-plugin 也能装库中的旧版有漏洞插件。
- 相关：[[web-generic-xss-wordpress-plugin-editor-backdoor-plugin-activate]]（不走插件库的写文件路线）、[[web-generic-xss-wordpress-plugin-editor-write-phpinfo-read-httponly-cookie]]、[[web-generic-xss-wordpress-referrers-rangeend-rangestart-reflected-cve-2017-10991]]。
- 边界：插件库无该 slug/nonce 不对/站点禁装/无外网时不成立；原文只给了一个已带 nonce 的示例 URL。

## 检测与防御

- 修复：限制 `install_plugins`/`install_plugins_upload` 能力或禁用后台安装；`DISALLOW_FILE_MODS`；修复后台 XSS 并加 CSP。
- 检测：`update.php?action=install-plugin` 的异常请求；非维护时段的新插件安装；插件来源非白名单。
