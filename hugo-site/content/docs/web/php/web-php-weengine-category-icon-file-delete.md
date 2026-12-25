---
id: web-php-weengine-category-icon-file-delete
title: WeEngine 0.8 后台导航图标 iconfile 入库、删除分类时 file_delete($row['icon']) 直接 unlink：二次存储型任意文件删除
type: scenario
domain: web
path: web/php
technique: weengine-site-nav-icon-second-order-file-delete
tags:
- php
- weengine
- cms
- file-delete
- second-order
- unlink
- traversal
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: WeEngine 0.8
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:38+08:00'
  notes: 已对照原文与图片核对 iconfile 落库与 file_delete unlink 两处路径；未实测删除
url: /docs/web/php/web-php-weengine-category-icon-file-delete/
draft: false
kb_aliases:
- WeEngine file_delete 任意文件删除
- 微擎图标删除
- site_nav icon unlink
- 二次存储删除
- category.ctrl.php 文件删除
---

## 一句话结论

WeEngine 0.8 后台 `site/category.ctrl.php` 编辑分类时把 `$_GPC['iconfile']` 原样存进 `site_nav` 表的 `icon` 字段；删除分类时 `file_delete($row['icon'])` 对数据库取出的值直接 `file_exists`+`@unlink($file)`（另有一次 `ATTACHMENT_ROOT.'/'.$file`）。有后台权限的攻击者把 icon 设为 `../config/config.php` 或站点内绝对/相对路径，删除分类即删除任意文件。

## 原理

- **写入**：`category.ctrl.php` 组装 `$nav` 数组时，`icontype != 1` 分支执行 `$nav['icon'] = $_GPC['iconfile'];`，随后 `pdo_insert('site_nav', $nav)` 存入数据库；`iconfile` 未做路径/扩展名校验。
- **删除**：删除分类时先查 `site_nav` 得到 `$navs`，`foreach ($navs as $row) file_delete($row['icon']);`。
- **sink**：`framework/function/file.func.php` 的 `file_delete($file)`：
  `if (file_exists($file)) { @unlink($file); }`
  `if (file_exists(ATTACHMENT_ROOT . '/' . $file)) { @unlink(ATTACHMENT_ROOT . '/' . $file); }`
  第一处直接 `unlink` 数据库中的字符串，相对路径以 PHP 进程工作目录解析、也可写绝对路径；第二处拼接附件根目录但未过滤 `../`，仍可穿越。
- **二次存储**：恶意路径先落库、后在删除动作触发，属于存储型/二次注入式文件删除，常规只盯请求参数的防护容易漏掉。
- 危害：删除配置文件、锁文件、安装标记、其它站点文件，可导致重装、拒绝服务或配合重装接管；具体破坏取决于可写权限。

## 触发条件

- WeEngine 0.8（原文版本）后台可登录（管理员或等价权限）。
- 分类编辑功能允许设置导航图标 URL/路径（`iconfile`）且无校验。
- `data/` 与站点目录对 PHP 进程可写，目标文件存在且可删。

## 利用步骤

1. 进入后台「分类管理/添加分类」，把 `iconfile` 设为目标文件相对或绝对路径（如 `../config/config.php`、`/var/www/html/install.lock`）。
2. 保存分类，`icon` 值进入 `site_nav` 表。
3. 删除该分类，触发 `file_delete($row['icon'])`，`unlink` 删除目标文件。
4. 用同样方式批量删除关键文件，或删除安装锁后访问安装目录重装。

## PoC

```http
POST /web/index.php?c=site&a=category&do=edit HTTP/1.1
Host: target
Cookie: <后台会话>
Content-Type: application/x-www-form-urlencoded

id=<分类id>&iconfile=../config/config.php&icontype=0&cname=test
```

```http
GET /web/index.php?c=site&a=category&do=delete&id=<分类id> HTTP/1.1
Host: target
Cookie: <后台会话>
```

## 变体与关联

- 变体：`icon` 也可在编辑分类时被直接更新；`ATTACHMENT_ROOT.'/'.$file` 分支用 `../../` 穿越附件目录。
- 关联：其它 CMS 的「后台字段落库、删除时 unlink（二次注入）」文件删除卡；文件删除常作为重装/删锁前置原语。
- 边界：`file_delete` 若加 `realpath` 前缀校验、iconfile 白名单校验、或 data/配置目录不可写时失效。

## 检测与防御

- 检测：后台请求 `iconfile` 含 `../`、绝对路径；`site_nav.icon` 出现路径值；审计 `file_delete` 的所有调用点与数据来源。
- 防御：icon 字段只允许站内附件相对路径并校验前缀（realpath + 目录边界）；`file_delete` 内做路径规范化与允许根目录限制；后台删除操作加二次确认与日志。
