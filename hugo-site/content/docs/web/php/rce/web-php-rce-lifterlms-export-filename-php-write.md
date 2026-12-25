---
id: web-php-rce-lifterlms-export-filename-php-write
title: LifterLMS export_admin_table 用未校验 filename 拼 LLMS_TMP_DIR 且导出内容可控：学生资料写入 .php 导出文件后访问即执行（CVE-2020-6008）
type: scenario
domain: web
path: web/php/rce
technique: wordpress-ajax-export-filename-arbitrary-php-file-write
tags:
- web
- wordpress
- plugin
- lms
- lifterlms
- arbitrary-file-write
- file-extension-bypass
- php
- rce
- cve-2020-6008
cve:
- CVE-2020-6008
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1186
  verified_at: '2026-12-13T20:25:43+08:00'
  notes: 已对照原文核对：LLMS_AJAX::handle 按 action call_user_func 分发、export_admin_table 将未校验 filename 传入 generate_export_file 后 fopen(LLMS_TMP_DIR.$filename,a+)、profile 姓氏写入 <?php /* 并访问文件执行与原文一致；原文未给受影响版本，保持为空；PoC 未实测
url: /docs/web/php/rce/web-php-rce-lifterlms-export-filename-php-write/
draft: false
kb_aliases:
- CVE-2020-6008
- LifterLMS 任意文件写
- export_admin_table
- generate_export_file
- LLMS_Table
- LLMS_TMP_DIR
- LMS 插件文件写入 RCE
---

## 一句话结论

LifterLMS 的 admin-ajax 分发 `LLMS_AJAX::handle()` 用 `call_user_func('LLMS_AJAX_Handler::' . $request['action'], $request)` 调用处理函数；其中 `export_admin_table()` 按请求的 `handler` 实例化 `LLMS_Table_*` 类，并把未校验扩展名的 `filename` 传给 `generate_export_file()`，后者直接 `fopen(LLMS_TMP_DIR . $filename, 'a+')`。攻击者（任意已登录学生）把 filename 设为 `shell.php`，再借助导出内容中可控的字段（如个人资料姓名）写入 PHP 代码，访问该导出文件即由 PHP 解析执行（CVE-2020-6008）。

## 原理

- **入口分发**：LifterLMS 把 admin-ajax 请求接到 `LLMS_AJAX::handle()`；回调先 `check_ajax_referer(self::NONCE)` 校验 nonce，随后不做动作白名单就 `call_user_func('LLMS_AJAX_Handler::' . $request['action'], $request)`。`action` 可控使攻击者可调用 `LLMS_AJAX_Handler` 中任意静态处理方法（类名前缀固定，限制了跨类调用）。
- **文件名 sink**：`export_admin_table($request)` 取 `$request['handler']` 组成 `LLMS_Table_<handler>` 类名并实例化，再把 `$request['filename']` 原样传给 `generate_export_file($request, $file)`。
- **扩展名校验缺失**：`generate_export_file($args = array(), $filename = null, $type = 'csv')` 只判断 `$type !== 'csv'` 时返回 false；调用处没有传 `$type`，默认 `csv` 直接通过，之后 `$file_path = LLMS_TMP_DIR . $filename` 并 `fopen($file_path, 'a+')`——`filename` 可以是 `shell.php`，落点位于插件临时目录。
- **内容可控**：导出内容来自所选表格的数据行。注册学生可在 profile 修改姓氏等字段为 `TEST <?php phpinfo(); /*`：WordPress 输入过滤不在同一输入中处理 `<`/`>`（原文表述），`/*` 注释掉文件后续内容，使导出文件成为语法有效的 PHP 片段。选择包含该学生数据的表格（如课程学生表）即可把 payload 写进文件。
- **为什么形成 RCE**：文件以 `.php` 扩展名落在 Web 可访问目录 `LLMS_TMP_DIR`（如 uploads 下插件临时目录），访问即被 PHP 解释器执行；攻击者无需管理员权限，只需一个有效的 ajax_nonce（学生页面即可取得）与可编辑的个人资料。

## 触发条件

- 目标启用 LifterLMS 插件（原文未给出受影响版本区间）。
- 攻击者持有任意已登录账号（学生即可），并能取得页面上的有效 `ajax_nonce`。
- 攻击者资料字段（如姓氏）可写入 `<?php ... /*` 一类内容。
- `LLMS_TMP_DIR` 位于 Web 可访问路径且该目录下 `.php` 会被执行。

## 利用步骤

1. 以学生账号登录，打开包含 LifterLMS AJAX 的页面，抓取有效 `ajax_nonce`（以及请求用到的其他参数）。
2. 在个人资料页把姓氏改为 `TEST <?php phpinfo(); /*`（或更完整的 webshell 片段，注意用 `/*` 吃掉后续 CSV 内容）。
3. 请求 `admin-ajax.php`：`action=export_admin_table&handler=<含自己数据的表>&filename=shell.php&ajax_nonce=<nonce>`，使 `fopen('LLMS_TMP_DIR/shell.php','a+')` 落地文件并写入导出内容（含 payload）。
4. 按目标实际路径访问 `LLMS_TMP_DIR/shell.php`（通常位于 `wp-content/uploads/` 下的插件临时目录），确认 PHP 执行（phpinfo / 命令输出）。
5. 完成后删除导出文件或按授权要求清理痕迹。

## PoC

```http
POST /wp-admin/admin-ajax.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

action=export_admin_table&handler=Course_Students&filename=shell.php&ajax_nonce=<nonce>
```

导出内容中的 payload（写入个人资料字段）：

```text
TEST <?php phpinfo(); /*
```

访问 `https://target/<LLMS_TMP_DIR>/shell.php` 即执行；`filename` 是否需要 `../` 跳到可访问目录、nonce 的实际字段名（随 `self::NONCE` 常量）均以目标版本页面为准。

## 变体与关联

- **同模式文件写**：凡是“导出/报表功能 + 用户可控 filename + 相对路径拼接 + 内容来自可编辑数据”的组合，都可尝试扩展名绕过与内容注入；本篇的差异在于内容不是完全可控，需要用注释符处理 CSV 尾部并用可编辑资料字段承载 payload。
- **关联**：[[web-php-rce-bluecms-tpl-manage-tpl-name-traversal-write]]、[[web-php-rce-cmseasy-cve-2021-42643-template-save-file-write]]（PHP 文件写 → Web 访问执行）；[[web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability]]（WordPress 插件 AJAX 入口缺校验的同类审计面）。
- **边界**：nonce 校验要求有登录会话；`LLMS_TMP_DIR` 不可 Web 访问、目录禁止 PHP 执行、或导出内容被 HTML 实体化/过滤时失败；原文未给出受影响版本与实测截图。

## 检测与防御

- **检测**：`admin-ajax.php` 中 `action=export_admin_table` 且 `filename` 含 `.php`/路径分隔符的请求；`LLMS_TMP_DIR` 下出现非 CSV 扩展名文件；导出目录中文件的创建时间与用户资料修改时间接近；Web 访问日志中出现对临时目录 `.php` 文件的请求。
- **防御**：升级 LifterLMS 修复版本；导出文件名改为服务端生成并强制 `csv` 扩展名、拒绝路径分隔符；`LLMS_TMP_DIR` 移到 Web 根之外或禁止 PHP 执行；对导出内容做转义/前缀引号处理；为 AJAX 动作加能力校验并限制非管理员可用动作。
