---
id: web-php-phpmywind-admin-update-filename-arbitrary-file-read
title: phpMyWind 5.3 后台 update.php 的 filename 参数任意文件读取：读 include/conn.inc.php 取数据库口令，配合 /include/ 目录索引泄露
type: scenario
domain: web
path: web/php
technique: phpmywind-admin-update-filename-arbitrary-file-read
tags:
- php
- phpmywind
- arbitrary-file-read
- source-disclosure
- admin
- cms
- directory-listing
cve: []
affected_versions: phpMyWind 5.3
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T02:06:55+08:00'
  notes: 已对照原文与 14 张图片核对：/superadmin/update.php?filename=include%2Fconn.inc.php 响应 textarea 读出 conn.inc.php（$db_user=root、$db_pwd=rock1980）、/include/ 目录索引列表、后台版本 5.3 Beta 均与截图一致；原文明确写“低版本phpmywind 5.3 可以后台任意文件读取”，affected_versions 记为 phpMyWind 5.3。dedup 复核（dedup_a.out）：recommendation=new，related 3 均为其它 CMS/入口。
url: /docs/web/php/web-php-phpmywind-admin-update-filename-arbitrary-file-read/
draft: false
kb_aliases:
- phpMyWind 任意文件读取
- phpmywind 5.3 后台文件读取
- update.php filename
- include/conn.inc.php 泄露
- phpMyWind 后台编辑文件
- phpmywind 目录索引
---

## 一句话结论

phpMyWind 低版本（原文 5.3）后台 `/superadmin/update.php` 把 query 参数 `filename` 直接拼成要编辑/查看的文件路径，登录后台后请求 `update.php?filename=include%2Fconn.inc.php` 即把该文件源码带回响应（页面带 `保存文件` 表单，可能还可写），可读 `include/conn.inc.php` 拿到 `$db_user/$db_pwd` 等数据库口令；同站 `/include/` 未关目录索引，直接把 conn.inc.php 等文件清单列出来辅助定位。

## 原理

- **后台文件编辑页的 filename 参数**：phpMyWind 后台的更新/编辑文件功能用 `GET filename` 决定读写哪个文件（原文字段处显示 `include/conn.inc.php`），直接把用户输入拼进文件路径、未做白名单或 `realpath` 限定，因此可以相对路径读站内文件，也可 `../` 穿越读其它目录；响应 HTML 把文件内容放进 textarea，并带 POST 的「保存文件」提交（若保存侧同样无校验，则可进一步任意写——原文只用来读）。
- **为什么要读 include/conn.inc.php**：它是数据库连接配置（`$db_host/$db_user/$db_pwd/$db_name/$db_charset`），源码以 PHP 执行不回显，但被当文本读出来就是明文口令（原文实测读出 `root` / `rock1980`）；这些口令常与前面泄露的 SQL/其它服务（如 phpMyAdmin）复用。
- **/include/ 目录索引泄露**：Apache autoindex 未关闭时 `/include/` 列出 `common.func.php、config.cache.php、config.inc.php、conn.inc.php、mysql.class.php、page.class.php` 等 PHP 文件名，给出可读目标清单。
- **进入后台的前提**：原文这条链是在通过数据库（phpMyAdmin）往管理员表插入新管理员后登录 `/superadmin/default.php` 得到的——后台文件读本身需要后台权限，但配合数据库写权限就能把“只能进库”放大为“读源码/配置、再拿上传等后续入口”。

## 触发条件

- phpMyWind 低版本（原文 5.3）且后台 `/superadmin/` 可访问、已取得后台账号（或通过数据库插入管理员获得）。
- 后台 update.php 的 filename 参数可控且无路径过滤；Web 服务器开启目录索引（/include/ 可列目录）。
- Web 进程对目标文件有读权限。

## 利用步骤

1. 进入 phpMyWind 后台（`/superadmin/default.php`）。
2. 直接请求 `update.php?filename=include%2Fconn.inc.php`（或遍历文件名）——响应 textarea 里即 conn.inc.php 源码，读出数据库账号口令。
3. 用 `/include/` 目录索引枚举其它可读文件（config.inc.php、config.cache.php 等）；用 `../` 穿越读系统/站点配置文件。
4. 用读到的数据库口令登录 MySQL/phpMyAdmin 或复用为其它入口；需要时用页面「保存文件」测试写文件（原文未展开）。

## PoC

原文请求（截图）：

```http
GET /superadmin/update.php?filename=include%2Fconn.inc.php HTTP/1.1
Host: <target>
Cookie: PHPSESSID=<admin session>
```

响应中 textarea 带出的 conn.inc.php 源码（原文）：

```php
$db_host = 'localhost';
$db_user = 'root';
$db_pwd = 'rock1980';
$db_name = '...';
$db_charset = 'utf8';
```

`/include/` 目录索引（原文）：列出 `common.func.php`、`common.inc.php`、`config.cache.php`、`config.inc.php`、`conn.inc.php`、`func.class.php`、`mysql.class.php`、`mysqli.class.php`、`page.class.php` 等。

## 变体与关联

- 同类 CMS 后台任意文件读：[[web-php-pichome-textviewer-src-file-get-contents-arbitrary-read]]、[[web-php-thinkphp51-words-import-file-get-contents-traversal-read]]、[[web-php-centao-editor-edit-base64-pathtraversal-file-read]]。
- 目录索引/备份泄露类：[[pentest-initial-access-webroot-sql-backup-bcrypt-hashcat-login]]、[[pentest-initial-access-dirlisting-backup-sa-mssql-direct-ole-file-rw]]。
- 变体：`filename` 也接受绝对路径/多级 `../` 时可直接读系统文件；若 POST「保存文件」同样无校验，可尝试任意文件写（写 webshell）——原文未验证。
- 边界：phpMyWind 新版本修掉该参数或后台撤销该功能后不成立；`open_basedir`/权限限制会限制可读范围；目录索引关闭时需自行猜文件名。

## 检测与防御

- 后台文件编辑功能对 `filename` 做白名单（固定模板/文件名映射）、`realpath` 限定在指定目录；禁止 `../` 与绝对路径。
- Web 服务器关闭目录索引（`Options -Indexes`），限制被读配置的权限；phpMyWind 升级到修复版本。
- 检测：后台日志中出现 `update.php?filename=` 的异常路径（含 `%2F`、`..`、`conn.inc.php`）、后台会话的批量文件读取；访问 `/include/` 目录列表。
