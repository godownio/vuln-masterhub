---
id: web-php-open-basedir-mod-vhost-alias-host-document-root-escape
title: Apache mod_vhost_alias + Host 头操纵 DOCUMENT_ROOT：auto_prepend_file 的 ini_set(open_basedir) 被放宽，逃逸每用户 PHP 沙盒
type: scenario
domain: web
path: web/php/open-basedir-bypass
technique: mod-vhost-alias-host-docroot-open-basedir-widen-escape
tags:
- php
- open-basedir
- apache
- mod-vhost-alias
- host-header
- sandbox-escape
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:38:31+08:00'
  notes: 已对照原文与图11\13\14核对：auto_prepend_file + init.php 的 ini_set(open_basedir, DOCUMENT_ROOT\;C:\Users\ADMINI~1\AppData\Local\Temp\)、Host 去掉 sha1 前缀后 open_basedir 从 \var\www\sandbox\<sha1>\;C:\Users\ADMINI~1\AppData\Local\Temp\ 放宽为 \var\www\sandbox\;C:\Users\ADMINI~1\AppData\Local\Temp\、\ 返回 403 而 \<sha1>\index.php 可访问 均与原文一致；赛事域名已替换为 <domain>\<sha1> 占位；已删去原文无据的『按 IP』推断；卡内无比赛名\题名\flag\赛事域名；domain=web 与 path 首段一致；原文无 CVE\版本表述，affected_versions 留空。dedup 无同链既有卡。
url: /docs/web/php/open-basedir-bypass/web-php-open-basedir-mod-vhost-alias-host-document-root-escape/
draft: false
kb_aliases:
- mod_vhost_alias open_basedir 逃逸
- Host 头 open_basedir 绕过
- DOCUMENT_ROOT 沙盒逃逸
- auto_prepend_file ini_set open_basedir
- 去掉子域 Host 放宽 open_basedir
- apache mod_vhost_alias Host 头 沙盒
---

## 一句话结论

给每个访客分一个 `DOCUMENT_ROOT=/var/www/sandbox/<sha1>/` 的 PHP 沙盒，并用 `auto_prepend_file` 的全局 init.php 执行 `ini_set("open_basedir", $_SERVER['DOCUMENT_ROOT']."/:/tmp/")`。Apache 用 `mod_vhost_alias` 按 Host 头映射 docroot：把 Host 去掉 `<sha1>.sandbox.` 前缀后，`DOCUMENT_ROOT` 变成 `/var/www/sandbox`，open_basedir 随之从 `/var/www/sandbox/<sha1>/:/tmp/` 放宽为整个 `/var/www/sandbox/:/tmp/`，于是可以访问沙盒根下的 init.php 等文件。

## 原理

- 环境：Apache + `mod_vhost_alias`（`VirtualDocumentRoot` 按 Host 动态拼目录），每个访客 `DOCUMENT_ROOT=/var/www/sandbox/<sha1>/`；PHP 通过 `auto_prepend_file`（如 `/var/www/sandbox/init.php`）在每个脚本前执行 `ini_set("open_basedir", $_SERVER['DOCUMENT_ROOT']."/:/tmp/");`。
- 关键点：open_basedir 的取值 **依赖 `$_SERVER['DOCUMENT_ROOT']`**，而 DOCUMENT_ROOT 又由 Host 头（mod_vhost_alias）决定——两者未绑定校验。
- 正常 Host（`<sha1>.sandbox.<domain>`）→ DOCUMENT_ROOT=`/var/www/sandbox/<sha1>` → open_basedir=`/var/www/sandbox/<sha1>/:/tmp/`，只能看自己的目录。
- 伪造 Host 为 `.<domain>` 或 `sandbox.<domain>` 等能匹配到更浅层的 vhost → DOCUMENT_ROOT=`/var/www/sandbox` → open_basedir=`/var/www/sandbox/:/tmp/`，权限被放大到所有访客目录 + 沙盒根。
- 原文验证：请求 `Host: .<domain>` 时 phpinfo 的 open_basedir 从 `/var/www/sandbox/<sha1>/:/tmp/` 变为 `/var/www/sandbox/:/tmp/`；请求 `/` 得 403（该 vhost docroot 下无 index.php），但请求 `/<sha1>/index.php` 正常，且该脚本可读 `/var/www/sandbox/init.php`（拿到 init.php 里的 flag）。
- 边界：需要 mod_vhost_alias 的 VirtualDocumentRoot 从 Host 解析出更浅的目录；若 vhost 用 `ServerName`/固定 docroot 或 Host 白名单则无效。

## 触发条件

- Apache 使用 `mod_vhost_alias`（`VirtualDocumentRoot`）按 Host 动态映射目录。
- 应用用 `auto_prepend_file` + `ini_set('open_basedir', $_SERVER['DOCUMENT_ROOT']...)` 设置沙盒，且未校验 Host。
- 沙盒根（或其它目录）下有可读敏感文件（flag、配置、其他用户数据）。

## 利用步骤

1. 正常访问一次，读 phpinfo/报错确认 DOCUMENT_ROOT 与 open_basedir 形如 `/var/www/sandbox/<sha1>/:/tmp/`。
2. 抓包改 Host：去掉 `<sha1>.sandbox.` 前缀（如 `Host: .<domain>` 或 `Host: sandbox.<domain>`），请求同一路径（如 `/<sha1>/index.php`）。
3. 观察 open_basedir 是否变为 `/var/www/sandbox/:/tmp/`。
4. 再利用目录遍历 / 直接访问 / 包含 读 `/var/www/sandbox/init.php`（或任意子目录文件）。

## PoC

原始（正常）请求与改 Host 的对比：

```http
GET /index.php HTTP/1.1
Host: <sha1>.sandbox.<domain>
```

```http
GET /<sha1>/index.php HTTP/1.1
Host: .<domain>
```

init.php 关键代码（原文截图）：

```php
ini_set("open_basedir", $_SERVER['DOCUMENT_ROOT']."/:/tmp/");
// flag: <...>
```

两种情况下 echo 出的 open_basedir：

```text
/var/www/sandbox/<sha1>/:/tmp/     # 正常
/var/www/sandbox/:/tmp/               # 伪造 Host 后
```

## 变体与关联

- open_basedir 其它逃逸路线：[[web-php-open-basedir-bypass-classic-methods]]、[[web-php-open-basedir-bypass-getcwd-race]]、[[web-php-open-basedir-bypass-curl-protocols-all]]。
- 同源思路：凡是 `_SERVER['DOCUMENT_ROOT']`/`HTTP_HOST` 参与安全边界（include 路径、open_basedir、上传目录）的，都应把 Host 当不可信输入。
- 变体：`Host: localhost`、`Host: sandbox` 等也可试出更浅 docroot；若 docroot 从 Host 末段拼出，还可试 `a.b.<domain>` 等更多层级。

## 检测与防御

- open_basedir 不要基于 `$_SERVER['DOCUMENT_ROOT']` 动态计算，应使用固定/与服务端会话绑定的路径。
- Apache 用固定 VirtualHost + ServerName 白名单，或 mod_vhost_alias 的 `VirtualDocumentRoot` 只匹配预期 Host 格式并拒绝可疑 Host。
- 审计 `auto_prepend_file` 中所有依赖 Host 头的安全设置；对 Host 做严格正则校验。
