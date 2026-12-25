---
id: web-php-rce-opcache-file-cache-memory-cache-bypass-obsolete-file
title: PHP7 OPcache 文件缓存 webshell 绕过内存缓存（file_cache_only=0）：等服务器重启让文件缓存回填内存，或用框架中从未加载的过时文件（如 WordPress registration-functions.php）的 .bin 覆盖后请求
type: scenario
domain: web
path: web/php/rce
technique: opcache-file-cache-memory-cache-bypass-obsolete-file
tags:
- php
- opcache
- webshell
- rce
- file-cache
- memory-cache
- wordpress
- bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1525
  verified_at: '2026-12-22T11:05:32+08:00'
  notes: 已对照原文与 6 张本地图核对：file_cache_only=0 内存缓存优先、等服务器重启由文件缓存回填内存、或选 WordPress 中过时未加载的 wp-includes/registration-functions.php 覆盖其 .bin 后请求加载，均与原文一致；?cmd=id 返回 uid=33(www-data) 见图 04；原公司博客名未入卡。
url: /docs/web/php/rce/web-php-rce-opcache-file-cache-memory-cache-bypass-obsolete-file/
draft: false
kb_aliases:
- OPcache file_cache_only=0 绕过
- OPcache 内存缓存绕过
- WordPress registration-functions.php opcache
- 过时文件 opcache 缓存覆盖
- OPcache 重启回填内存缓存
---

## 一句话结论

PHP7 OPcache 未开启 `file_cache_only`（默认 `file_cache_only=0`，内存缓存优先）时，单纯覆盖文件缓存 `.bin` 不会立即生效；绕过方式有两种：等 Web 服务器重启后内存缓存为空、OPcache 用文件缓存回填内存从而执行 webshell；或不重启，选框架中已过时、运行时从不加载（因此没有内存缓存）的文件（如 WordPress 的 `wp-includes/registration-functions.php`），把它的 `.bin` 覆盖为 webshell 缓存后请求该文件，OPcache 就会加载上传的缓存。

## 原理

- OPcache 有两层：共享内存缓存（SHM）与文件缓存（`opcache.file_cache`，目录形如 `/tmp/opcache/<system_id>/<原路径>.bin`）。`file_cache_only=1` 时只用文件缓存；PHP 7 默认 `file_cache_only=0`，内存缓存优先。
- 若内存缓存中已有目标脚本的字节码，覆盖文件缓存不会被使用（原文：如果内存缓存方式的优先级高于文件缓存，那么重写后的 OPcache 文件（webshell）是不会被执行的）。
- **绕过 1（需重启）**：Web 服务器重启后内存缓存为空，OPcache 会用文件缓存的数据填充内存缓存 → webshell 执行。原文评价此方法较鸡肋（需重启）。
- **绕过 2（无需重启）**：WordPress 等框架的发布包中仍保留许多过时、不再被加载的文件（原文举例 `wp-includes/registration-functions.php`）。这些文件运行时从不被加载 → 没有内存缓存（也没有文件缓存）→ 上传 webshell 的二进制缓存为 `registration-functions.php.bin` → 请求 `/wp-includes/registration-functions.php` → OPcache 加载上传的 `registration-functions.php.bin`。
- 前提仍是：存在上传/任意写漏洞能写到 OPcache 文件缓存目录（原文：运行 Web 服务的用户对 `/tmp/opcache/` 子目录及文件有写权限）；知道 `system_id`、Web 目录与缓存目录结构。

## 触发条件

- PHP 7.0 启用 OPcache 且配置了 `opcache.file_cache`（默认 `file_cache_only=0`）。
- 存在能把文件写到 OPcache 缓存目录的上传/写漏洞。
- 能通过 phpinfo 等获取 OPcache 配置、缓存目录、Web 目录并计算 `system_id`。
- 绕过 2 需目标框架存在从未加载的过时文件且可被请求访问。

## 利用步骤

1. 通过 phpinfo 获取 opcache 配置（file_cache 目录、file_cache_only、validate_timestamps）、Web 目录，并由 phpinfo 中的字段计算 system_id（原文提到可用公开脚本由 phpinfo 计算）。
2. 本地同版本同配置生成 webshell 的 `.bin` 并改 system_id（见关联卡）。
3. 若 `file_cache_only=1`：直接覆盖目标脚本 `.bin`。
4. 若 `file_cache_only=0`：
   - a) 覆盖目标脚本 `.bin` 后等待 Web 服务器重启，重启后访问目标脚本；
   - b) 选一个过时且从未加载的文件（如 WordPress `wp-includes/registration-functions.php`），上传其 `.bin` 覆盖缓存目录中对应路径，再请求该文件。
5. 访问后 webshell 执行（原文截图：`?cmd=id` 返回 `uid=33(www-data)`）。

## PoC

原文给出条件与步骤（无独立脚本）：

```text
; php.ini
opcache.file_cache_only = 0
opcache.file_cache = /tmp/opcache

# 上传 webshell 缓存覆盖（示例路径）
/tmp/opcache/<system_id>/var/www/.../wp-includes/registration-functions.php.bin

# 请求该过时文件，OPcache 加载上传的 .bin
GET /wp-includes/registration-functions.php
```

## 变体与关联

- 关联：[[web-php-rce-opcache-file-cache-bin-webshell-systemid-timestamp]]（基础技术：本地生成 `.bin`、改 system_id/timestamp、上传覆盖）、[[web-php-rce-opcache-file-cache-timestamp-validation-bypass-preserved-mtime]]（validate_timestamps=1 的时间戳绕过）。
- 变体：其它框架发布包中从未加载的过时文件；服务器重启回填内存缓存。
- 边界：需能写入 OPcache 缓存目录；需知道 `system_id` 与缓存目录结构；原文截图环境为 `172.16.208.131:8081/scenario_2/` 的「Upload a file at the path of your choice」上传点。

## 检测与防御

- 防御：禁用 `file_cache_only`（设为 0）；启用 `validate_timestamps`（原文给出的两项防御）；收紧 OPcache 缓存目录权限，禁止 Web 用户写入；修复上传漏洞。
- 检测：`/tmp/opcache/<system_id>/` 下 `.bin` 被非 PHP 进程改写；对框架中过时文件的异常请求；上传点写入 `.bin` 路径。
