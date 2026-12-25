---
id: web-php-rce-opcache-file-cache-timestamp-validation-bypass-preserved-mtime
title: PHP7 OPcache 文件缓存 webshell 绕过 validate_timestamps=1：利用框架发布包 zip/tar 保留的旧文件时间戳（自 2012 未改的 WordPress 文件），把 .bin 头部 timestamp 字段改成该值
type: scenario
domain: web
path: web/php/rce
technique: opcache-file-cache-timestamp-validation-bypass-preserved-mtime
tags:
- php
- opcache
- webshell
- rce
- file-cache
- timestamp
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
  verified_at: '2026-12-22T11:05:06+08:00'
  notes: 已对照原文与图 05/06 核对：validate_timestamps=1 比对源文件与缓存时间戳、框架 zip/tar 解压保留 mtime、registration-functions.php 与 registration.php 为 2012-01-08 12:01 176 字节、.bin 头 timestamp 位于 0x34（图 06 模板与十六进制一致，原文称 34 字节偏移），system_id/mem_size/str_size/checksum 字段与截图一致；原公司博客名未入卡。
url: /docs/web/php/rce/web-php-rce-opcache-file-cache-timestamp-validation-bypass-preserved-mtime/
draft: false
kb_aliases:
- OPcache validate_timestamps 绕过
- opcache 时间戳校验绕过
- WordPress 旧文件时间戳 opcache
- .bin timestamp 偏移 0x34
- opcache 缓存时间戳
---

## 一句话结论

PHP7 OPcache 开启 `validate_timestamps=1` 时会比对源文件与缓存文件的时间戳，不匹配就丢弃缓存并重新生成；但只要攻击者知道目标源文件的时间戳，把上传 `.bin` 头部 `timestamp` 字段改成该值即可通过校验。框架发布包（如 WordPress）用 zip/tar 解压时保留原 mtime，很多文件多年未改（原文截图中 `registration-functions.php` / `registration.php` 为 2012-01-08 12:01、176 字节），跨版本时间戳一致，攻击者可直接使用该已知时间戳。

## 原理

- `opcache.validate_timestamps=1` 时，OPcache 会把被请求 PHP 源文件的 timestamp 与对应缓存文件的 timestamp 比较；不一致则丢弃缓存并重新生成（原文：如果两个时间戳不匹配，缓存文件将被丢弃，并且重新生成一份新的缓存文件）。
- 缓存 `.bin` 的头部 `_zend_file_cache_metainfo` 含 timestamp 字段。原文称时间戳在「34 字节偏移处」；对照原文截图（OPCACHE_x86.bt 模板：`magic[8]`@0x00、`system_id[32]`@0x08、`mem_size`@0x28、`str_size`@0x2C、`script_offset`@0x30、`timestamp`@0x34、`checksum`@0x38，本构建为 4 字节字段）应为十六进制 0x34（截图高亮 `28 F0 18 57` = 2016-04-21 15:22:16）。
- 很多框架发布包用 zip/tar 打包，解压时保留文件 mtime（原文：在 WordPress 这类框架里，很多源文件的时间戳在解压 zip 或 tar 包的时候都是不会变的）。截图显示 wp-includes 下 `registration-functions.php`、`registration.php` 都是 2012-01-08 12:01、176 bytes，2012 年之后从未修改，在多个 WordPress 版本中相同 → 攻击者知道该时间戳。
- 把本地生成的 webshell `.bin` 的 timestamp 字段改成目标源文件的已知时间戳，即可通过 `validate_timestamps=1` 校验。

## 触发条件

- PHP7 OPcache 启用文件缓存且 `validate_timestamps=1`。
- 存在能写 OPcache 缓存目录的上传/写漏洞。
- 目标存在时间戳已知的源文件（发布包中多年未改的过时文件，或 mtime 可推算/泄露的文件）。

## 利用步骤

1. 通过 phpinfo 获取 system_id、缓存目录、Web 目录。
2. 选一个时间戳已知的源文件（如 WordPress `wp-includes/registration-functions.php`，mtime 2012-01-08）。
3. 本地生成 webshell 的 `.bin`，把 system_id 改为目标值，并把 timestamp 字段（0x34）改为该源文件时间戳。
4. 上传覆盖 `/tmp/opcache/<system_id>/.../wp-includes/registration-functions.php.bin`。
5. 请求该文件 → 时间戳校验通过 → 执行 webshell。

## PoC

原文截图中的头部字段（OPCACHE_x86.bt 模板）：

```text
magic[8]      @0x00  = "OPCACHE"
system_id[32] @0x08  = e773fef1c87353b34cc2b9f38a6a0ff9   ; 目标 system_id
mem_size      @0x28  = 624
str_size      @0x2C  = 68
script_offset @0x30  = 0
timestamp     @0x34  = 28 F0 18 57 (04/21/2016 15:22:16)  ; 改成目标源文件 mtime
checksum      @0x38  = 1018765203
```

原文未给出完整 PoC 脚本；上述为原文截图数据。

## 变体与关联

- 关联：[[web-php-rce-opcache-file-cache-bin-webshell-systemid-timestamp]]（基础：本地生成 `.bin`、改 system_id/timestamp、上传覆盖）、[[web-php-rce-opcache-file-cache-memory-cache-bypass-obsolete-file]]（file_cache_only=0 内存缓存绕过）。
- 边界：需要知道目标源文件 mtime；不同 PHP 构建的头部字段布局可能不同（偏移随版本/架构变化，原文截图对应 Ubuntu 16.04 的 PHP 7.0 构建）；`file_cache_only=0` 时还需解决内存缓存问题。

## 检测与防御

- 防御：启用 `validate_timestamps=1`（原文）；禁用 `file_cache_only`；缓存目录不可被 Web 用户写；修复上传漏洞。
- 检测：缓存 `.bin` 的 timestamp 与源文件不符、`/tmp/opcache` 下 `.bin` 被异常改写；对过时文件的请求。
