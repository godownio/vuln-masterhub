---
id: web-php-rce-opcache-file-cache-bin-webshell-systemid-timestamp
title: PHP7 OPcache 文件缓存二进制 Webshell：本地同版本生成 index.php.bin 并改 system_id/timestamp，经上传路径穿越写入 /tmp/cache/<system_id>/ 让 include 执行恶意字节码
type: scenario
domain: web
path: web/php/rce
technique: opcache-file-cache-bin-webshell-systemid-timestamp
tags:
- php
- opcache
- webshell
- file-upload
- rce
- bytecode-cache
- path-traversal
- system-id
- timestamp
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:27:09+08:00'
  notes: 已对照原文与图 01 核对：phpinfo 显示开启 opcache 且 validate_timestamps=1；system_id 由 PHP 7.0.28 / API320151012,NTS / BIN_SIZEOF_CHAR48888 / x86_64 算得 7badddeddbd076fe8352e80d8ddf3e73；time→reset→time 两次相等卡出 timestamp 1522472132；010 Editor 改 system_id/timestamp 后经 upload 路径穿越以 index.php.bin 写入 /tmp/cache/<system_id>/，.bin 绕开 extension 含 h 的过滤，action=shell include 时命中缓存执行。图 01 数值（mem_size 1408、checksum 140063732686408、filename /var/www/html/san…）与卡一致。dedup 仅自身自比，余为 related 非同链；未实测复现。
url: /docs/web/php/rce/web-php-rce-opcache-file-cache-bin-webshell-systemid-timestamp/
draft: false
kb_aliases:
- OPcache 二进制 webshell
- opcache 缓存文件覆盖 getshell
- index.php.bin 覆盖
- PHP7 opcache 文件缓存利用
- system_id timestamp 修改 opcache
- validate_timestamps 绕过
---

## 一句话结论

PHP7 开 OPcache 文件缓存时，可以本地同版本同配置同绝对路径生成目标 include 脚本的 OPcache 缓存 `.bin`，把 `system_id` 与 `timestamp` 字段改成目标值，再借上传点的路径穿越把 `.bin` 传到 `/tmp/cache/<system_id>/<脚本绝对路径>.bin`（`.bin` 后缀绕过 `.php` 过滤）；应用 `include` 该脚本时 PHP 命中缓存、直接执行攻击者的字节码，不需要真的写出 `.php`。

## 原理

- **OPcache 文件缓存**：脚本编译后的 op_array 会按 `opcache.file_cache` 目录写成缓存文件，路径为 `<file_cache>/<system_id>/<脚本绝对路径>.bin`（原文默认 `/tmp/cache/<system_id>/var/www/.../index.php.bin`）。
- **命中条件**：`opcache.validate_timestamps=1` 时 PHP 会校验缓存内字段与磁盘脚本是否一致，其中 `system_id` 标识 PHP 构建（PHP 版本、Zend Extension ID、Zend Bin ID、体系结构），`timestamp` 必须等于目标脚本文件的时间戳（原文称创建时间）。原文由 phpinfo 算得 `system_id = 7badddeddbd076fe8352e80d8ddf3e73`（PHP 7.0.28、Zend Extension ID `API320151012,NTS`、Zend Bin ID `BIN_SIZEOF_CHAR48888`、x86_64）。
- **缓存文件结构**（010 Editor 的 `OPCACHE_x86_64.bt` 模板）：`_zend_file_cache_metainfo` 在偏移 0：`magic[8]="OPCACHE"` @0x00、`system_id[32]` @0x08、`mem_size` @0x28、`str_size` @0x30、`script_offset` @0x38、`timestamp` @0x40、`checksum` @0x48；其后是 `cached_script`（`_string filename` @0x1F8 存脚本绝对路径、`_op_array main_op_array` @0x58、`function_table` @0x128、`class_table` @0x160）。
- **过滤绕过**：原文上传点 `$name = $dir . $_GET["name"]`，用 `preg_match("/[^a-zA-Z0-9.\/]/", $name)` 只放行字母数字点斜杠（所以 `/` 可做路径穿越），`stristr(pathinfo($name)["extension"], "h")` 只挡扩展名含 h 的文件（php/php5/phtml 被拦），`.bin` 可以通过。
- **执行点**：原文 `shell` 动作先 `ini_set("open_basedir", "/var/www/html/$dir:/var/www/html/flag")` 再 `include $dir . "index.php"`——include 时命中我们写入的 opcache 文件，执行其中缓存的攻击者字节码（原文 payload 在放行的 open_basedir 内读 flag）。
- **时间戳 gotcha**：`validate_timestamps=1` 时必须把缓存里的 `timestamp` 改成目标脚本的实际时间。原文利用应用自带的 `time` / `reset` 接口卡秒：`reset` 清空目录（删掉 index.php），下次请求入口代码 `if(!file_exists($dir."index.php")) touch(...)` 重建它；`time` → `reset` → `time` 两次 `time()` 返回值相等即说明重建落在同一秒，该值就是 index.php 的 mtime（原文 1522472132）。

## 触发条件

- PHP 7 + OPcache 启用文件缓存（`opcache.file_cache` 指向可写目录，默认 /tmp/cache），且 `validate_timestamps=1` 时需要把 timestamp 对齐目标文件。
- 有上传/写文件点能把任意内容写到 `/tmp/cache/<system_id>/<脚本绝对路径>.bin`（路径穿越），后缀过滤放行 `.bin`。
- 应用会 `include` 一个已存在的脚本（如 index.php），其绝对路径就是我们上传 `.bin` 的缓存路径。
- 能读到 phpinfo 一类信息（PHP 版本、Zend Extension ID、Zend Bin ID、架构、opcache 配置）来算 system_id 与确认配置。

## 利用步骤

1. 看 `phpinfo`：opcache 是否开启、file_cache 目录、validate_timestamps；取 PHP version、Zend Extension ID、Zend Bin ID、架构，按公开 php7-opcache 覆盖工具的方法算 system_id（原文 7badddeddbd076fe8352e80d8ddf3e73）。
2. 本地起同版本、同配置、同绝对路径的 PHP 项目，把 payload 写进目标脚本（index.php），访问它以在 `/tmp/cache/<system_id>/<脚本绝对路径>.bin` 生成缓存。
3. 用 010 Editor + `OPCACHE_x86_64.bt` 打开该 bin：把 `system_id` 改成目标值、`timestamp` 改成目标脚本的 mtime（原图 01：system_id、timestamp 1522472132、filename `/var/www/html/san.../index.php`、mem_size 1408、checksum 140063732686408）。
4. 拿时间戳：原文 `action=time` → `action=reset` → `action=time`，两次 time 相等即得（reset 删 index.php 后入口 touch 重建，落在同一秒）。
5. 传 `.bin`：`action=upload&name=/../../../../../../tmp/cache/<system_id>/var/www/sandbox/<sha1(REMOTE_ADDR)>/index.php.bin`（原文路径），`.bin` 后缀通过 `stristr(ext,"h")` 检查。
6. 请求 `action=shell` → `include index.php` → 命中被替换的 opcache → 执行 payload（如读 flag）。

## PoC

```text
# 上传 name 拼出的落地路径（.bin 写进 opcache 文件缓存，后缀绕过含 h 的过滤）
/../../../../../../tmp/cache/<system_id>/var/www/sandbox/<sha1(REMOTE_ADDR)>/index.php.bin

# 010 Editor 模板 OPCACHE_x86_64.bt 读到的 _zend_file_cache_metainfo（原图 01）
0x00 char[8]  magic         = "OPCACHE"
0x08 char[32] system_id     = 7badddeddbd076fe8352e80d8ddf3e73   <-- 改成目标 system_id
0x28 int64    mem_size      = 1408
0x30 int64    str_size      = 0
0x38 int64    script_offset = 0
0x40 int64    timestamp     = 1522472132                       <-- 改成目标 index.php 的 mtime
0x48 int64    checksum      = 140063732686408
0x50          cached_script: _string filename @0x1F8 = /var/www/html/sandbox/<sha1(ip)>/index.php
```

```php
// 上传过滤（原文）
$name = $dir . $_GET["name"];
if (preg_match("/[^a-zA-Z0-9.\/]/", $name) ||
    stristr(pathinfo($name)["extension"], "h")) {
    break;   // .bin 能过，.php 被 extension 含 "h" 挡住
}
move_uploaded_file($_FILES['file']['tmp_name'], $name);

// 执行点（原文）
case 'shell':
    ini_set("open_basedir", "/var/www/html/$dir:/var/www/html/flag");
    include $dir . "index.php";
```

## 变体与关联

- [[code-analysis-reverse-opcache-bin-disassemble-vld-opcode-restore]] — 反向：拿到目标 opcache `.bin` 后如何反汇编并还原 PHP 源码。
- [[code-analysis-reverse-php-vld-opcode-llm-decompile]] — VLD opcode → LLM 还原源码结构。
- [[web-php-rce-disable-functions-ffi-preload-gadget-php-exec]]、[[web-php-nextphp-preload-serializable-variable-function-ffi-cdef-system]] — 另一类 OPcache 相关（preload）利用。
- [[web-php-rce-serialized-cache-file-embedded-php-tag-exec]] — 配置缓存文件里写 `<?php ?>` 标签被解析执行（另一种「缓存文件变代码」）。

## 检测与防御

- 防御：上传端别把 `$_GET["name"]` 直拼进落地路径（做 basename + 目标目录规范化，禁止 `../`）；上传目标目录只允许写入独立目录并禁执行；`opcache.file_cache` 目录不要与上传/临时目录混在一起（权限收紧、不可被 web 用户写）。
- 检测：上传请求 name 含 `../` 或落到 /tmp/cache；`/tmp/cache/<system_id>/` 下出现非 PHP 自身生成的 `.bin`；phpinfo 对未授权访问开放。
- 审计：上传点「正则黑名单 + 直拼路径 + include 固定路径」组合；应用是否存在 `time()`/`reset` 类接口泄漏文件 mtime。
