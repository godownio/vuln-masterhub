---
id: web-generic-file-upload-user-ini-gif89a-script-longtag-auto-prepend
title: 上传过滤拦后缀/<? 内容/exif_imagetype 时用 .user.ini（GIF89a 前缀）+ <script language=php> 图片马绕过并 auto_prepend_file 执行
type: scenario
domain: web
path: web/generic/file-upload
technique: user-ini-image-header-script-longtag-upload-filter-bypass
tags:
- php
- file-upload
- user-ini
- auto-prepend-file
- gif89a
- exif-imagetype
- script-tag
- php5
- waf-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1278
  verified_at: '2026-12-14T23:33:50+08:00'
  notes: 已对照原文与9张图核对：后缀黑名单(php/php5/pht 被拒)、内容过滤拦 <? 回显 <? in contents!、exif_imagetype 无头回显 not image!、GIF89a 头绕过(.user.ini 与 a.jpg)、<script language='php'> 长标签图片马、auto_prepend_file 预包含访问上传目录 index.php 执行等均与原文一致；目标 nginx 1.10.3 仅为测试环境，原文未给受影响版本区间，未设置 affected_versions。
url: /docs/web/generic/file-upload/web-generic-file-upload-user-ini-gif89a-script-longtag-auto-prepend/
draft: false
kb_aliases:
- .user.ini 图片头绕过
- GIF89a .user.ini
- script language php 图片马
- user.ini exif_imagetype 绕过
- 上传目录 user.ini 预包含
---

## 一句话结论

上传接口用后缀黑名单（漏掉 `.user.ini`）、内容黑名单拦 `<?`、并调用 `exif_imagetype()` 校验图片时：把 `.user.ini` 写成 `GIF89a` 前缀 + `auto_prepend_file=a.jpg`，再上传 `GIF89a` 前缀、用 `<script language='php'>…</script>` 长标签写代码的 `a.jpg`，访问上传目录里已有的 PHP 文件（如 `index.php`）即由 `auto_prepend_file` 把图片马当 PHP 包含执行（长标签需 PHP 5.x）。

## 原理

- **.user.ini 目录级配置**：PHP 5.3.0+ 在 CGI/FastCGI（含 PHP-FPM）模式下从被执行脚本所在目录向上查找 `user_ini.filename`（默认 `.user.ini`），其中的 `PHP_INI_PERDIR`/`PHP_INI_USER` 配置覆盖 `php.ini`。`auto_prepend_file` 会在每个脚本执行前自动 `require` 指定文件（`auto_append_file` 在脚本末尾包含，遇 `exit()` 无效）。
- **被包含文件不看扩展名**：`auto_prepend_file=a.jpg` 时 PHP 按 PHP 代码解析 `a.jpg`，所以图片马可直接执行；只要上传目录下有一个可被访问的 PHP 文件（题目里是目录列出的 `index.php`），请求它即可触发。
- **绕过三层过滤**：
  1. 后缀黑名单只列 `php/php5/pht` 等，没有 `.user.ini`，`.user.ini` 与 `.jpg` 都能落盘；
  2. 内容过滤只拦 `<?`（回显 `<? in contents!`），因此 payload 改用 PHP 5 的长标签 `<script language='php'>...</script>`，不含 `<?` 也能被 PHP 解析（PHP 7.0 起该标签已移除）；
  3. 服务端调用 `exif_imagetype()`（无文件头时回显 `exif_imagetype:not image!`），给 `.user.ini` 和 `a.jpg` 都加 `GIF89a` 文件头即可通过；`.user.ini` 中无 `=` 的 `GIF89a` 行不影响后续 `auto_prepend_file` 指令的解析（原文实测生效）。
- **适用性**：比 `.htaccess` 广（不限 Apache，Nginx+PHP-FPM 也可）；条件是 PHP 为 CGI/FastCGI 模式且上传目录下存在可执行 PHP 文件；可配合上传路径穿越（`../` 未过滤）或隐藏在已有 PHP 文件的目录中做后门。

## 触发条件

- PHP 以 CGI/FastCGI 运行（`user_ini.filename` 未置空），`user_ini.cache_ttl` 默认 300 秒后生效。
- 上传接口后缀黑名单漏掉 `.user.ini`，且允许上传 `.jpg` 等文件；内容过滤只拦 `<?` 而不拦 `<script language=php>`；有 `exif_imagetype()`/`getimagesize()` 类型校验但可加 `GIF89a` 头绕过。
- 上传目录下存在可访问的 PHP 脚本（原文题目里有 `index.php`）。
- 目标为 PHP 5.x（长标签有效）；PHP 7+ 需换短标签 `short_open_tag=On` 或其他内容绕过。

## 利用步骤

1. 探测上传过滤：`.php/.php5/.pht` 被拒（illegal suffix）；普通内容带 `<?` 被拒（`<? in contents!`）；无文件头被拒（`exif_imagetype:not image!`）。
2. 上传 `.user.ini`，内容首行 `GIF89a` 过图片头校验，第二行 `auto_prepend_file=a.jpg`。
3. 上传 `a.jpg`，内容为 `GIF89a` + `<script language='php'>system('cat /flag');</script>`。
4. 访问上传目录下的 `index.php`（如 `http://target/uploads/<hash>/index.php`），等待 `user_ini.cache_ttl` 过期或目标重载 PHP-FPM 后即执行，返回命令输出。

## PoC

`.user.ini`：

```
GIF89a
auto_prepend_file=a.jpg
```

`a.jpg`：

```
GIF89a
<script language='php'>system('cat /flag');</script>
```

触发：访问 `http://target/uploads/<上传目录>/index.php`。若目标为 PHP 7+，可改为 `.user.ini` 写 `short_open_tag=On` + `auto_prepend_file=a.jpg`，`a.jpg` 内用 `<?=system('cat /flag');?>`/`<? ... ?>` 写法。

## 变体与关联

- 关联（机制核心）：[[web-php-file-inclusion-user-ini-auto-prepend-rce]] 讲 `.user.ini`/`auto_prepend_file`、`user_ini.cache_ttl`、`short_open_tag=On` 变体；本卡差异是上传过滤场景（后缀黑名单、`<?` 内容黑名单、`exif_imagetype` 文件头校验）与 `GIF89a` + `<script language='php'>` 组合绕过，触发条件与 PoC 不同。
- 长标签内容过滤绕过同族：[[web-generic-file-upload-script-language-php-longtag-content-filter-bypass]]；图片头 + LFI 解析：[[web-php-file-inclusion-upload-jpg-script-tag-lfi]]、[[web-php-file-inclusion-language-pref-path-traversal-image-polyglot-rce]]。
- 上传场景的 `.user.ini` 同类：[[web-generic-file-upload-ourphp-user-ini-blacklist-cnvd-2021-18284]]、[[web-generic-file-upload-user-ini-name-traversal-first-byte-regex-bypass]]。
- 边界：PHP 7+ 无 `<script language=php>`；上传目录无 PHP 文件；`user_ini.filename=""`；mod_php（`.user.ini` 无效）；有 `user_ini.cache_ttl` 延迟。

## 检测与防御

- 检测：上传目录出现 `.user.ini`（尤其是以 `GIF89a`/`PK` 等文件头开头的点文件）；内容含 `auto_prepend_file`/`auto_append_file`；访问任意 PHP 前读取同目录非 PHP 文件；图片文件内出现 `<script language=php>`/`?>` 等代码特征。
- 防御：`php.ini` 设 `user_ini.filename=""` 关闭机制；上传接口用后缀白名单并拒绝点开头/无扩展名文件；上传目录禁止 PHP 解析（`location ~ \.php$ { deny all; }`）；不要在上传目录放置可执行 PHP 文件；`disable_functions` 限制 `system` 等并监控。
