---
id: web-generic-file-upload-apache-multi-extension-php-png-uppercase-delete-bypass
title: Apache 多后缀解析 + 大写 PHP 绕过删除过滤：上传 mirai.PHP.png.zip，解压后 .php.png 仍被 Apache 按 PHP 执行；程序按小写 php 删除含 php 的文件时删不掉 .PHP.png
type: scenario
domain: web
path: web/generic/file-upload
technique: apache-multi-extension-php-png-uppercase-delete-bypass
tags:
- apache
- file-upload
- extension-parsing
- multi-extension
- uppercase-bypass
- blacklist-bypass
- zip-upload
- webshell
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:32:37+08:00'
  notes: 已对照原文核对 Apache 多后缀解析与大写 PHP 绕过删除过滤；未复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-apache-multi-extension-php-png-uppercase-delete-bypass/
draft: false
kb_aliases:
- Apache 解析漏洞 .php.png
- Apache 从右到左 解析 多扩展名
- PHP 大写绕过 删除 php 文件
- .PHP.png.zip
- Apache 双重扩展名 解析 php
---

## 一句话结论

Apache 对带多个后缀的文件会逐个后缀判断处理方式——`x.php.png` 这类名字里带 `.php` 的文件仍会被交给 PHP 执行（原文说法：Apache 从右到左判断解析，遇到不可识别解析再往左找）。在一个「上传 zip 自动解压、并按文件名含 `php` 删除文件」的上传系统里：删除/过滤只匹配小写 `php`，于是把脚本命名为 `mirai.PHP.png`（`PHP` 大写）既不触发删除、又能被 Apache 当 PHP 解析——把它打进 zip 上传解压后访问 `/upload/<hash>/mirai.PHP.png` 即得 webshell。

## 原理

- **Apache 多后缀解析**：Apache 会为文件名中的多个扩展名分别匹配处理器。原文表述为“Apache 是从右到左开始判断解析，如果为不可识别解析，就再往左判断”；在 PHP 处理器按扩展名（如 `AddHandler application/x-httpd-php .php`）生效的配置下，`xx.php.png` 里出现 `.php` 就足以让该文件被当成 PHP 脚本执行（若仅用 `AddType` 只认最后一个后缀、或用尾部锚定的 `<FilesMatch ".+\.ph(?:p|tml)$">`，则 .php.png 不执行——所以该手法依赖 Apache 解析配置）。
- **上传系统的处理**：原题上传 zip 后自动解压到 `/upload/<哈希>/`，响应给出落盘路径（如 `/upload/<hash>/mirai.PHP.png`）；系统会“删除带有 php 的文件”，说明存在按文件名子串 `php` 的删除/过滤逻辑，而该逻辑区分大小写（只匹配小写 `php`），大写 `PHP` 即绕过保留下来。
- **两个 bypass 的叠加**：`.PHP.png` 同时满足「删除过滤不命中（大写）」和「Apache 解析命中（.php 大小写不敏感 + 多后缀）」；文件名后缀仍以 `.png` 结尾，可以直接过只看最后扩展名的浅层校验。
- **打包与解压**：把 `mirai.PHP.png` 用 zip 打包上传，服务端解压保持原文件名（原文响应里还能看到 macOS 打包产生的 `__MACOSX/._mirai.PHP.png`）。
- **边界**：依赖 Apache 的 PHP 解析配置对中间后缀生效；删除/过滤必须大小写敏感；解压不得重命名或改写大小写；若服务端只允许图片后缀且不校验内容，`.PNG` 结尾正好通过。

## 触发条件

- Web 服务器为 Apache 且 PHP 处理器对文件名中任意 `.php` 后缀生效（AddHandler 类配置）；
- 上传接口接受 zip 并自动解压到 web 可访问目录（或任何可上传带多后缀文件名的点）；
- 系统对上传/解压后的文件名有按小写 `php` 子串的删除或拦截逻辑（大小写敏感）。

## 利用步骤

1. 准备 PHP 小马 `mirai.PHP.png`（如 `<?php @eval($_POST['x']);?>`）。
2. 打包成 zip（`zip shell.zip mirai.PHP.png`），上传到目标上传点。
3. 服务端解压到 `/upload/<hash>/`；按小写 `php` 的删除逻辑不命中 `.PHP.png`，文件保留。
4. 访问响应里给出的落盘路径 `/upload/<hash>/mirai.PHP.png`：Apache 因 `.php` 后缀交给 PHP 执行，连小马拿 shell。

## PoC

```text
# 小马文件名：mirai.PHP.png（PHP 大写绕过“删除含 php 文件”，.png 结尾过浅层后缀校验）
# 打包上传
zip shell.zip mirai.PHP.png

# 服务端解压后响应给出落盘路径（示例）：
# /upload/<hash>/mirai.PHP.png
GET /upload/<hash>/mirai.PHP.png HTTP/1.1
Host: <target>
```

说明：`PHP` 的大写是关键——若过滤做了 `strtolower` 则不成立；`.php.png` 可执行依赖 Apache 多后缀解析配置。

## 变体与关联

- **关联**：[[web-generic-file-upload-uppercase-extension-blacklist-bypass]]（`.PHP` 大写绕过黑名单）、[[web-generic-file-upload-apache-alternate-php-extension]]（phtml/pht/php3 等替代后缀）、[[web-generic-file-upload-monstra-cve-2020-13384-php7-pht-apache-filesmatch]]（Apache 多后缀 + php7/pht）、[[web-generic-file-upload-multi-suffix-php-htaccess-right-strip]]（`.php.htaccess` 多后缀）、[[web-generic-file-upload-htaccess-handler-override]]（.htaccess 把图片后缀交给 PHP）。
- **变体**：`.php.jpg`、`.php.gif` 等双扩展名在 Apache `AddHandler` 配置下同理；大写/大小写混写（`Php`、`pHP`）用于绕过按子串删除、黑名单或重命名逻辑。
- **边界**：Apache 仅 `AddType` 或尾部锚定 FilesMatch 时 `.php.png` 不执行；过滤若统一转小写则大写绕过失效；解压重命名/忽略大小写文件系统的后果不同（Linux 区分大小写，Windows 不区分，需按环境验证）。

## 检测与防御

- **上传校验**：按最后一个后缀（统一 `strtolower` 后）做白名单并重命名文件；解压后再次重命名/扫描，拒绝多后缀名。
- **删除/过滤**：所有匹配统一 `strtolower`，并按完整后缀而非子串判断。
- **Apache 配置**：用尾部锚定的 `<FilesMatch>` 界定 PHP 解析（如 `\.php$`），上传目录关闭 PHP 执行（`RemoveHandler`/`php_flag engine off`）；禁用 `.htaccess` 覆盖。
- **检测**：关注文件名含 `.php.` 中间后缀、大写 `PHP`/`Php` 混写、zip 内奇怪文件名（`__MACOSX/._*` 与脚本同现）的上传；对 `/upload/` 下新出现文件的访问与执行做告警。
