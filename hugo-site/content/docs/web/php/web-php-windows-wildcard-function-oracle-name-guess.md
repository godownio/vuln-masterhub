---
id: web-php-windows-wildcard-function-oracle-name-guess
title: Windows PHP 函数通配符 oracle 逐位猜解目录/文件名：<（0+ 字符）拼已猜前缀，用 getimagesize 等函数的返回差异逐字符扩展，无长度限制
type: scenario
domain: web
path: web/php
technique: windows-php-wildcard-function-oracle-name-guess
tags:
- php
- windows
- wildcard
- filename-guess
- directory-enumeration
- oracle
- getimagesize
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1460
  verified_at: '2026-12-21T06:50:22+08:00'
  notes: 已对照原文（含19张截图）核对：< > 双引号通配语义、受影响 PHP 函数列表、getimagesize 逐位 oracle、Nginx Read error 代表存在均与原文一致；删除别名中的来源文章题名；未实机复现。
url: /docs/web/php/web-php-windows-wildcard-function-oracle-name-guess/
draft: false
kb_aliases:
- Windows 通配符 逐位猜解
- getimagesize 文件名 oracle
- < 通配 目录名 猜解
- PHP 文件函数 通配符 枚举
- WinAPI FindFirstFile 通配符
---

## 一句话结论

Windows 下 PHP 的文件函数走 `FindFirstFile`/`FindFirstFileExW`，其中 `<` 被当作通配符「0 个或多个字符」（`>` = 0 或 1 个字符，`"` = 任意单个字符/点）；当 PHP 应用把用户输入拼进 `include`/`fopen`/`file_get_contents`/`getimagesize` 等函数时，把已猜出的名字前缀后接 `<`，按函数返回成功/失败的差异就能逐字符猜全目录名与文件名（原文以 `getimagesize` 返回尺寸为"命中"、报错为"未命中"），且没有长度限制——区别于 IIS 8.3 短名只能拿到前 6+3 位。

## 原理

- **WinAPI 通配语义**：Windows 的 `FindFirstFileExW()`/`FindFirstFile()` 对三个字符特殊处理：`<` 等价 `*`（0 次或多次）、`>` 等价 `?`（0 次或 1 次）、`"` 等价 `.`（匹配除换行外任意单个字符）。任何调用这些 API 的语言都受影响，不只是 PHP。
- **受影响的 PHP 函数（原文列举）**：include/include_once/require/require_once、fopen、copy、file_get_contents、readfile、file_put_contents、mkdir、opendir、readdir、move_uploaded_file、getimagesize 等——它们打开路径时走 Windows 文件 API，于是路径里的 `<` 会变成通配。
- **逐位猜解的 oracle**：原文示例页面把 `$_GET['filename']` 拼到 `./<未知目录>/` 后交给 `getimagesize()`。请求 `?filename=../a</01.png`：`a<` 若能匹配到某个目录且其中有 01.png，就返回图片尺寸（正常）；`?filename=../aa</01.png` 匹配不到就报错。由"正常/报错"这一比特即可逐位扩展：`a`→`ab`→`abc`→…→完整目录名；再对文件名用 `../<完整目录>/w<.php`→`wo<.php`→`woa<.php`…逐位猜全。26+10 次全部报错即说明当前名字已完整。
- **无长度限制**：因为 `<` 可匹配任意长度剩余部分，只要函数返回有差异，就能一直猜全（对比 8.3 短名只能得到前 6 字符与后缀前 3 位）。
- **边界**：需要 Windows + PHP；需要存在"用户可控片段拼进文件函数且返回值可区分"的功能点；Linux 上 `<` 是普通字符不成立；`../` 之类的相对路径需被允许。
- **不同环境下的"存在"信号不同**：原文 Apache+PHP 示例用 `var_dump(getimagesize($file))` 的"正常输出/报错"区分；Nginx+PHP 5.6 实测中，通配符匹配到已存在的非图片文件时 `getimagesize()` 会先打印 `Notice: getimagesize(): Read error!` 再 `bool(false)`——"Read error 代表存在"；匹配不到则只是 `bool(false)`。同一 PHP 特性在 IIS+PHP 下同样可用（与 Web 服务器种类无关）。

## 触发条件

- 目标为 Windows + PHP 站点，存在把请求参数拼入文件函数（getimagesize/file_exists/fopen/include 等）的功能点（原文示例为上传后展示图片尺寸的 1.php）。
- 攻击者能观察两种结果（正常输出 vs 错误/false）。
- 目标路径前缀（如 `../`）未被清洗。

## 利用步骤

1. 定位把参数拼进文件函数的点，确认返回结果随文件是否存在而变化；
2. 目录名猜解：`?filename=../a</01.png` 正常→保留 `a` 继续；报错→换下一字符；逐位追加直到 26+10 次均报错；
3. 文件名猜解：`?filename=../<已知目录>/w<.php`，同法逐位扩展为完整文件名；
4. 拼接完整路径 `http://target/<目录>/<文件名>` 访问。

## PoC

原文示例页面（结构；目录名对攻击者未知，页面里是常量写死的，攻击者用 `../` 回到上级再拼接）：

```php
<?php
$filename = $_GET['filename'];
$file = "./abcdefg1234567aaabb/" . $filename;
var_dump(getimagesize($file));
?>
```

逐位猜解（以目录 `abcdefg1234567aaabb`、文件 `woainihhhh.php` 为例）：

```text
?filename=../a</01.png          返回正常   → 以 a 开头
?filename=../aa</01.png         返回错误   → 第二位不是 a
?filename=../ab</01.png         返回正常   → 第二位是 b
?filename=../abc</01.png        返回正常
...
?filename=../abcdefg</01.png    返回正常
?filename=../abcdefg1234567aaabb/01.png   返回正常 → 目录名完整
?filename=../abcdefg1234567aaabb/w<.php   返回正常 → 文件名以 w 开头
?filename=../abcdefg1234567aaabb/wo<.php  返回正常
...
?filename=../abcdefg1234567aaabb/woainihhhh<.php  逐位至完整文件名
→ http://target/abcdefg1234567aaabb/woainihhhh.php
```

## 变体与关联

- [[web-php-windows-filename-wildcard-shortname-guess-read]]：同一 WinAPI 通配语义的"已知前缀直接读文件"用法（`file_get_contents("abcdef<<")` 与 `~1` 短名）；本卡把它变成逐位猜解的 oracle。
- [[web-generic-file-upload-windows-wildcard-filename-overwrite-php]]：同一通配语义的写侧（上传覆盖）用法。
- [[pentest-recon-iis-short-filename-enum]]、[[pentest-recon-iis7-shortname-options-oracle]]：HTTP 层 IIS 8.3 短文件名枚举（另一类 oracle）。
- [[pentest-recon-windows-shortname-wildcard-url-access-download]]：猜出部分名后直接用 URL 通配符/短名访问与下载。
- 边界：Linux 不成立；返回值无差异时 oracle 失效；`<` 在部分函数中表现不稳时可用 `<<` 试。

## 检测与防御

- 检测：请求参数中出现 `<`、`>`、`"`（尤其与 `../`、`.php`、图片文件同现）；同一来源对同一参数的高频 404/报错探测（每字符 26+10 次尝试节奏）；日志中 `?filename=../a<` 类模式。
- 防御：文件名参数白名单（仅 `[A-Za-z0-9._-]`）或固定映射；不要用用户可控片段直接拼路径；统一错误响应；Windows 上启用 `NtfsDisable8dot3NameCreation` 并避免通过 API 暴露存在性差异。
