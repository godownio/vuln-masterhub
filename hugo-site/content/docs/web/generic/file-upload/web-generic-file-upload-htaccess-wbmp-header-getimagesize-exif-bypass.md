---
id: web-generic-file-upload-htaccess-wbmp-header-getimagesize-exif-bypass
title: 上传 .htaccess 过 exif_imagetype + getimagesize 精确尺寸校验：顶部放 6 字节最小 WBMP 头，NUL 起始行被 .htaccess 忽略
type: scenario
domain: web
path: web/generic/file-upload
technique: htaccess-wbmp-header-getimagesize-exif-bypass
tags:
- file-upload
- php
- htaccess
- getimagesize
- exif-imagetype
- wbmp
- polyglot
- image-check-bypass
- webshell
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1368
  verified_at: '2026-12-18T16:54:15+08:00'
  notes: '已对照原文全文与 3 张截图核对：6 字节最小 WBMP 头 0000 8a39 8a39→1337×1337、截断脚本 Shortest file size 6 / exif_imagetype 返回 15 / getimagesize 1200×800 image/vnd.wap.wbmp、WBMP varint (0x0a<<7)|0x39=1337、NUL 起始行被 .htaccess 忽略、文件名 ..htaccess 经 explode/array_pop/array_shift/implode 拼成 .htaccess、auto_append_file + php://filter/base64-decode 与 LD_PRELOAD + mail() 后续链均与原文一致；PoC 未执行；已将 PoC 中带作者昵称字样的示例后缀改为 .xxx，标题/别名/正文/technique 无题目名/比赛名；dedup 复跑推荐 append_scenario，但本卡过滤条件（exif_imagetype 判 WBMP + 精确宽高校验）与兼容机理（NUL 起始行 vs # 注释）及文件名拼接绕过不同，--force 新增理由成立；原文无版本标记。'
url: /docs/web/generic/file-upload/web-generic-file-upload-htaccess-wbmp-header-getimagesize-exif-bypass/
draft: false
kb_aliases:
- WBMP 头绕过 getimagesize
- WBMP 多语意 .htaccess
- .htaccess WBMP polyglot
- exif_imagetype 绕过 WBMP
- getimagesize 尺寸校验绕过
- 空字节行 .htaccess 注释
---

## 一句话结论

上传接口若用 `exif_imagetype()`/`getimagesize()` 校验“必须是图片”并检查宽高（如要求 1337×1337），后缀黑名单又不含 `htaccess`/未拒绝 dotfile，可以在 `.htaccess` 文件顶部放一个 6 字节最小 WBMP 头（如 `00 00 8a 39 8a 39` 对应 1337×1337）：它既能被 PHP 识别为合法 WBMP（`IMAGETYPE_WBMP`）并返回指定宽高，又因首字节是 NUL 使 Apache 把第一行忽略，后面的 AddType/php_value 指令照常生效。

## 原理

- **exif_imagetype 按魔数判型**：它只看文件头几个字节。WBMP（Wireless Bitmap）以 type=0（`00`）+ fixed header=0（`00`）开头，紧接 width、height 两个多字节 varint 字段。原文用 PHP 循环截断原始 wbmp 找出最短有效长度为 6 字节（`0000 8930 8620`，被识别为 1200×800）；`exif_imagetype()` 返回 15（IMAGETYPE_WBMP），`getimagesize()` 返回宽、高与 `image/vnd.wap.wbmp`。
- **改宽高字节满足精确尺寸校验**：宽高就在第 3–6 字节，把字节改成 `8a 39 8a 39`（WBMP varint：(0x0a<<7)|0x39 = 1337）即得 1337×1337。原文用 hex editor 直接改这两个字段。
- **为什么能当 .htaccess**：WBMP 头之后追加的任意数据不影响 `exif_imagetype`/`getimagesize` 的头部判定；而 Apache 解析 .htaccess 时以 NUL 字节开头的行会被忽略（与 `#` 注释等效，原文由队友发现），所以放在文件开头的 WBMP 二进制头不会破坏后面的 `AddType application/x-httpd-php .xxx`、`php_value ...` 指令。
- **与 XBM 头的差异**：XBM 头是文本 `#define ..._width N`，靠 `#` 注释兼容 .htaccess；WBMP 头是二进制、以 NUL 起始行被忽略，且宽高可改，适用于 `exif_imagetype()` 也返回真、还要求精确宽高的校验。
- **文件名绕过（本例）**：上传代码 `explode('.', name)` → `array_pop` 取 ext → 若首段为空 `array_shift` → `implode('.')` 拼名；提交文件名 `..htaccess` 会得到 ext=`htaccess`（不在 php 黑名单）而最终拼出 `.htaccess`。
- **后续**：.htaccess 里用 `php_value auto_append_file "php://filter/convert.base64-decode/resource=shell.xxx"` 配合 base64 编码、不含 `<?` 的 PHP 代码即可 RCE（见关联卡）。

## 触发条件

- 上传接口：PHP 后缀黑名单未包含 `htaccess`、未拒绝 dotfile（或文件名解析可让 `..htaccess` 落成 `.htaccess`）。
- 内容校验含 `exif_imagetype()` 或 `getimagesize()`，可能还检查宽高等于指定值（本例 1337×1337）；校验只看文件头不做重编码。
- Apache + mod_php，`AllowOverride` 允许 FileInfo/Options，上传目录可访问且 `.htaccess` 生效。
- PHP exif 扩展启用（exif_imagetype 可用）、getimagesize 支持 WBMP。

## 利用步骤

1. 取一份 WBMP 样本，用 PHP 逐字节截断找出最短可被 `exif_imagetype()` 识别的长度（原文 6 字节）并读出宽高所在字节。
2. 把宽高字节改成要求的数值（1337×1337 → `8a 39 8a 39`）。
3. 生成 `.htaccess`：`VALID_WBMP + 换行 + AddType/php_value 指令`；上传（文件名 `..htaccess` 以落到 `.htaccess`）。
4. 上传被 AddType 映射成 PHP 的内容文件（base64 编码，无 `<?`）并访问触发，最终拿到代码执行（后续步骤见关联卡）。

## PoC

```text
00000000: 0000 8a39 8a39                           ...9.9   ← 6 字节最小 WBMP，宽高 1337×1337

.htaccess 内容（二进制 WBMP 头 + Apache 指令）：
\x00\x00\x8a9\x8a9
AddType application/x-httpd-php .xxx
php_value auto_append_file "php://filter/convert.base64-decode/resource=shell.xxx"
```

```php
// 原文找最短有效 WBMP 的截断脚本（要点）
$wbmp = file_get_contents('original.wbmp');
for ($i = 0; ; $i++) {
    file_put_contents('truncated.wbmp', substr($wbmp, 0, $i));
    if (exif_imagetype('truncated.wbmp')) break;   // 原文输出 Shortest file size : 6
}
// getimagesize 返回 [1200, 800, 15, ...] → 改第 3–6 字节为 8a 39 8a 39 得 1337×1337
```

## 变体与关联

- 变体：XBM 文本头（`#define ..._width`）过 getimagesize 见 [[web-generic-file-upload-htaccess-xbm-header-getimagesize-bypass]]；UTF-16BE + zend.multibyte 组合见 [[web-php-rce-htaccess-utf16be-zend-multibyte-xbm-upload-webshell]]。
- 关联：拿到 .htaccess 后免 `<?` 的 RCE 见 [[web-generic-file-upload-htaccess-auto-append-php-filter-base64]]；disable_functions 下命令执行见 [[web-php-rce-disable-functions-ld-preload]]；图片头绕过类型检测的其它形态见 [[web-generic-file-upload-image-polyglot-header-check-lfi]]。
- 边界：exif_imagetype 未启用 / 未编译 WBMP 支持，或校验改为重编码/像素级检查时失效；Nginx 无 .htaccess；WBMP varint 可表示范围有限，要求的尺寸过大时换格式。

## 检测与防御

- 防御：上传目录 AllowOverride None（移除 FileInfo/Options）、禁止 dotfile 与 `.htaccess` 落盘；上传后重编码或校验真实像素；后缀白名单 + 随机文件名；对“exif_imagetype 通过但无真实像素数据”的文件告警。
- 检测：上传目录出现 .htaccess 或无扩展 dotfile；文件头是 `00 00 ...` 的 WBMP 却含 Apache 指令/base64 代码；Apache 日志里新后缀被当 PHP 解析。
