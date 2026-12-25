---
id: web-php-deserialization-phar-valid-jpeg-stub-getimagesize-bypass
title: PHP Phar 伪装成完整合法 JPEG：整幅图像嵌入 stub 的 __HALT_COMPILER() 之前，同时通过 file/mime/getimagesize 检测且 phar:// 仍可打开
type: scenario
domain: web
path: web/php/deserialization
technique: phar-valid-jpeg-stub-getimagesize-bypass
tags:
- php
- phar
- deserialization
- polyglot
- jpeg
- getimagesize
- file-upload
- type-check-bypass
- checksum
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1421
  verified_at: '2026-12-20T11:35:27+08:00'
  notes: 已对照原文全文与 2 张图片核对最小 JPEG 头 stub 的 getimagesize=false、整幅 10x10 JPEG 嵌入 stub 后 getimagesize 返回宽高且 phar:// 仍可打开、Phar 类 startBuffering/stopBuffering 自动生成校验和；未实测。
url: /docs/web/php/deserialization/web-php-deserialization-phar-valid-jpeg-stub-getimagesize-bypass/
draft: false
kb_aliases:
- PHAR 伪装图像
- phar JPEG polyglot
- 完整 JPEG stub 绕过 getimagesize
- phar 过图片内容检测
- phar 图像多态文件
---

## 一句话结论

当上传/类型检测既看文件头（`file`、`mime_content_type`）又看图像内容（`getimagesize`）时，可以用 PHP 的 `Phar` 类生成带 metadata 的 phar，把一幅完整的合法 JPEG（如 10x10）放进 stub、紧跟 `__HALT_COMPILER(); ?>`：图像函数从文件开头解析出合法 JPEG（`getimagesize` 返回宽高），而 PHP 的 phar 解析器跳过 stub 直到 `__HALT_COMPILER()` 后才读 manifest，文件仍是能用 `phar://` 打开的 phar，从而绕过检测并保留 phar 反序列化触发能力。

## 原理

- 文件只是字节流，不同检测器看的是文件的不同部分：
  - `file`/`mime_content_type` 只看开头的 magic bytes；
  - `getimagesize` 要解析出完整的图像结构（SOI→SOF→SOS→EOI 等）才能返回宽高；
  - PHP 的 phar 解析器不要求 stub 是 PHP 代码：它在 stub 中查找 `__HALT_COMPILER();` 标记，标记之前的所有字节（stub）被跳过，manifest（含 metadata 序列化数据、文件表、签名）从标记之后开始。
- 因此把整幅 JPEG 放在 stub 里、把 `__HALT_COMPILER(); ?>` 放在 JPEG 的 EOI（FF D9）之后，文件同时满足：JPEG 解析器认为它是合法图片；phar 解析器从 `__HALT_COMPILER()` 之后读 manifest。
- 分级对比（原文实测）：
  - 只在 stub 开头放 JPEG 头（`FF D8 FF FE 13 FA 78 74`）→ `file` 识别为 JPEG image data、`mime_content_type` 为 `image/jpeg`，但 `getimagesize` 返回 `false`（不是完整图像）；
  - 把 GIMP 生成的完整 10x10 渐进 JPEG 整幅放进 stub → `getimagesize` 返回 `array(10, 10, 2, 'width="10" height="10"', bits=8, channels=3, mime=image/jpeg)`，`file` 识别为 "JPEG image data, JFIF ..., 10x10, frames 3"，`file_exists('phar://phar.jpeg/test.txt')` 为 `true`，系统看图软件也能正常打开。
- 校验和：手工改 stub 字节会破坏 phar 签名/校验和；原文不做手工重算，而是用 PHP 的 `Phar` 类 `startBuffering()/stopBuffering()` 在 `setStub()` 后统一生成，校验和由 PHP 自动计算。
- metadata：`setMetadata($o)` 写入一个对象；`phar://` 被任意文件函数打开时解析 manifest 并反序列化 metadata，即可触发 PHP 对象注入/POP 链（经典 phar 反序列化触发方式，原文作为背景引用，未在文内给具体应用触发点）。
- 为什么成立：图片校验针对"图像语法"，phar 针对"__HALT_COMPILER 之后的字节"，两个解析器看的区域错位，被 phar 跳过的 stub 区域可以放任意的合法图像。

## 触发条件

- 上传/校验侧用 magic bytes（`file`/`mime_content_type`）或 `getimagesize` 做图片类型检测，且接受 JPEG；若目标做内容级校验（getimagesize），必须用完整图像而非仅 magic 头。
- 应用会把上传内容以 `phar://` 访问（`file_exists`/`getimagesize`/`include`/`file_get_contents` 等任意文件函数都会触发 manifest 解析），或存在依赖 phar metadata 反序列化的 gadget 链。
- 攻击者能本地用 PHP `Phar` 生成 phar（`phar.readonly=Off`），或手工拼字节并自行处理签名。
- PHP 版本允许 phar metadata 自动反序列化（PHP < 8.0；更高版本需找显式 unserialize 或其它路径）。

## 利用步骤

1. 本地准备一幅完整小图（如 GIMP 导出的 10x10 JPEG），拿到其全部字节（以 FF D8 开头、FF D9 结尾）。
2. 用 PHP `Phar` 生成 phar：`startBuffering()` → `addFromString("test.txt","test")` → `setStub($jpegBytes . " __HALT_COMPILER(); ?>")` → `setMetadata($obj)` → `stopBuffering()`，再把产物改名 `.jpg`/`.jpeg` 上传。
3. 本地自检三项：`file`/`mime_content_type` 是 image/jpeg；`getimagesize()` 返回真实宽高；`file_exists('phar://<文件>/test.txt')` 为 true（phar 结构有效）。
4. 上传到目标，再按目标入口用 `phar://` 访问该文件（任何文件操作都会解析 manifest 并反序列化 metadata）。
5. 若目标只做 magic 检测、未调用 getimagesize，用最小 JPEG 头 stub 也能过；若目标要求"真实图片"，必须整幅图像嵌入。

## PoC

```php
<?php
class TestObject {}

// 完整 10x10 JPEG 字节（原文用 GIMP 生成）；以 FF D8 开头、FF D9 结尾
$jpeg = file_get_contents('tiny.jpg');

$phar = new Phar('phar.phar');
$phar->startBuffering();
$phar->addFromString('test.txt', 'test');
$phar->setStub($jpeg . ' __HALT_COMPILER(); ?>'); // 整幅 JPEG 放进 stub，phar 从 __HALT_COMPILER 之后读 manifest
$phar->setMetadata(new TestObject());            // 反序列化载荷
$phar->stopBuffering();                          // 校验和/签名由 PHP 计算
// 产物改名 phar.jpeg 上传
```

```text
$ file phar.jpeg
phar.jpeg: JPEG image data, JFIF standard 1.01, resolution (DPI), density 72x72, segment length 16, comment: "Created with GIMP", progressive, precision 8, 10x10, frames 3
$ php -r "var_dump(mime_content_type('phar.jpeg'));"
string(10) "image/jpeg"
$ php -r "var_dump(getimagesize('phar.jpeg'));"
array(7) { [0]=>int(10) [1]=>int(10) [2]=>int(2) [3]=>string(22) "width=\"10\" height=\"10\"" 'bits'=>int(8) 'channels'=>int(3) 'mime'=>string(10) "image/jpeg" }
$ php -r "var_dump(file_exists('phar://phar.jpeg/test.txt'));"
bool(true)   // 同时仍是可用的 phar
```

对照：仅最小 JPEG 头 stub（只过 magic 检测）：

```php
$phar->setStub("\xFF\xD8\xFF\xFE\x13\xFA\x78\x74 __HALT_COMPILER(); ?>");
// file / mime_content_type -> JPEG / image/jpeg；但 getimagesize() -> false
```

## 变体与关联

- 变体：完整 GIF（GIF89a…;）、PNG、WebP 同样可整幅嵌入 stub（`__HALT_COMPILER(); ?>` 放在图像结束标记之后）；只过 magic 头的场景用 GIF8/GIF89a 前缀即可。
- 变体：手工修改已有 phar 的 stub/metadata 后必须重算签名（SHA1：`sha1(body)` + 4 字节类型 + `GBMB`），否则 phar 打不开；能用 PHP `Phar` 类时优先让 PHP 生成。
- 关联：[[web-php-deserialization-phar-gif8-stub-inner-php-suffix-bypass]]（GIF8 伪头过图片头检查 + phar 内层 .php 过后缀检查）、[[web-php-deserialization-phar-getimagesize-sandbox-upload-include-once-rce]]（GIF89a 前缀 phar 上传 + getimagesize 触发反序列化的完整题链）、[[web-php-deserialization-phar-edit-metadata-resign-sha1]]（改动 metadata 后手工重算 SHA1 签名）、[[web-php-deserialization-phar-prefix-filter-halt-compiler-rce]]（php://filter 包 phar:// 绕过前缀检查 + gzip 过内容检测）、[[web-php-deserialization-phar-read-uploaded-image-pop-chain]]（上传图片后缀 phar 触发 POP 链）。
- 边界：`getimagesize` 对只含 magic 头的伪造文件返回 false；PHP 8.0+ 不再自动反序列化 phar metadata；phar 解析要求 `__HALT_COMPILER();` 之后的 manifest 完整且签名有效；应用若对图片解码重绘（GD/Imagick 转码）或做内容特征扫描（搜 `__HALT_COMPILER`、`GBMB` 等）仍能识破。

## 检测与防御

- 防御：不要只靠 magic bytes 判定图片；上传后对图像解码并重新编码（GD/Imagick 重绘）后丢弃原文件；扫描文件内容中的 `__HALT_COMPILER`、phar manifest 特征与末尾 `GBMB` 签名块。
- 防御：避免对用户可控路径使用 `phar://` 等流包装器（不需要时 `stream_wrapper_unregister('phar')`，或路径白名单）；升级 PHP 8+；`unserialize` 用 `allowed_classes` 白名单；上传目录禁脚本执行、随机文件名。
- 检测：上传的"图片"同时含 JPEG 头和 `__HALT_COMPILER`/manifest/`GBMB`；`getimagesize` 正常但文件内含 PHP 特殊 token；请求中以 `phar://` 访问上传文件。
- 原文结论：只按元数据判断文件类型会出错，更可靠的是读取文件内容并搜索恶意字符串。
