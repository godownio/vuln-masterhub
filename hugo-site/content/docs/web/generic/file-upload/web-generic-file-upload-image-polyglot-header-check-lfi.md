---
id: web-generic-file-upload-image-polyglot-header-check-lfi
title: 图片马绕过文件头/getimagesize/exif_imagetype 类型检测：服务端按检测结果改图片后缀，经文件包含执行
type: scenario
domain: web
path: web/generic/file-upload
technique: image-polyglot-header-check-bypass
tags:
- web
- file-upload
- php
- polyglot
- magic-bytes
- getimagesize
- exif
- file-inclusion
- webshell
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1249
  verified_at: '2026-12-14T12:44:45+08:00'
  notes: 已对照原文核对：2 字节魔数十进制拼接/getimagesize/exif_imagetype 三种图片头检测、copy /b 合成图片马、WinHex 43 字节伪图片马（FF D8 FF E0 00 10 4A 46 49 46 00 + PHP，截图确认 43 字节）、include.php 包含图片马执行 phpinfo 均与截图一致；原文未标注组件受影响版本，affected_versions 留空；二次渲染失败场景（原文未打通）未写入本卡。
url: /docs/web/generic/file-upload/web-generic-file-upload-image-polyglot-header-check-lfi/
draft: false
kb_aliases:
- 图片马
- 图片一句话木马
- copy /b 合成图片马
- 图片头拼接 PHP
- getimagesize 绕过
- exif_imagetype 绕过
- 文件头魔数校验绕过
- 文件包含执行图片马
---

## 一句话结论

上传接口只用文件头魔数（如读前 2 字节）、`getimagesize()` 或 `exif_imagetype()` 判断图片类型并按判断结果把文件重命名为 `.jpg/.png/.gif` 时，这些检查都只看图片头部结构、不校验尾部数据；把 PHP 代码追加在合法图片之后（或用 `copy /b` 合成、十六进制编辑器伪造图片头）即可通过检测，落盘为图片后缀，再借文件包含（或上传目录被当作 PHP 解析）执行。

## 原理

- **校验只读头部**：典型代码 `$bin = fread($file, 2); $strInfo = @unpack("C2chars", $bin); $typeCode = intval($strInfo['chars1'].$strInfo['chars2']);` 把前 2 字节的十进制值字符串拼接后比较：`255216`=FF D8（JPEG）、`13780`=89 50（PNG 头两字节）、`7173`=47 49（`GI`，GIF 头两字节）。`getimagesize()` 解析头部得到类型与宽高，`exif_imagetype()` 同样只读文件开头几个字节——三者都不解析整张图片，更不会拒绝尾部的附加数据。
- **图片马成立**：真实 JPEG/PNG/GIF 的合法头部让上述检查通过；PHP 代码追加在文件尾，不影响头部结构，因此检查全部通过。
- **执行链**：后端随后按“检测出的类型”把文件重命名为随机名 + 图片后缀，PHP 不会直接解析 `.jpg`；需要文件包含点（`include($_GET['page'])` 等）或“上传目录按脚本解析”的错误配置。`include` 把任意文件当 PHP 源码处理：`<?php ... ?>` 之外的图片字节原样输出，标签内的代码执行，因此包含图片马会先输出乱码再执行载荷。
- **伪图片马变体**：仅做魔数比较时无需完整图片，43 字节的 `FF D8 FF E0 00 10 4A 46 49 46 00 + <?php ... ?>` 即可通过 2 字节检查；但它不是合法图片，过不了 `getimagesize()`/`exif_imagetype()`，后两者必须用真实图片结构。

## 触发条件

- 上传接口以文件头魔数、`getimagesize()` 或 `exif_imagetype()` 判断图片类型，并依据判断结果重命名后缀。
- 文件名后缀由服务端按检测结果生成（攻击者无法保留 `.php`），因此执行依赖文件包含点、LFI 或上传目录脚本解析。
- 校验之后没有对图片重新编码（二次渲染会丢弃尾部载荷，另见二次渲染绕过手法）。

## 利用步骤

1. 上传正常图片成功、上传 txt 失败，确认存在图片类型检测；结合报错或源码判断是魔数、`getimagesize` 还是 `exif_imagetype`。
2. 制作图片马：
   - Windows：`copy 1.jpg /b + shell.php /a webshell.jpg`（`/b` 二进制合并图片、`/a` 按 ASCII 合并 PHP 文件）；
   - Linux：`cat 1.jpg shell.php > webshell.jpg`；
   - 仅魔数校验：十六进制编辑器写入 `FF D8 FF E0 00 10 4A 46 49 46 00` 后直接跟 `<?php ... ?>`。
3. 上传图片马，服务端检测为 jpg 并重命名为随机图片名，记录返回路径。
4. 通过文件包含点包含该图片：`http://target/include.php?page=upload/<随机名>.jpg`，图片字节输出后 PHP 代码执行。

## PoC

```bash
# 合成图片马（Windows）
copy 1.jpg /b + shell.php /a webshell.jpg
# 合成图片马（Linux）
cat 1.jpg shell.php > webshell.jpg
```

上传后经文件包含执行：

```text
http://target/include.php?page=upload/20250811123456.jpg
```

响应先输出图片二进制（乱码），随后执行 `shell.php` 中的 `<?php phpinfo(); ?>`。

## 变体与关联

- **校验函数变体**：前 2 字节十进制拼接比较、`getimagesize()`、`exif_imagetype()` 属同一类“只读头部”的检测，图片马均可绕过；仅魔数校验时伪图片马即可，完整结构校验需真实图片 + 尾部追加。
- **二次渲染**：后端若用 `imagecreatefrom*()` + `image*()` 重编码，尾部载荷被丢弃，需改用渲染后仍保留的像素/数据块承载载荷（见 [[web-generic-file-upload-image-render-payload-survival]]）。
- **后缀可保留时**：若扩展名校验可绕过、文件名仍为 `.php`，只需魔数前缀即可直接解析，无需文件包含（见 [[web-generic-file-upload-magic-byte-gif-prefix-bypass]]）。
- **同 sink 关联**：[[web-generic-file-upload-monitorr-cve-2024-0713-getimagesize-php-polyglot]]（`getimagesize` + JPEG 尾附 PHP，但后缀保留 `.php` 直接落地）。
- **文件包含侧**：上传目录内的图片马经 LFI/模板包含执行，见文件包含分类下的图片马包含案例。

## 检测与防御

- 检测：上传的图片文件尾部或注释区出现 `<?php`；图片经图片库解析尺寸正常但文件大小异常；`include`/`require` 参数指向 upload 目录。
- 防御：用 `finfo_file()` + `getimagesize()` 双检并**重新编码**后保存渲染结果；服务端固定生成扩展名与文件名；上传目录移出 Web 根并禁止脚本解析；消除用户可控的 include 路径。
