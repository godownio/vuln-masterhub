---
id: web-generic-file-upload-dedecms-album-add-zip-double-extension
title: DedeCMS 后台图集 album_add.php 解压 ZIP：GetMatchFiles 正则只要求文件名含 .jpg，1.jpg.php 解压落地 getshell（CVE-2019-8362）
type: scenario
domain: web
path: web/generic/file-upload
technique: dedecms-album-add-zip-double-extension-rce
tags:
- dedecms
- php
- file-upload
- zip
- double-extension
- cve-2019-8362
- webshell
cve:
- CVE-2019-8362
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T14:03:37+08:00'
  notes: 已对照原文CVE-2019-8362一节与图45-53核对：1.php改名1.jpg.php压缩1.zip→图46；经文件管理器上传uploads/soft/1.zip(图47)；album_add.php勾选从ZIP解压(图49-50)发布图集后预览(图51-52)，落地/uploads/allimg/2021-05/120S917-1-1YT.php并执行phpinfo(图53)；GetMatchFiles未锚定jpg|png|gif正则与1.jpg.php绕过描述一致；原文未写受影响版本(仅环境V5.7 UTF8SP2)，故不设versions；与库内v6文件管理器/lylme解压卡不同组件与PoC；未验证点：原文未给出解压后重命名的具体代码
url: /docs/web/generic/file-upload/web-generic-file-upload-dedecms-album-add-zip-double-extension/
draft: false
kb_aliases:
- DedeCMS 后台文件上传 getshell
- CVE-2019-8362
- album_add.php
- GetMatchFiles 双扩展
- ZIP 解压图片 getshell
---

## 一句话结论

DedeCMS 后台图集发布 `/dede/album_add.php` 支持从 ZIP 压缩包解压图片，但 `GetMatchFiles($tmpzipdir,"jpg|png|gif",$imgs)` 内部用未锚定的 `preg_match("/\.(".$fileexp.")/i",$filename)` 匹配，只要求文件名中出现过 `.jpg/.png/.gif`；把 PHP 文件命名为 `1.jpg.php` 打进 ZIP 上传解压，即可在 `uploads/allimg/` 保留 `.php` 后缀落地，访问即执行。

## 原理

- 后台图集功能允许「从 ZIP 压缩包中解压图片」；解压后调用 `GetMatchFiles` 收集目录中的图片文件。
- `GetMatchFiles` 的判断是 `preg_match("/\.(".$fileexp.")/i",$filename)`，正则没有 `$` 锚定且 fileexp 只列 `jpg|png|gif`，因此 `1.jpg.php` 因为包含 `.jpg` 被视为图片并加入文件数组，最终被复制/保留到图集上传目录，扩展名仍是 `.php`。
- 上传目录 `uploads/allimg/` 可被 Apache 解析 PHP，访问该 .php 即执行 `phpinfo()`/webshell。
- 原文还演示 ZIP 先通过后台文件式管理器上传到 `uploads/soft/`，再在 album_add.php 选择该 ZIP 解压并发布图集；发布后预览文档即可触发文件落地。

## 触发条件

- 已获得 DedeCMS 后台管理员权限。
- 后台图集功能可用，`uploads/allimg/` 可解析 PHP。
- 可上传 ZIP（文件式管理器或同等上传点），ZIP 内文件名为 `<名>.jpg.php`。

## 利用步骤

1. 制作 `1.php`，内容 `<?php phpinfo();?>`，改名为 `1.jpg.php`，压缩成 `1.zip`。
2. 后台上传 `1.zip` 到 `uploads/soft/`（如文件式管理器/附件管理）。
3. 访问 `/dede/album_add.php` 发布图集，上传方式勾选「从 ZIP 压缩包中解压图片」，压缩包文件填 `/uploads/soft/1.zip`，提交。
4. 发布成功后点击「预览文档」，查看图集页面与 `uploads/allimg/<日期>/` 下生成的文件。
5. 访问解压落地的 `1.jpg.php`，确认 phpinfo() 执行。

## PoC

```text
# ZIP 内容：
1.jpg.php   ->  <?php phpinfo();?>

# 后台操作：
POST /dede/album_add.php   （选择 /uploads/soft/1.zip，勾选“从 ZIP 压缩包中解压图片”）
# 落地访问：
http://target/uploads/allimg/2021-05/120S917-1-1YT.php
```

## 变体与关联

- 变体：`1.png.php`、`1.gif.php` 等任何包含图片扩展名的 PHP 文件名；ZIP 内多级目录/其他扩展同理。
- 关联：DedeCMS 会员文章图片上传 `select_images_post.php` 的双扩展绕过同属“未锚定图片扩展名正则”；其他 CMS 的 ZIP 解压双扩展上传同理。
- 边界：需要后台；解压后重命名/强制扩展名白名单、上传目录禁止 PHP 解析时失效。

## 检测与防御

- 检测：uploads/allimg、uploads/soft 下出现 .php 文件；ZIP 附件包含双扩展名文件；后台图集解压操作异常。
- 防御：上传目录禁止脚本执行；解压后按真实图片类型重新编码并重命名；ZIP 解压前校验每个条目扩展名（锚定白名单）；后台功能加强认证与审计。
