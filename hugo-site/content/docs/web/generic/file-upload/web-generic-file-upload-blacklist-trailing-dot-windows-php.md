---
id: web-generic-file-upload-blacklist-trailing-dot-windows-php
title: 黑名单未去除文件名尾点：info.php. 绕过，Windows 落盘自动去尾点还原 .php
type: scenario
domain: web
path: web/generic/file-upload
technique: blacklist-trailing-dot-windows-bypass
tags:
- web
- file-upload
- bypass
- blacklist
- windows
- trailing-dot
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1454
  verified_at: '2026-12-21T04:39:34+08:00'
  notes: 已对照原文及源码截图核对：该关黑名单未做 deldot，filename=info.php. 时 strrchr 后缀为 . 通过，Windows 落盘去尾点还原 info.php；PoC 与原文抓包一致。
url: /docs/web/generic/file-upload/web-generic-file-upload-blacklist-trailing-dot-windows-php/
draft: false
kb_aliases:
- 点绕过
- 尾点绕过
- 末尾加 . 绕过黑名单
- info.php.
- deldot 缺失
---

## 一句话结论

黑名单处理后缀时少了一步“去除文件名末尾的点”（deldot）：上传 `filename="info.php."` 时 `strrchr` 取到的后缀就是 `.`（经 strtolower/trim 仍是 `.`），不在黑名单而放行；保存路径用原始文件名，Windows 文件系统创建文件时自动去掉末尾的点，落盘为 `info.php`，访问即执行。

## 原理

- 黑名单只比对 `.php`/`.phtml` 等完整后缀，`'.'` 不在列表。
- 原文源码：`$file_ext = strrchr($file_name, '.'); $file_ext = strtolower($file_ext); $file_ext = trim($file_ext);` 之后直接 `in_array($file_ext, $deny_ext)`——此关没有 `deldot()`（前几关有）。
- Windows/NTFS 不允许文件名以点结尾，创建时自动剥离尾点 → `info.php.` 落成 `info.php`；Linux 保留原名，不会执行。

## 触发条件

- 黑名单缺少对文件名/后缀尾点的去除（deldot）。
- 保存使用攻击者可控原始文件名。
- 目标为 Windows（文件名去尾点）或上游另有去尾点规范化。

## 利用步骤

1. 抓包把 `filename` 改为 `info.php.`。
2. 发送，后缀 `'.'` 通过黑名单。
3. 访问 `/upload/info.php` 执行。

## PoC

```http
POST /upload.php HTTP/1.1
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="upload_file"; filename="info.php."
Content-Type: application/octet-stream

<?php phpinfo();?>
------boundary--
```

## 变体与关联

- 变体：配合 Windows 尾空格/`::$DATA` 等文件名规范化特性；服务端做了 deldot 但用“处理后的文件名”拼路径时，可用 `info.php. .`（点+空格+点）绕过，见 [[web-generic-file-upload-deldot-path-recheck-mismatch-dot-space-dot]]。
- 关联：[[web-generic-file-upload-move-uploaded-file-trailing-dot]]（move_uploaded_file 尾部 `/.` 归一化，手法不同）；[[web-generic-file-upload-yqexam-slicesave-trailing-dot-filemove-asp]]（.NET 产品的尾点绕过）；[[web-generic-file-upload-extension-blacklist-trailing-space]]（尾空格未 trim 的同类黑名单绕过）。

## 检测与防御

- 防御：文件名/后缀统一 deldot + trim + 小写后白名单比对；拒绝尾点/尾空格文件名；保存时随机改名。
- 检测：multipart filename 以点结尾。
