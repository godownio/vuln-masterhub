---
id: web-generic-file-upload-deldot-path-recheck-mismatch-dot-space-dot
title: 处理后文件名拼路径与后缀校验脱节：info.php. .（点+空格+点）经 trim/deldot 后 Windows 落盘还原 info.php
type: scenario
domain: web
path: web/generic/file-upload
technique: deldot-trim-recheck-mismatch-dot-space-dot-windows
tags:
- web
- file-upload
- bypass
- blacklist
- windows
- normalization
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1454
  verified_at: '2026-12-21T04:39:39+08:00'
  notes: 已对照原文及源码截图核对：delodt 后 info.php. 的后缀 . 通过黑名单，info.php. . 在 Windows 落盘还原 info.php；已按截图源码修正：move_uploaded_file 落盘用原始 $_FILES['upload_file']['name']、$img_path 用处理后的 $file_name。
url: /docs/web/generic/file-upload/web-generic-file-upload-deldot-path-recheck-mismatch-dot-space-dot/
draft: false
kb_aliases:
- 点空格点绕过
- info.php. .
- 处理后文件名拼接路径
- deldot trim 绕过
- deldot 与后缀校验不一致
---

## 一句话结论

后端已做 `trim → deldot → strrchr → strtolower → trim` 再查黑名单，但校验看到的后缀与最终落盘名脱节：上传 `info.php. .`（点+空格+点）时 deldot 删掉末尾点后留下 `info.php. `，`strrchr` 取到的后缀 `. ` 经 trim 成 `.` 不在黑名单；`$img_path` 拼的是处理后的 `info.php. `，`move_uploaded_file` 落盘用原始文件名 `info.php. .`，Windows 保存时去掉尾随空格/点，还原成 `info.php`，访问即执行。

## 原理

- 校验用的后缀来自处理后的 `$file_name`（deldot 之后），而 `move_uploaded_file` 落盘用的是原始 `$_FILES['upload_file']['name']`（`$img_path` 显示的是处理后的 `$file_name`）——校验看到的扩展名与最终落盘名不一致。
- 原文说明：此关与前面不同，路径拼接的是处理后的文件名；构造 `info.php. .`（点+空格+点），“经过处理后文件名变成 info.php.”。
- 逐步看：`trim("info.php. .")` 末尾是点、不动；`deldot` 去掉末尾的点得到 `info.php. `（末尾是空格，deldot 停止）；`strrchr(...,'.')` → `. `；strtolower/trim → `.`（不匹配黑名单）；截图源码中 `move_uploaded_file` 落盘用原始文件名 `$_FILES['upload_file']['name']`（`info.php. .`）、`$img_path` 拼处理后的 `$file_name`（`info.php. `），Windows 命名规范化去尾部空格/点后都成 `info.php`。

## 触发条件

- 后端有 deldot/trim 规范化但仍用“处理后的文件名”拼最终路径（或校验与落盘所用字符串不一致）。
- 目标为 Windows（文件名尾部空格/点被文件系统剥离）。

## 利用步骤

1. 上传 `a.php` 被拒，查看源码确认路径使用处理后的 `$file_name`。
2. 抓包把 `filename` 改为 `info.php. .`（`php` 后依次：点、空格、点）。
3. 发包通过黑名单，Windows 落盘为 `info.php`。
4. 访问 `/upload/info.php` 执行。

## PoC

```http
POST /upload.php HTTP/1.1
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="upload_file"; filename="info.php. ."
Content-Type: application/octet-stream

<?php phpinfo();?>
------boundary--
```

## 变体与关联

- 变体：换用其它会让 deldot/trim 与文件名规范化错位的组合（如尾空格 + 点、冒号等 Windows 非法字符，视实现而定）。
- 关联：[[web-generic-file-upload-blacklist-trailing-dot-windows-php]]（黑名单缺 deldot 的简单版）；[[web-generic-file-upload-extension-blacklist-trailing-space]]（尾空格未 trim 的黑名单绕过）；[[web-generic-file-upload-save-name-pathinfo-trailing-space]]（save_name 尾空格使 pathinfo 取到空后缀）。

## 检测与防御

- 防御：校验与落盘使用同一规范化函数并对结果做白名单；统一在服务端随机重命名文件；拒绝含尾随空格/点的文件名。
- 检测：filename 含“空格+点”结尾等异常组合。
