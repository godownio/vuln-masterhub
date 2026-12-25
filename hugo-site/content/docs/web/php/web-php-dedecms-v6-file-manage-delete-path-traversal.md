---
id: web-php-dedecms-v6-file-manage-delete-path-traversal
title: DedeCMS V6.0.3 后台 file_manage_control.php DeleteFile 未过滤路径：../../ 相对路径任意文件删除
type: scenario
domain: web
path: web/php
technique: dedecms-v6-file-manage-delete-dotdot-traversal
tags:
- php
- dedecms
- cms
- arbitrary-file-delete
- path-traversal
- unlink
- backend
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V870
  verified_at: '2026-11-16T18:14:09+08:00'
  notes: 已对照原文图22-23核对：fmdo=del 调 DeleteFile，baseDir+activeDir+filename 拼接未过滤 ../ 直接 @unlink。未验证点：原文未给完整请求，PoC 参数按源码构造。
url: /docs/web/php/web-php-dedecms-v6-file-manage-delete-path-traversal/
draft: false
kb_aliases:
- DedeCMS V6 任意文件删除
- file_manage_control.php fmdo=del
- FileManagement DeleteFile 路径穿越
- unlink 任意文件
- 删除 install.lock
---

## 一句话结论

DedeCMS V6.0.3 后台文件管理器的删除分支 `fmdo=del` 直接把请求里的 `$filename` 交给 `FileManagement::DeleteFile()`；该函数把 `$filename` 拼到 `baseDir.activeDir . "/"` 后仅用 `is_file()` 判断就 `@unlink()`，既不 `realpath` 校验是否仍在网站目录内，也不过滤 `../`，管理员可携带相对路径删除 web 进程可删的任意文件（如 `install/install.lock`、配置文件、其他站点文件），为删锁重装、破坏防护等后续利用创造条件。

## 原理

- 入口：`src/dede/file_manage_control.php` 中 `else if ($fmdo == "del") { $fmm->DeleteFile($filename); }`，`$fmdo`、`$filename` 来自请求，删除前没有看到路径剥离或白名单校验。
- 汇聚点：`src/dede/file_class.php` 的 `DeleteFile($filename)`：
  - `$filename = $this->baseDir . $this->activeDir . "/" . $filename;`
  - `if (is_file($filename)) { @unlink($filename); ... }`
- 由于 `$filename` 里的 `../` 没有任何过滤，拼接后的路径会越过 `baseDir`（站点根），`is_file()` 和 `unlink()` 都跟随该相对路径，因此实际可删除站点根之外的任意文件——只受 web 进程账户的文件权限限制。
- 这不是「删除目录」功能（那里有 `allowDeleteDir` 开关），而是对单个文件的 `unlink`，因此无需目录递归权限即可生效，且响应/调试信息可确认删除结果。

## 触发条件

- 已取得 DedeCMS V6 后台管理员会话，可访问文件式管理器。
- web 进程对目标文件有删除权限（同用户/可写目录下的文件）。
- 目标文件路径相对于 `baseDir.activeDir` 存在（原文环境用多级 `../` 指到站点根外的 `flag.txt`）。

## 利用步骤

1. 登录后台，进入「附件管理 → 文件式管理器」。
2. 在删除操作中把文件名参数改为相对路径穿越串，例如 `../../../../flag.txt`（原文调试窗口显示最终路径为 `D:/.../src/../../../../.../flag.txt`，`@unlink()` 成功执行）。
3. 若目标是启用重装，可删除 `install/install.lock` 等标记文件，再走安装程序重置站点；也可删除 `.htaccess`、日志/配置等辅助文件。

## PoC

原文未给完整 HTTP 请求，仅给出源码与调试器中 `$filename`/`unlink` 的路径证据。按源码可构造：

```http
POST /dede/file_manage_control.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<管理员会话>; ...

fmdo=del&activepath=/uploads&filename=../../../../flag.txt
```

（`activepath`/`filename` 参数名按后台文件管理器表单与源码字段，原文请求未完整展示；核心是 `filename` 中的 `../` 不被过滤。）

## 变体与关联

- 同产品 CVE-2022-30508：旧版 `upload.php` 的 `delete` 参数用 `preg_replace` 过滤不严可路径穿越删除（既有卡 `web-php-dedecms-cve-2022-30508-upload-delete-path-traversal`），入口与版本不同，同属「文件名参数直进 unlink」。
- 其他 CMS 的 `face_pic3/lit_pic` 任意文件删除（如 BlueCMS 卡）思路相同：POST 参数拼根路径后 `@unlink`，无 realpath 包含校验。
- 若 `activepath` 也可控，可进一步组合出「删除任意目录下文件」；原文未展开。

## 检测与防御

- 删除前用 `realpath()` 求真实路径并校验必须位于允许的根目录内（前缀匹配 + 规范化分隔符），拒绝含 `..`、绝对路径、空字节的文件名。
- 只允许删除上传目录内的文件，或改为记录删除请求由后台任务执行；删除操作加二次确认与审计。
- web 进程按最小权限运行，避免可删除站点外敏感文件；安装锁文件放在不可写位置并用其他机制防重装。

## 参考验证要点

- 原文图 22：`file_manage_control.php` 中 `else if ($fmdo == "del") { $fmm->DeleteFile($filename); }`。
- 原文图 23：`file_class.php` `DeleteFile` 拼 `$this->baseDir . $this->activeDir . "/" . $filename` 后 `is_file()` → `@unlink($filename)`；调试窗口显示 `$filename = "D:/.../src/../../../../.../flag.txt"` 且 unlink 执行。
