---
id: web-php-b2evolution-files-ctrl-fm-selected-traversal-delete-read
title: b2evolution <= 6.8.3 后台文件管理 files.ctrl.php：fm_selected[] 未过滤 ../ 目录遍历，action=delete 任意文件删除、action=file_copy 改名 .txt 绕过扩展名限制任意文件读取（CVE-2017-5480）
type: scenario
domain: web
path: web/php
technique: b2evolution-files-ctrl-fm-selected-traversal-delete-read
tags:
- php
- b2evolution
- cms
- path-traversal
- arbitrary-file-delete
- arbitrary-file-read
- admin
- file-manager
cve:
- CVE-2017-5480
affected_versions: b2evolution <= 6.8.3
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1523
  verified_at: '2026-12-22T10:16:41+08:00'
  notes: 已对照原文核对：fm_selected[] 目录遍历致 action=delete 任意文件删除与 action=file_copy 改名 .txt 任意文件读取机制、PoC 与原文一致；版本区间 <= 6.8.3 来自原文明确表述；图片为外链未本地化未核对
url: /docs/web/php/web-php-b2evolution-files-ctrl-fm-selected-traversal-delete-read/
draft: false
kb_aliases:
- b2evolution CVE-2017-5480
- b2evolution 后台任意文件删除
- b2evolution 后台任意文件读取
- files.ctrl.php fm_selected
- action=file_copy 目录遍历
- fm_selected[] 路径穿越
- b2evolution 文件管理 目录遍历
---

## 一句话结论

b2evolution <= 6.8.3 后台文件管理控制器 `inc/files/files.ctrl.php` 对 `fm_selected[]` 选中的「文件」路径不做 `../` 与基目录校验：`action=delete` 把路径直接交给 `unlink()` 删除，`action=file_copy` 把路径作为源文件交给 `copy_to()` 复制进当前 collection 目录；具备文件编辑（editor）权限的后台用户用 `fm_selected[]=../../...` 即可删除服务器任意文件，或把复制目标名改为 `*.txt` 通过扩展名检查后读取任意文件（CVE-2017-5480）。

## 原理

- **入口与分发**：后台请求 `admin.php?ctrl=files&...`，`admin.php` 按 `$ctrl_mappings[$ctrl]` 执行 `require $inc_path.$ctrl_mappings[$ctrl];`，`ctrl=files` 即加载 `inc/files/files.ctrl.php`；`root=collection_6`、`fm_selected[]`、`fm_sources_root`、`action` 等参数共同决定文件管理动作。
- **权限门槛**：files.ctrl.php 开头用 `$UserCache->get_by_ID($user_ID, false)` 取当前操作对应用户，取不到即报错并清空参数；原文结论：至少需要具有文件编辑（editor）权限的后台用户才能成功利用。
- **删除点（action=delete）**：确认删除分支（`if( $confirmed )`）里 `$selected_Filelist->load_meta()` 后逐项 `$l_File->unlink()`；中途的 `check_relations('delete_restrictions', ...)` 只检查业务关联（如引用关系），不校验路径是否在文件根之内。`fm_selected[]` 的值被当作相对文件路径拼进文件根后解析，`../` 未被过滤，可逃逸出站点目录删除任意文件。
- **读取点（action=file_copy / case 'copy'）**：源路径 `$old_path = $loop_src_File->get_rdfp_rel_path();`，目标路径 `$new_path = $selected_Filelist->get_rds_list_path().$new_names[$loop_src_File->get_md5_ID()];`，随后 `$loop_src_File->copy_to( $dest_File )`；`fm_selected[]` 中的 `../../` 指向的任意文件被复制进当前 collection 目录（文件管理可见区），从而可读其内容。
- **扩展名限制的绕过**：目标新文件名经 `check_rename( $new_names[...], $loop_src_File->is_dir(), $loop_src_File->get_dir(), $allow_locked_filetypes )` 检查扩展名，不通过就 `param_error` 中断；把复制目标名改成 `*.txt` 即可通过检查，任意文件被复制为 .txt 后在文件管理里下载/查看即可读出（原文 Tips：读文件时注意重命名文件为 *.txt）。
- **为什么成立**：两处都只做「文件根 + 相对路径」拼接，没有 `realpath()` 前缀包含性检查或 `..` 段过滤；PHP 文件函数按真实文件系统解析 `../`，于是相对路径直接变成任意路径。

## 触发条件

- 目标为 b2evolution <= 6.8.3（原文审计版本 6.8.3-stable）。
- 拥有后台访问权限且账号具备文件编辑（editor）权限。
- 请求需携带有效的会话 Cookie 与 CSRF 令牌参数 `crumb_file`（取自后台文件管理页面）。
- Web 进程对目标路径有读/删除权限（读取还需能向当前 collection 目录写入副本；删除不可逆）。

## 利用步骤

1. 登录后台（editor 权限），打开文件管理页面，记录会话 Cookie 与页面中的 `crumb_file` 值，并记下目标 collection 的 `root`（如 `collection_6`）。
2. **任意文件删除**：构造 `action=delete` 请求，`fm_selected[]` 填相对路径（`../` 层数按 `collection_6` 对应目录到目标的深度调整，可混入 `./`），提交后进入确认删除分支，目标被 `unlink()`。
3. **任意文件读取**：构造 `action=file_copy` 请求，`fm_selected[]` 指向目标文件（如 `/etc/passwd` 的相对穿越路径），`fm_sources_root` 指向源 collection；同时把复制后的新文件名（`new_names[<md5_ID>]`）设为 `xxx.txt` 以通过 `check_rename` 扩展名检查。
4. 在文件管理界面进入对应 collection 目录，查看/下载刚生成的 `xxx.txt`，即得到目标文件内容。

## PoC

任意文件删除（原文 payload，`crumb_file` 为原文示例值，实际须用当前会话的有效值）：

```
GET /b2evolution/admin.php?blog=6&ctrl=files&root=collection_6&fm_hide_dirtree=-1&action=delete&fm_selected[]=../../../../../../.././../../../../../../../../../../../../../../../../../../../../../../../../test.txt&crumb_file=<crumb_file>
```

任意文件读取（原文 payload；需在复制请求中把新文件名设为 `.txt`）：

```
GET /b2evolution/admin.php?blog=6&ctrl=files&root=collection_6&fm_hide_dirtree=-1&action=file_copy&fm_selected[]=../../../../../../../../../../../../../../../../../../etc/passwd&fm_sources_root=collection_6
```

## 变体与关联

- 同族模式：PHP CMS 后台的「文件管理/附件管理/模板管理」把列表选中项直接拼路径后交给 `unlink`/`copy`/`file_get_contents` 等函数，只是参数名与动作名不同（`fm_selected[]` 对应其它 CMS 的 `file`/`path`/`del` 等参数）。
- 读取变体的关键点是：目标文件名受扩展名白名单约束时，用 `.txt` 等允许后缀作为复制/重命名目标名即可绕过扩展名检查（复制类接口常见）。
- 同一 CVE 公开描述为目录遍历导致删除、读取任意文件；删除与读取共用 `fm_selected[]` 这一未校验路径参数。

## 检测与防御

- 检测：后台 `fm_selected[]`（或同类数组参数）中出现 `../`、`./`、绝对路径；`action=delete` / `action=file_copy` 等文件动作访问了当前 collection 根之外的路径；文件管理页出现异常的 `.txt` 副本。
- 防御：对 `fm_selected[]` 等路径参数做 `realpath()` 后校验必须位于对应 FileRoot 基目录内（前缀包含检查），拒绝 `..` 段与绝对路径；删除/复制前确认文件属于当前 root；扩展名检查不能作为唯一防线；文件编辑与删除权限分离。

## 局限

- 原文图片为外链未本地化，未能核对截图；正文给出了关键源码片段与两条 PoC 请求。
- 原文仅给出 files.ctrl.php 的删除、复制、check_rename 片段及 admin.php 的 require 分发行，未给完整源码；`crumb_file` 的具体生成方式原文未展开。
