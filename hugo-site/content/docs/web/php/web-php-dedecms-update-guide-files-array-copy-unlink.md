---
id: web-php-dedecms-update-guide-files-array-copy-unlink
title: DedeCMS 后台 update_guide.php files[] 数组参数路径穿越：copy 成功后 unlink 任意文件
type: scenario
domain: web
path: web/php
technique: dedecms-update-guide-files-array-copy-unlink-traversal
tags:
- php
- dedecms
- cms
- arbitrary-file-delete
- path-traversal
- unlink
- array-parameter
- backend
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1068
  verified_at: '2026-12-11T14:54:41+08:00'
  notes: 已对照原文全文与16张图核对：update_guide.php dopost=apply&step=1、files[]数组、DEDEDATA占位$tmpdir为空、file_exists后copy成功才unlink、图16调试payload ../../../../flag与源/目标层级差异均与原文一致；--force append_scenario理由成立（与V6 file_manage卡入口/参数/sink/前置条件均不同）；原文未声明受影响版本区间，versions省略正确；未独立复现
url: /docs/web/php/web-php-dedecms-update-guide-files-array-copy-unlink/
draft: false
kb_aliases:
- DedeCMS update_guide.php 任意文件删除
- dede/update_guide.php dopost=apply files[]
- DEDEDATA data 目录路径穿越 unlink
- 织梦后台升级向导删除任意文件
- copy 成功后 unlink 路径穿越删除
---

## 一句话结论

DedeCMS 后台升级向导 `dede/update_guide.php` 在 `dopost=apply&step=1` 分支把数组参数 `files[]` 的每个元素直接拼在 `DEDEDATA` 后执行 `file_exists()` → `@copy()` → `unlink()`，既不过滤 `../` 也不做 `realpath` 校验；当 `files[]` 为穿越串且 `copy()` 的目标位置可写时，`copy()` 返回 true，随后 `unlink()` 删除穿越后的源文件，拥有后台会话的管理员即可删除 Web 进程有权限的任意文件（可达站点根之外）。

## 原理

- **入口与分支**：`dede/update_guide.php` 在 `$dopost=='apply'` 且 `$step` 非空时进入复制文件分支（`$step` 为空时只做数据库升级后 `exit`，走不到删除逻辑）。
- **可控参数**：`$files` 来自请求数组（`files[]=...`），逐个作为 `$f` 参与路径拼接；`$f` 未做任何 `..`、绝对路径或白名单过滤。
- **基础目录**：`$sDir = DEDEDATA."/$tmpdir"`，而 `$tmpdir` 只在 `dopost=getlist` 分支被赋值为 `substr(md5($cfg_cookie_encode),0,16)`；直接请求 `apply` 时该局部变量为空，因此 `$sDir` 固定为站点下的 `data/` 目录，`$tDir = DEDEROOT`（`data/` 的父目录，即站点根）。
- **删除链**：对每个 `$f`，先 `file_exists($sDir.'/'.$f)` 判断穿越后的源路径是否存在；存在则 `@copy($sDir.'/'.$f, $tDir.'/'.$tf)`（`$tf` 一般为原 `$f`，仅当 `$f` 以 `dede` 开头时把前缀替换成实际后台目录名）；只有 `copy()` 返回 true 才执行 `unlink($sDir.'/'.$f)`。
- **为什么穿越成立**：`$f` 里的 `../` 在 `file_exists`/`copy`/`unlink` 处都会被文件系统按字面折叠，路径可越过 `data/` 与站点根；`unlink` 最终删除的是 `DEDEDATA/<f>` 解析后的真实文件。因为 `DEDEROOT` 是 `DEDEDATA` 的父目录，同一个穿越串在目标侧比源侧多向上解析一层（例如源解析到 `D:/phpstudy_pro/flag` 时，copy 目标是 `D:/flag`），所以**利用成立的前提是 copy 目标位置可写**：目标目录存在且 Web 进程可写时 `copy()` 成功（多余副本落在源文件上一级目录），随后源文件被 `unlink` 删除。
- **权限前提**：`/dede/` 属后台目录，原文请求携带 `DedeUserID`、`DedeLoginTime` 等管理员 Cookie；原文未验证未授权可直接访问该文件。

## 触发条件

- 持有 DedeCMS 后台管理员会话，可访问 `dede/update_guide.php`。
- 请求带数组参数 `files[]`（不是 `files` 标量，否则 `is_array($files)` 为假不进入循环）且 `step` 非空。
- 穿越串解析后的源文件真实存在（`file_exists` 通过），且 copy 目标位置对 Web 进程可写（Windows/phpstudy 等 Web 进程高权限环境通常满足）。
- 目标文件对 Web 进程可删（同分区、权限允许）。

## 利用步骤

1. 登录后台取得管理员 Cookie（默认后台目录 `dede`，可被改名）。
2. 确认待删除文件真实存在，并按 `data/` 的相对位置计算穿越串：`data/` 下每多一级 `../` 就向站点根之上多走一级。
3. 直接请求 `update_guide.php`，令 `dopost=apply&step=1`，用 `files[]` 传穿越串；原文在源文件位于站点根外时最终使用 `files[]=../../../../flag`。
4. 观察 `copy()`/`unlink()` 执行后目标文件消失即删除成功；原文调试窗口显示 `$rs: true` 后 `unlink($sDir.'/'.$f)` 删除了穿越后的文件。

## PoC

```http
POST /dede/update_guide.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <管理员会话，如 DedeUserID=...; DedeLoginTime=...>

dopost=apply&step=1&files%5B%5D=../../../../flag
```

说明：`files%5B%5D` 即 `files[]`；穿越层级需按 `data/` 到目标文件的实际相对深度调整，且 copy 目标需可写才会触发删除。原文复现环境为 Windows + phpstudy 的 DedeCMS V5.7.115（仅为复现环境，原文未声明受影响版本区间）。

## 变体与关联

- **同产品其它删除链**：库内既有 `web-php-dedecms-v6-file-manage-delete-path-traversal`（V6 `file_manage_control.php` 的 `filename` 直入 `DeleteFile`）与 `web-php-dedecms-cve-2022-30508-upload-delete-path-traversal`（`upload.php` 的 `delete` 参数只过滤开头点斜杠）。本卡入口为升级向导 `update_guide.php`、参数为数组 `files[]` 且删除前有 copy 成功这一附加条件，三者入口与 sink 均不同。
- **同版本被堵死的相近点**（原文审计中排除）：V5.7.115 的 `file_manage_control.php` 对 `filename` 用 `preg_replace` 剥离开头点斜杠序列、对 `activepath` 用 `str_replace("..","")`，`../` 难以绕过；`sys_safetest.php` 的 `Action=clear` 只对 `readdir` 读出的目录项 `unlink`，文件名不可控；文件类 `TestExecuteable` 的临时文件名是 `md5()` 结果不可控。这些点不能组合成本手法。
- **通用模式**：凡是「拼接固定前缀 + 用户可控相对路径 + `file_exists` 校验后 `copy`/`unlink`」的逻辑，都应检查是否用 `realpath` 做目录包含校验；copy 前的前置校验（如本卡的 `file_exists`）不改变删除可达性。

## 检测与防御

- 对 `files[]` 等数组元素做 `basename()` 或 `realpath()` 规范化后校验必须位于 `data/` 升级临时目录内，拒绝任何 `../`、绝对路径与空字节。
- 删除/覆盖动作与升级流程解耦，删除前做二次确认与审计；升级接口加 CSRF token 与管理员二次认证。
- Web 进程最小权限运行，避免对站点根及其父目录可写；生产环境禁用或移除 `update_guide.php` 等在线升级入口。
- 监控 `update_guide.php?dopost=apply` 中带 `../` 的 `files[]` 请求与站点根外的异常文件创建/删除事件（本手法 copy 目标侧会遗留一份多余副本）。
