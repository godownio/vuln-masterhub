---
id: web-php-dcr-cms-variable-register-unlink-dir-arbitrary-delete
title: 稻草人企业站（DCR CMS）请求参数注册全局变量致任意文件删除 x2：fmanage_action 的 unlink(WEB_DR.$cpath) 与 cache_clear 的 tpl_dir 递归删目录
type: scenario
domain: web
path: web/php
technique: dcr-cms-variable-register-unlink-delete-dir-arbitrary-delete
tags:
- web
- php
- cms
- variable-overwrite
- arbitrary-file-delete
- unlink
- path-traversal
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1317
  verified_at: '2026-12-16T01:15:52+08:00'
  notes: 已对照原文全文与6张图片核对：common.inc.php 三超全局变量逐键注册、fmanage_action del_file 的 @unlink(WEB_DR . $cpath)、cache_clear 的 tpl_dir 进入 cls_dir::delete_dir 递归删除均与原文及 img03/img04/img05 一致；原文未写 CMS 版本号，未设 affected_versions；PoC 中 mod= 入口为按 action 加载器还原并已在卡内注明，原文未说明是否需管理员登录；未执行 PoC。
url: /docs/web/php/web-php-dcr-cms-variable-register-unlink-dir-arbitrary-delete/
draft: false
kb_aliases:
- DCR CMS 任意文件删除
- 稻草人企业站 任意文件删除
- 全局变量注册 任意变量覆盖
- cpath 路径穿越 unlink
- cache_clear tpl_dir 穿越
- cls_dir delete_dir 递归删除
- del_file 任意文件删除
---

## 一句话结论

稻草人企业站（DCR CMS）的 `common.inc.php` 把 `_GET/_POST/_COOKIE` 的每个键都注册为全局变量（`${$_k} = _get_request($_v)`），而 `fmanage_action.php` 的 `del_file` 分支直接 `@unlink(WEB_DR . $cpath)`、`cache_clear.php` 把 `tpl_dir` 拼进 `cls_dir::delete_dir(WEB_CACHE . "/template/{$tpl_dir}")`（递归删除目录），均无路径过滤——于是 URL 参数 `action=del_file&cpath=../../...` 可任删文件、`tpl_dir=../../...` 可删任意目录。

## 原理

- **请求参数注册为全局变量**：`common.inc.php` 对 `_GET/_POST/_COOKIE` 逐个键执行 `${$_k} = _get_request($_v)`，使任意请求参数以同名全局变量存在；`$action`、`$cpath`、`$tpl_dir` 等原本由代码内部赋值的变量可以被 URL/表单直接控制。
- **删除点 1（单文件 unlink）**：`fmanage_action.php` 的文件管理分支 `else if ($action == 'del_file') { @unlink(WEB_DR . $cpath); show_msg('删除文件成功', 1, $back); }`，`$cpath` 只拼了前缀 `WEB_DR`（站点根），没有 `basename`/`realpath`/白名单，用 `../` 即可跳出站点根删除任意 Web 进程可删的文件（文件管理里另有 `@unlink(WEB_DR . '/' . $zip_filename)` 同型）。
- **删除点 2（目录递归删除）**：`cache_clear.php` 中有 `$cls_dir = new cls_dir(); $cls_dir->delete_dir( WEB_CACHE . "/template/{$tpl_dir}" );`，`$tpl_dir` 来自请求参数。`cls_dir::delete_dir()` 的实现为：空目录直接 `@rmdir()`，非空则 `opendir()` 遍历并递归删除文件与子目录——因此带 `../` 的 `tpl_dir` 可以让它递归删掉任意目录。
- **为什么成立**：删除路径从未做 `realpath` 前缀校验或 `basename`，且「参数自动变全局变量」让攻击者能直接改写删除函数的入参；Web 账号对站点目录通常有删除权限，足以删除安装锁/配置文件。
- **危害延伸**：删除 `install/` 下的安装标志或入口文件后安装逻辑可重放，结合本 CMS 安装写配置 `tablepre` 拼接注入即可 getshell；也可删 `.htaccess`、证书、配置等造成绕过或拒绝服务。

## 触发条件

- CMS 存在 register_globals 式参数注册（所有请求键成为全局变量），且未过滤危险变量名。
- 文件/目录删除函数接收受控变量，未做 realpath/basename/白名单限制。
- 触发入口可达（fmanage 文件管理 action / cache_clear 模块；原文未说明是否需管理员登录，实际利用按目标鉴权状态判断）。
- Web 进程对目标路径有删除权限。

## 利用步骤

1. 读 `common.inc.php` 确认 `foreach (array('_GET','_POST','_COOKIE') ...) ${$_k} = ...` 的参数注册逻辑。
2. 全局搜索 `unlink`/`rmdir`/`delete_dir`，逐个追踪变量来源：命中 `fmanage_action.php` 的 `$action === 'del_file'` 分支（`$cpath`）与 `cache_clear.php` 的 `$tpl_dir` → `cls_dir::delete_dir()`。
3. 单文件删除：请求 `action=del_file&cpath=../../../../../../../1.txt`（入口按实际，如 `index.php?mod=fmanage_action` 或后台文件管理入口），页面返回「删除文件成功」即目标文件被删。
4. 目录删除：请求携带 `tpl_dir=../../../../../../../tmp/test`，`delete_dir` 递归删除 `WEB_CACHE/template/` 之下的穿越目标目录（先在无害目录验证，避免误删）。
5. 危害利用：删掉 `install/` 安装锁/安装文件让安装流程可重放，随后走本 CMS 的安装配置写入注入 getshell；或删除配置文件等达到绕过/破坏。

## PoC

```http
# 单文件任意删除（action 与 cpath 均由全局变量注册从 URL 取得）
GET /?mod=fmanage_action&action=del_file&cpath=../../../../../../../1.txt HTTP/1.1
Host: target

# 目录递归删除（tpl_dir 拼进 delete_dir 的 template 路径后穿越）
GET /?mod=cache_clear&tpl_dir=../../../../../../../tmp/test HTTP/1.1
Host: target
```

说明：原文只给出 `action=del_file&cpath=../../../../../../../1.txt` 与「控制 tpl_dir 即可任意文件删除」，`mod=` 入口形式按该 CMS 的 action 加载器（`index.php?mod=…` 加载 `include/action/<mod>.php`）还原；未在真实环境复跑。

## 变体与关联

- 变体：同为全局变量注册导致的参数可控还有 `$zip_filename` 分支的 `@unlink(WEB_DR . '/' . $zip_filename)`，以及 `flink_action.php` 中 logo 文件删除。
- 变体：把任意文件删除用作前置：删安装锁/安装目录触发重装；删 `.htaccess`/配置文件绕过访问控制。
- 关联：[[web-php-rce-dcr-cms-install-tablepre-config-injection]]（同 CMS 的安装写配置 tablepre 注入 getshell，删安装锁后可配合）；[[web-php-var-overwrite-files-tmpname-unlink-arbitrary-delete]]（另一类变量覆盖进 unlink 的任意删除）；[[web-generic-auth-cms-reinstall-install-lock-check-patterns]]（删锁重装的模式总结）。
- 边界：路径做 `realpath` 前缀校验、`basename()`、只允许固定目录时失效；入口需管理员鉴权且无绕过时，需先取得管理员权限；Web 账号无权限删系统文件。

## 检测与防御

- 检测：参数 `cpath`/`tpl_dir`/`zip_filename` 中出现 `../` 或绝对路径；删除接口返回「删除文件成功」；文件系统审计发现 Web 进程对站点根以外路径 `unlink`/`rmdir`；`install/` 目录被删。
- 防御：不要用请求参数注册全局变量，改为显式 `$_GET[...]` 白名单读取；`unlink`/`delete_dir` 前 `realpath` 并校验位于允许根目录内，文件名只取 `basename`；删除接口加权限与 CSRF 校验；站点目录对 Web 账号最小权限；安装完成后删除或锁定安装目录。
