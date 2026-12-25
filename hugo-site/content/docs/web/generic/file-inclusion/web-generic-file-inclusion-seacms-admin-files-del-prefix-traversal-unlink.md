---
id: web-generic-file-inclusion-seacms-admin-files-del-prefix-traversal-unlink
title: SeaCMS 后台 admin_files.php?action=del 前缀校验 + ../uploads/../ 穿越：unlink 任意文件删除
type: scenario
domain: web
path: web/generic/file-inclusion
technique: seacms-admin-files-del-prefix-check-traversal-unlink
tags:
- php
- seacms
- cms
- arbitrary-file-delete
- path-traversal
- whitelist-bypass
- backend
- unlink
- file-delete
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:11:47+08:00'
  notes: 已对照原文12张图核对：action=del分支if($filedir==)C:/Program Files/Git/substr(strtolower($filedir),0,$dirlen)!=$dirTemplate/is_dir($folder)/unlink($filedir)，filedir=../uploads/../k208hp/1.txt实测返回操作成功，与图10-12一致；已修正PoC注释中被删文件名并移除CVE-2025-25813别名
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-seacms-admin-files-del-prefix-traversal-unlink/
draft: false
kb_aliases:
- SeaCMS 任意文件删除
- admin_files.php action=del
- unlink 任意文件
- 前缀校验路径穿越删除
---

## 一句话结论

SeaCMS 后台 `admin_files.php?action=del` 只用 `substr(strtolower($filedir),0,$dirlen) != $dirTemplate` 做“前缀必须在附件目录”的原始字符串比较、未做 realpath 归一化，随后直接 `unlink($filedir)`；提交 `filedir=../uploads/../<admin_dir>/<目标文件>` 时前缀 `../uploads/` 通过校验，`..` 在文件系统解析时又被抵消，最终删除后台目录甚至其他相对路径下的任意可写文件。

## 原理

- 入口：`$action = $_REQUEST['action']`，`del` 分支逻辑为：
  - `if($filedir == '')` 拒绝空值；
  - `if(substr(strtolower($filedir),0,$dirlen) != $dirTemplate)` 只比较前 `$dirlen` 个字符是否等于附件目录（如 `../uploads/`），**对原始字符串做 substr，没有 realpath/路径规范化**；
  - `$folder = substr($filedir,0,strrpos($filedir,'/'))`、`if(!is_dir($folder))` 只校验“最后一个斜杠前的目录存在”；
  - `unlink($filedir)` 直接删除。
- `../uploads/../<admin_dir>/1.txt` 的前缀正好是 `../uploads/`，校验通过；`is_dir('../uploads/../<admin_dir>')` 也成立；`unlink` 按文件系统语义把 `..` 抵消后删除 `<admin_dir>/1.txt`。攻击者由此可删除任意“PHP 进程可写、路径可用相对路径表达”的文件。
- 该缺陷与同一文件中 `save/saveCus` 的前缀校验（可写模板触发 RCE）是同一根因：把“字符串前缀”当作目录边界，而实际路径解析发生在文件系统层。

## 触发条件

- 目标为 SeaCMS（13.x 版本代码，admin_files.php 存在 del 分支）。
- 已取得后台管理员会话（后台默认口令/弱口令或口令复用）。
- 后台目录名已知（登录后 URL 中的随机目录名），用于构造 `../uploads/../<admin_dir>/...`。
- 目标文件对 Web 进程可写（如后台源码、模板、锁文件、配置文件）。

## 利用步骤

1. 登录后台，进入“上传文件管理”，对任意附件执行删除并抓包，得到 `POST /<admin_dir>/admin_files.php?action=del`，参数 `filedir=../uploads/allimg/xxx.txt`。
2. 把 `filedir` 改为 `../uploads/../<admin_dir>/<目标文件>`（例如 `../uploads/../k208hp/1.txt`）。
3. 发送请求，返回“操作成功！”即删除成功；可先在上层目录创建测试 txt 验证。
4. 按需删除 install.lock（触发重装）、.htaccess（解除防护）、配置/模板文件（破坏或配合写马）等。

## PoC

```http
POST /SeaCMS/upload/k208hp/admin_files.php?action=del HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: PHPSESSID=<管理员会话>

filedir=../uploads/../k208hp/1.txt
```

```text
# 原文实测返回“操作成功！”，攻击者新建于后台目录的 1.txt 被删除
```

## 变体与关联

- 穿越写法：`<白名单前缀>/../<目标>` 通用；白名单为 `../uploads/` 时可用 `../uploads/../`，也可尝试 `%2e%2e%2f`、多重 `..`、绝对路径（若 open_basedir 未限制）。
- 同源缺陷：admin_files.php 的 `save/saveCus` 用同一前缀校验 + 扩展名白名单写文件，配合 include 形成 RCE（CVE-2024-42599 / CVE-2025-25813）；`del` 是同一组件的删除面。
- 关联：[[web-php-rce-seacms-cve-2024-42599-admin-files-template-write-include]]（同组件写文件+包含 RCE）、[[web-generic-file-inclusion-baijiacms-file-delete-path-traversal-unlink]]、[[web-generic-file-inclusion-bosscms-backup-delete-id-traversal-unlink]]、[[web-generic-file-inclusion-lmxcms-file-delete-fid-path-unlink]]（同类“参数直达 unlink/rmdir + 路径穿越”）。
- 边界：校验若改为 realpath 后比较、或 `basename()` 限死文件名、或删除操作限制在固定目录且禁用 `..`，则不可穿越。

## 检测与防御

- 修复：`$real = realpath($filedir); if ($real === false || strpos($real, realpath($dirTemplate)) !== 0) 拒绝;`，并限制只能删除附件目录内的普通文件；删除前校验扩展名白名单与存在性。
- 加固：后台强口令与二次认证、后台目录改名/限源、Web 进程对源码与配置目录只读、install.lock 等关键文件放入 Web 根之外。
- 检测：后台请求参数出现 `../uploads/../`、`%2e%2e` 等穿越组合；关键文件（install.lock、.htaccess、config）短时间内被删除；删除接口 POST 的 filedir 不含预期附件目录前缀。
