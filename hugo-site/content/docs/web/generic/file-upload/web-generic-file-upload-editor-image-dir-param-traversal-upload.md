---
id: web-generic-file-upload-editor-image-dir-param-traversal-upload
title: 编辑器图片上传的 d/subs 目录参数可穿越：落盘目录改到 admin 目录，GIF89a 免杀一句话 getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: editor-image-upload-dir-param-traversal-webshell
tags:
- web
- file-upload
- path-traversal
- webshell
- gif89a
- php
- editor
- waf-bypass
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V888
  verified_at: '2026-11-17T03:50:09+08:00'
  notes: '已对照原文与图片核对：img/10 请求 ?m=image&d=../../../images/news&subs=../../../images/news&q=upload，文件字段 upload_file、filename=b.php、octet-stream、GIF89a；img/09 访问 images/news 下的 php 返回 500；img/11 d/subs 改为 ../../../../admin 重放；img/12 访问返回 Parse error: syntax error, unexpected ''?'' on line 4 证明 PHP 解析；img/13 免杀一句话文件管理界面证明 getshell。已把“500 说明默认目录不执行脚本”的断言按原文作者原话弱化为未确证推测。'
url: /docs/web/generic/file-upload/web-generic-file-upload-editor-image-dir-param-traversal-upload/
draft: false
kb_aliases:
- 编辑器上传目录穿越
- d/subs 参数穿越上传
- 上传目录改到 admin
- GIF89a 免杀一句话
- image 上传 q=upload
---

## 一句话结论

后台富文本编辑器的图片上传接口把落盘目录交给客户端参数 `d`/`subs` 控制且允许路径穿越：默认传到 `images/news` 时无法执行（访问 500），把 `d`/`subs` 改为 `../../../../admin` 后上传 `b.php`（GIF89a 文件头 + PHP 代码）即落进可执行目录，访问返回 PHP Parse error 证明解析成功，再传一个免杀一句话即 getshell。

## 原理

- 上传接口形如 `POST /?m=image&d=../../../images/news&subs=../../../images/news&q=upload`：
  - `m=image` 选择图片上传功能，`q=upload` 执行上传；
  - `d`/`subs` 是落盘目录参数，直接接受 `../` 路径穿越，未与固定上传根绑定；
  - 文件字段 `upload_file` 未做后缀白名单，`filename="b.php"` 直接保存。
- 图片目录 `images/news` 下访问上传的 PHP 返回 500（作者原话“是限制了目录执行还马有问题呢”，未确证原因，可能为目录禁执行/未配置解析或 payload 本身被 WAF 改写）；把目录参数改成 `../../../../admin`（后台目录，必然允许 PHP 执行）后访问报 Parse error，证明该目录下 PHP 确实被解析。
- 内容检测只按文件头/MIME 判断：文件开头放 `GIF89a` 魔数、`Content-Type: application/octet-stream`，即可通过“图片”校验，后面的 `<?php ... ?>` 仍会被 PHP 执行。
- 案例中第一个 payload 访问报 `Parse error: syntax error, unexpected '?'`，说明文件已被 PHP 解析、只是 WAF 对内容做了改写导致语法错误；随后上传免杀一句话成功 getshell，证明整条链成立。
- 根因：上传目录参数客户端可控（目录穿越）+ 文件后缀/内容校验不足 + 目标目录可执行脚本。

## 触发条件

- 后台编辑器/图片上传接口存在 `d`、`subs`、`path`、`dir` 之类可指定保存目录的参数，且未限制在固定上传根内。
- 上传文件后缀不受白名单限制，或仅校验文件头/MIME。
- 存在允许 PHP 解析的可写目录（后台 admin 目录通常满足），且 Web 进程有写权限。
- 攻击者具备后台登录态（案例为越权提权后的账号）。

## 利用步骤

1. 登录后台，进入编辑器“插入图片”功能，正常上传一张图片并抓包。
2. 观察请求：`m=image&d=../../../images/news&subs=../../../images/news&q=upload`，文件字段 `upload_file`。
3. 先传 `filename="b.php"`（内容 `GIF89a<?php ... ?>`），上传成功但访问报 500（作者推测默认目录不执行脚本，未确证）。
4. 把 `d`/`subs` 改为指向可执行目录：`../../../../admin`，重放上传；随后访问新路径报 Parse error（见步骤 5）即证明已落盘并被解析。
5. 访问上传后的 PHP 路径；若报 `Parse error`，说明已被解析（WAF 可能改写了 payload），改用免杀一句话/更短 payload 重传。
6. 连接一句话（免杀马），执行命令/浏览文件，确认 getshell。

## PoC

```http
POST /?m=image&d=../../../../admin&subs=../../../../admin&q=upload HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----18842263616216
Cookie: <后台会话>

------18842263616216
Content-Disposition: form-data; name="upload_file"; filename="b.php"
Content-Type: application/octet-stream

GIF89a
<?php ... ?>
------18842263616216--
```

```text
上传响应：File: <path>/<random>.php has been successfully uploaded!
访问该文件：
- 首次 payload → Parse error: syntax error, unexpected '?' ... on line 4（证明 PHP 解析执行）
- 换免杀一句话后 → 正常执行命令，getshell
```

## 变体与关联

- 变体：`d`/`subs` 只校验前缀（如必须以 `images/` 开头）时，可用 `images/../../admin` 之类穿越；也可改 `q`/`m` 参数切换上传行为。
- 变体：目录不可执行时，可结合 `.htaccess` 上传、解析漏洞或覆盖已有可执行文件（模板/插件目录）实现执行。
- 关联：[[web-generic-file-upload-magic-byte-gif-prefix-bypass]]——文件头只比对前几字节时 GIF89a 前缀可夹带 PHP。
- 关联：[[web-generic-auth-admin-users-role-grant-missing-role-check]]——本链中用于进入后台并取得上传权限的低权账号被越权提权。
- 关联：[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]——整条组合拳的最初入口（SQL 注入拖库破解账号）。
- 边界：上传目录参数做白名单/固定根校验、后缀白名单且内容检测覆盖全文、目标目录禁脚本执行时失效。

## 检测与防御

- 保存目录由服务端配置决定，不接受客户端参数；如必须传参，规范化后校验必须位于允许根目录内。
- 后缀白名单 + 内容/二次渲染检测，上传目录禁止脚本执行（独立存储域/`php_admin_flag engine off`）。
- 检测：上传请求参数 `d`/`subs`/`path` 含 `../`；上传目录出现 `.php` 文件；上传后立即访问新文件并触发解析错误/命令执行。
