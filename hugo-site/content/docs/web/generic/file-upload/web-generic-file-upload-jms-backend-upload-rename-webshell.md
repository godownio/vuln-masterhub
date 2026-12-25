---
id: web-generic-file-upload-jms-backend-upload-rename-webshell
title: 金微手机商城后台文件管理：上传接口拦 PHP 但改名接口可控，先传普通文件再改名 .php getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-then-rename-second-step-webshell
tags:
- php
- file-upload
- rename
- webshell
- backend
- jms
- code-audit
cve: []
severity: critical
confidence: low
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V951
  verified_at: '2026-11-18T04:37:40+08:00'
  notes: 已对照原文正文核对：后台上传 PHP 被拦，作者发现上传后存在单独的改名 POST 包，先传普通文件再改名 .php 成功 getshell，与卡内两段式改名链一致。限制：32 张外链图全部失效未落盘，无法核对上传/改名请求包细节；原文未给出接口路径与参数名，卡内最小请求为按功能结构复原的示意（无完整 PoC）；未复现。confidence 维持 low。
url: /docs/web/generic/file-upload/web-generic-file-upload-jms-backend-upload-rename-webshell/
draft: false
kb_aliases:
- 先上传后改名 getshell
- 上传拦截但 rename 可控
- 后台文件管理改名 getshell
- 金微手机商城后台 getshell
- 二次改名落地 php
---

## 一句话结论

后台文件管理的“上传”与“重命名”是两个独立请求：上传接口按扩展名拦截 PHP，但已上传文件另有一个改名 POST 请求，改名时未对目标后缀做二次校验，攻击者先上传内容为 PHP 代码的普通文件（如 .txt/.jpg），再调用改名请求把文件名改为 .php，即可在 Web 可访问目录落地可执行脚本 getshell。

## 原理

- 上传校验只发生在“上传”这一步：服务端检查客户端文件名后缀/Content-Type，拒绝 `.php` 等脚本类型，但文件内容本身不做检测，允许 `.txt`、图片等任意内容落盘。
- 后台文件管理把重命名做成单独接口，请求携带原文件名与新文件名，服务端直接 `rename()`（或 SQL 更新文件名后即认为改名完成），不重新校验新后缀、不限制目录。
- 改名属于“事后操作”，绕过了上传阶段的类型白名单：文件内容没有变化，只是扩展名变成了 `.php`，Web 服务器按后缀解析即执行其中的 PHP 代码。
- 该产品后台文件管理同时具备上传、改名、删除功能，三者共用同一存储目录，作者在实测中上传 PHP 直接被拒，但先上传再改名成功 getshell。

## 触发条件

1. 已取得后台账号（或后台文件管理接口可被未授权访问）。
2. 上传接口对扩展名有白名单/黑名单拦截，但没有内容级检测，允许上传文本/图片类型。
3. 存在独立的重命名接口，新文件名（含后缀）来自请求且无白名单、无第二次内容校验。
4. 上传目录位于 Web 根下，且 Web 服务器按后缀解析 PHP。

## 利用步骤

1. 登录后台，进入文件上传/媒体管理功能。
2. 上传一个内容为 `<?php phpinfo();?>` 的文件，文件名用允许的类型，如 `shell.txt`。
3. 从响应或文件列表取得该文件在服务器上的落盘路径与文件名。
4. 抓“重命名”请求，把新文件名改为 `shell.php`（或 `shell.php.jpg` 后视解析规则再调整），保持文件内容不变。
5. 访问改名后的 URL，PHP 代码执行；替换为命令执行/一句话木马即可控制服务器。

## PoC

无完整 PoC：审计记录中的上传与改名请求包未能还原，以下为按功能结构构造的最小请求示意。

```http
# 第一步：上传任意内容文件，扩展名避开脚本黑名单
POST /admin.php HTTP/1.1
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="file"; filename="shell.txt"
Content-Type: text/plain

<?php phpinfo();?>
------x--

# 第二步：调用改名接口，把后缀改为 .php
POST /admin.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

act=rename&oldname=shell.txt&newname=shell.php

# 第三步：访问落地脚本
GET /上传目录/shell.php
```

实际接口路径、参数名与上传目录以目标版本的后台实现为准。

## 变体与关联

- 与“上传时直接改文件名后缀绕过弱校验”不同：本例上传阶段的脚本后缀拦截是有效的，绕过点在独立的改名接口。
- 同类组合还有：上传无后缀文件后由图片处理/编辑器保存为 .php；上传压缩包解压后条目名可控；上传后用 SQL 更新文件名。
- 若重命名接口还接受目录参数，可同时改名 + 目录穿越，把脚本移到任意可执行目录。
- 与同产品的任意文件删除并列：后台文件管理多个操作接口都缺少统一的路径与类型校验。

## 检测与防御

- 重命名接口对目标文件名强制白名单后缀，并重新校验文件内容/魔数，禁止改成脚本类型。
- 上传目录关闭脚本解析（PHP-FPM/Nginx 配置 `security.limit_extensions`、禁止 `.php` 执行），实现“即使落地也不能执行”。
- 上传与改名操作统一走文件服务层，使用服务端生成的随机文件名，客户端不能指定后缀。
- 审计关注 `rename(`、`move_uploaded_file(` 之后的二次改名点，以及后台文件管理里 oldname/newname 类参数。
