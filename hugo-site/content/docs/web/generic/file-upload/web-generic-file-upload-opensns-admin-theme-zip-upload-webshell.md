---
id: web-generic-file-upload-opensns-admin-theme-zip-upload-webshell
title: OpenSNS 后台主题安装上传 zip 解压到 /Theme/ getshell：含 PHP 的主题包直接落盘执行
type: scenario
domain: web
path: web/generic/file-upload
technique: opensns-admin-theme-zip-upload-webshell
tags:
- php
- opensns
- thinkphp
- admin
- file-upload
- zip
- decompress
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V892
  verified_at: '2026-11-17T06:28:45+08:00'
  notes: 已对照原文全文与20张图片核对：图08 为 /admin.php?s=/theme/add.html『安装新主题』页，页面红字确认同名主题会合并；图09 蚁剑编辑 /www/wwwroot/opensns.com/Theme/index.php（mkdir/chdir/ini_set open_basedir 绕过+eval），证明主题 zip 解压后 PHP 落在 /Theme/ 并可执行；原文自述『模板处上传zip文件，直接将木马解压到 /Theme/ 目录』『弱口令进入后通过文件上传植入木马』，与卡片一致。图03 fofa OpenSNS V5；图04-07 phpinfo FPM/FastCGI、/www/server/php/56/etc、open_basedir=/www/wwwroot/opensns.com/:/tmp/:/proc/、disable_functions 列表；图13 php-fpm listen=/tmp/php-cgi-56.sock、mode 0666；图15/16 蚁剑 Fastcgi/PHP-FPM unix socket 上传 .antproxy.php 成功；图17/18 fsockopen unix socket 与 flag；图19/20 .antproxy.php 与终端 whoami=www。卡片作为主题上传单点卡与原文一致，后续 FPM 绕过 disable_functions 部分 worker 已按同场景跳过并关联既有卡，合理。原文未给 OpenSNS 版本，未设 affected_versions 正确。dedup：同一后台主题模块的下载方向（packageDownload）及其他 CMS zip 上传卡均为不同应用/不同端点，非重复。未验证点：原文未展示上传请求包与解压响应，落盘/合并细节依据页面提示与结果图推断。
url: /docs/web/generic/file-upload/web-generic-file-upload-opensns-admin-theme-zip-upload-webshell/
draft: false
kb_aliases:
- OpenSNS 后台主题上传
- OpenSNS theme add.zip 解压
- OpenSNS 后台 getshell
- /admin.php?s=/theme/add.html
- 主题压缩包上传木马
---

## 一句话结论

OpenSNS 后台「主题管理 → 安装新主题」允许上传主题压缩包，后端把 zip 原样解压到站点 `/Theme/` 目录（同名主题会合并），且不校验包内文件类型；攻击者以弱口令或已窃取的后台会话上传含 PHP 木马的 zip，解压后访问 `/Theme/<木马>.php` 或直接连接该文件即可执行任意代码——原文即通过后台弱口令登录后上传主题包，用蚁剑连接 `/www/wwwroot/<site>/Theme/index.php` 获得 webshell。

## 原理

- 主题安装是 OpenSNS 后台的常规功能：管理员在 `/admin.php?s=/theme/add.html` 选择主题压缩包（zip）上传，后端按主题结构把压缩包解压到站点主题目录 `OS_THEME_PATH`（`/Theme/`）；页面提示「上传主题版前请确保系统中不存在同名主题文件名，如果存在，会合并两个主题」，说明解压目标就是 `/Theme/` 且按同名合并。
- 后端只假设压缩包是主题资源，未对包内扩展名做白名单/过滤（至少原文环境如此）：zip 里放入 `.php` 文件，解压后即在 Web 可访问的 `/Theme/` 下形成可执行脚本。Web 服务器对该目录的 `.php` 正常解析，URL 直接访问即执行。
- 前置是后台管理员权限：原文通过后台弱口令进入。后台会话即可调用主题上传；拿到 webshell 后攻击者以 Web 池用户身份继续（在本篇后续用 PHP-FPM unix socket 绕过 disable_functions）。
- 该功能与后台「主题打包下载」是同一主题管理模块的两个方向：下载方向存在 `theme` 参数路径穿越（见关联卡），上传方向缺少包内文件类型校验。

## 触发条件

- 目标为 OpenSNS（原文未给出具体版本号）。
- 攻击者已获得后台管理员会话（原文为后台弱口令，未提及绕过）。
- 主题安装功能可用，`/Theme/` 目录对 Web 进程可写且该目录下 PHP 可被执行（默认部署即满足）。
- 后端对上传 zip 内的 PHP 文件不做拦截/重命名（原文环境实测可落地 PHP 并执行）。

## 利用步骤

1. 登录后台：访问 `/admin.php`，用弱口令/已获凭据进入。
2. 打开主题管理：`/admin.php?s=/theme/add.html`（「安装新主题」页面，选择主题压缩包上传）。
3. 制作主题 zip：按普通主题包结构打包，同时在包内放入 PHP 木马文件（如 `index.php` 或独立 `shell.php`，内容为一句话/管理端载荷）。
4. 上传并提交安装；后端把 zip 解压到 `/Theme/`，木马落盘为 `/Theme/<文件名>.php`（原文为 `/www/wwwroot/<site>/Theme/index.php`）。
5. 用蚁剑等客户端连接 `http://<host>/Theme/<文件名>.php`，或直接浏览器访问验证代码执行；随后可按需用 `mkdir/chdir+ini_set` 等技巧继续绕过 open_basedir。
6. 授权测试后删除上传的主题与木马文件，恢复后台口令。

## PoC

```text
# 主题包结构示意（zip）
theme.zip
├── theme.xml            # 主题描述（按 OpenSNS 主题格式）
├── ...                  # 主题资源
└── shell.php            # 额外放入的 PHP 木马（原文落点为 /Theme/index.php）
```

```text
# 操作路径
后台登录：POST /admin.php
安装新主题：GET/POST /admin.php?s=/theme/add.html（multipart 上传 theme.zip）
落盘：/Theme/shell.php（及主题文件）
访问：http://<host>/Theme/shell.php
```

```text
# 原文后续连接方式（蚁剑）
URL: http://<host>/Theme/index.php
POST 参数: cmd=...
```

## 变体与关联

- 同一后台主题模块的下载方向路径穿越见 [[web-php-opensns-theme-packagedownload-path-traversal-arbitrary-file-download]]（`theme=../index.php` 打包任意文件下载）。
- OpenSNS 前台未授权 RCE 见 [[web-php-rce-opensns-sharebox-query-varcov-arbitrary-model-method-assert]]（shareBox query → Schedule runSchedule → assert）；本卡是后台功能滥用，不依赖该前台漏洞。
- 后台 zip 解压 getshell 的同类模式见 [[web-php-rce-hybbs-admin-template-plugin-zip-upload-unzip-webshell]]、[[web-php-rce-cmseasy-update-admin-downfile-unzip-webshell]]（不同 CMS，思路相同：后台模板/插件包解压缺少类型校验）。

## 检测与防御

- 防御：主题上传包做文件类型白名单与内容校验，解压时剔除/拒绝 `.php` 等可执行扩展名；解压目录禁止 PHP 执行（Nginx/Apache 对 `/Theme/` 目录关闭脚本解析）。
- 防御：后台强口令与登录限制（验证码、IP 白名单、失败锁定），避免弱口令进入后台；后台启用二次验证。
- 检测：后台访问 `/admin.php?s=/theme/add.html` 与主题上传行为；`/Theme/` 目录新增 PHP 文件（尤其 `index.php` 之外的异常文件）；Web 访问 `/Theme/*.php`；上传 zip 内容含 `<?php`。
- 响应：删除恶意主题与 webshell，审查后台日志与其他主题/上传功能，轮换管理员口令。
