---
id: web-php-rce-webshell-extension-csproj-rename-include-evasion
title: 防护程序按 .php 查杀 PHP 工具的绕过：被杀的 UDF 提权 PHP 工具改 .csproj 后缀上传不杀，再 PHP include 该文件照常执行
type: scenario
domain: web
path: web/php/rce
technique: php-webshell-csproj-extension-rename-include-evasion
tags:
- php
- webshell
- evasion
- av-bypass
- extension
- include
- csproj
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1322
  verified_at: '2026-12-16T14:12:10+08:00'
  notes: 已对照原文核对：原文仅一句「把被杀的 php 后缀修改为 csproj 上传不杀…再通过 PHP 包含这个文件」；卡片已如实标注无 PoC、仅一句描述、疑似特定防护程序按扩展名漏检，原理与边界陈述与原意一致。原文无受影响版本、无 CVE，未设 affected_versions；无 sources 字段，路径 web/php/rce 与 domain=web 匹配；标题/别名/正文/notes 无比赛名。未验证点：未实机复现，include 写法原文未给出。
url: /docs/web/php/rce/web-php-rce-webshell-extension-csproj-rename-include-evasion/
draft: false
kb_aliases:
- 改 .csproj 后缀绕过 PHP 查杀
- 非 .php 扩展工具 include 执行
- UDF PHP 工具免杀上传
- 改后缀躲防护程序
- csproj 后缀 webshell
---

## 一句话结论

当安全防护程序会查杀上传到 web 目录的 UDF 提权 PHP 工具（市面上的 UDF PHP 工具都被杀）时，把被杀 php 文件的后缀改成 `.csproj` 再上传就不再被杀（作者试过其他后缀都不行），随后用 PHP include 包含该文件即可照常执行其 PHP 代码——include 按内容解析 PHP，与扩展名无关。文中靠此运行起 UDF 工具，进而走通 MySQL UDF 提权。

## 原理

- PHP 的 include/require 把文件内容当 PHP 代码解析执行，不要求 `.php` 扩展名；而 Webshell/上传静态查杀通常按脚本扩展名（.php 等）对上传文件做内容检测或删除。
- 把文件后缀改成非脚本扩展（本例 `.csproj`）后，该保护程序不再处理这个文件；而 PHP include 时它依旧作为 PHP 代码执行，从而“工具照常跑起来”。
- 文章场景：经 aspshell 翻目录，在网站二级目录数据库配置文件中找到 MySQL root 密码后，上传 “UDF 提权 php 马”；市面上的 UDF PHP 工具都被某安全防护程序杀掉。作者发现把杀掉的 php 后缀改成 csproj 上传就不杀，然后 PHP include 该文件，UDF 工具成功运行（随后界面可正常使用）。
- **边界与不确定性**：该现象更像某特定防护程序对 `.csproj` 后缀漏检的 bug（原文作者亦称“也不知道算不算是个某防护程序的 bug”）；原文仅一句描述，未给 include 写法与文件名，也无该步骤的直接截图，原因未深究；其他防护程序未必有同样的豁免后缀。

## 触发条件

- Web 目录已可写入文件（已有 webshell / 任意文件上传），且 PHP 可 include 该目录文件。
- 某安全防护程序对 `.php` 等脚本扩展上传文件做查杀，却对 `.csproj` 之类非脚本后缀漏检。
- 需要运行会被该防护查杀的 PHP 工具（本例：UDF 提权 PHP 工具）。

## 利用步骤

1. 准备被防护程序查杀的 UDF 提权 PHP 工具。
2. 把文件后缀从 `.php` 改成 `.csproj` 上传到 web 目录，确认不再被杀。
3. 用入口 PHP 文件 include 该 `.csproj` 文件（例如已有 webshell 的 include/文件包含功能，或单独写 `include 'xxx.csproj';`），执行工具代码。
4. 继续常规 UDF 提权流程（导入 dll、建函数执行命令等）。

## PoC

无 PoC（原文未给出 include 语句与文件名）。

## 变体与关联

- [[web-php-rce-spl-autoload-direct-include-inc-webshell]]：另一种“载荷藏非 .php 扩展”思路——spl_autoload 直接调用 include .inc 文件。
- 所属攻击链的 UDF 复用步骤见 [[pentest-privilege-escalation-mysql-udf-reuse-existing-shell-func]]。

## 检测与防御

- **检测**：web 目录出现非脚本扩展（.csproj 等开发者/工程扩展）的可疑文件；include/文件包含的参数指向非 .php 文件。
- **防御**：防护程序按文件内容而非扩展名查杀；上传白名单只允许必要扩展；对 include 路径做白名单；web 目录禁止写入非 web 文件类型；开启 open_basedir。
