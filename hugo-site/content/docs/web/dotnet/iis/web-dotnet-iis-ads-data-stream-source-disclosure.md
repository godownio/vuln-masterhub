---
id: web-dotnet-iis-ads-data-stream-source-disclosure
title: IIS + NTFS ADS `::$DATA` 源码泄露（CVE-1999-0278）：追加数据流后缀绕过扩展名判断读取 ASP/PHP 源代码
type: scenario
domain: web
path: web/dotnet/iis
technique: iis-ntfs-ads-data-stream-source-disclosure
tags:
- iis
- ntfs
- ads
- source-disclosure
- cve-1999-0278
- windows
cve:
- CVE-1999-0278
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: IIS 3.0/4.0（原文标注）
verification:
  verified_by: verifier-V893
  verified_at: '2026-11-17T06:40:48+08:00'
  notes: 已对照 content.md 与14张图核对：图04 /data/ 目录遍历拿到 php 清单，图05 Notice 报错泄露 D:\Program Files (x86) 绝对路径，图06-07 对 login.php 追加 ::$DATA 返回完整 PHP 源码（含 dandain12345 硬编码分支），与原文 CVE-1999-0278、'影响IIS 3/4版本'、global.asa::$DATA 说明一致；affected_versions 'IIS 3.0/4.0（原文标注）' 与原文标注相符。与既有 ::$DATA 上传/写入方向卡（windows-ntfs-data-stream-extension-bypass、mcms jspx-ads、ssti writefilecontent-ads）sink 不同（本卡为 IIS 扩展名判断返回源码的读取方向），dedup 无同链。未验证点：未在真实 IIS 3/4 复现；原文目标环境为厂商设备，具体 IIS 版本未直接探测（按原文标注记录）。
url: /docs/web/dotnet/iis/web-dotnet-iis-ads-data-stream-source-disclosure/
draft: false
kb_aliases:
- ::$DATA 源码泄露
- CVE-1999-0278
- IIS 源代码泄露
- NTFS 数据流读取源码
- global.asa::$DATA
---

## 一句话结论

在 NTFS 分区上由 IIS 承载的 ASP/PHP 文件后追加 `::$DATA`（如 `/data/login.php::$DATA`）请求时，IIS 按扩展名判断不认为它是可执行脚本而直接返回文件内容，NTFS 又把 `::$DATA` 解释为文件的默认数据流，于是攻击者不经过任何认证即可读取服务器端脚本源码（CVE-1999-0278，原文标注影响 IIS 3/4）。

## 原理

- **IIS 的扩展名判断**：IIS 处理请求时先看文件扩展名是否在可执行扩展名列表（.asp 等）中：命中则执行脚本并返回结果，未命中则当作静态文件返回内容。
- **NTFS 备用数据流**：NTFS 支持在文件上附加多个数据流，`文件名::$DATA` 指向文件的默认（未命名）数据流，即文件本体内容。
- **两者叠加**：请求 `login.php::$DATA` 时，IIS 看到的“扩展名”不再以可执行类型结尾（多了 `::$DATA` 后缀），判定为静态内容；文件系统按 ADS 语义打开 `login.php` 的默认数据流，返回的正是原始脚本源码而非执行结果。
- **危害**：源码泄露直接暴露数据库连接串、认证逻辑（本案就是由此发现登录硬编码万能口令）、上传点与隐藏接口，是从信息泄露升级到 Getshell 的常见跳板；对攻击者而言该请求无需登录、无日志特征差异，容易漏检。

## 触发条件

- Web 服务器为存在该缺陷的 IIS 版本（原文标注 IIS 3/4；类似 ADS 返回行为在旧版 IIS/Windows 组合上偶见），站点位于 NTFS 分区。
- 目标脚本文件真实存在且路径已知/可枚举（本例通过 `/data/` 目录遍历获得文件清单）。
- 请求中的 `::$DATA` 未被前置代理/WAF 拦截或规范化。

## 利用步骤

1. 访问目标目录（如 `http://host/data`）确认目录遍历，拿到 `.php/.asp` 文件清单，并从 Notice 报错或路径泄露判断 Windows/IIS 环境。
2. 对目标脚本追加 `::$DATA` 请求：`http://host/data/login.php::$DATA`。
3. 页面直接返回 `<?php ... ?>` 源码（本例即登录逻辑）；必要时 URL 编码为 `%3A%3A%24DATA` 绕过简单过滤。
4. 审计源码找硬编码口令、SQL 拼接、上传点等，再实施后续利用（本案用源码里的万能口令登录后台并上传 webshell）。

## PoC

```http
GET /data/login.php::$DATA HTTP/1.1
Host: target
```

```text
HTTP/1.1 200 OK
Content-Type: text/html

<?php
include('../common/connDb.php');
$userName=$_POST['userName']; ...
if($password == "dandain12345") { ... }
```

```text
URL 编码变体：GET /data/login.php%3A%3A%24DATA
```

## 变体与关联

- 变体：`global.asa::$DATA`（原文引用的 CVE-1999-0278 典型验证请求）、`.asp`/`.asa`/`.config` 等任意服务器端脚本后缀；大小写与 URL 编码变体（`::%24DATA`）视 IIS 版本尝试。
- 关联：[[web-generic-file-upload-windows-ntfs-data-stream-extension-bypass]]（`::$DATA` 在文件上传黑名单绕过中的用法）、[[web-java-component-mcms-fileaction-upload-blacklist-jspx-ads]]（ADS 写 shell 的同根机制）。
- 关联：[[web-generic-auth-php-login-hardcoded-master-password-branch]]（本案读取源码后发现的下游逻辑缺陷）。
- 边界：新版 IIS 已修复该行为；`::$DATA` 出现在 URL 中可能被 WAF/URL 规范化拦截；源码目录不在 Web 根或脚本被前置处理器接管时不可读。

## 检测与防御

- **修复/加固**：升级 IIS 至已修复版本；无法升级时在 URL 规范化层拒绝含 `::$DATA`/`%3A%3A` 的请求；目录遍历同时修复（目录浏览、静态文件列表）。
- **检测**：Web 日志中出现 `::$DATA`、`%3A%3A%24DATA`、`global.asa` 等特征；同一客户端先枚举目录再对脚本文件发起带 `::` 的请求。
- **纵深**：源码中不出现明文凭据/万能口令；数据库连接与上传逻辑不依赖“源码不可见”；对源码目录做访问控制与泄露监控。
