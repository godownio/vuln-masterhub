---
id: web-php-windows-filename-wildcard-shortname-guess-read
title: Windows PHP 文件函数文件名猜测：通配符 <<（file_get_contents("abcdef<<")）与 8.3 短文件名 ~1/~2 匹配部分已知的备份/临时文件名
type: scenario
domain: web
path: web/php
technique: windows-php-file-api-wildcard-shortname-guess
tags:
- php
- windows
- wildcard
- short-filename
- filename-guess
- file-read
- code-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:49:19+08:00'
  notes: 已对照原文核对；原文称 Windows 下 PHP 文件操作可用 << 通配符（单 < 不稳）与 ~1/~2 短文件名（>6 位取前 6 字符+~N），图 05 为 file_get_contents("abcdef<<") 示例，卡片未夸大；dedup 与 Windows 通配符覆盖写卡的差异（读侧 vs move_uploaded_file 写侧）成立；非组件类无版本字段。
url: /docs/web/php/web-php-windows-filename-wildcard-shortname-guess-read/
draft: false
kb_aliases:
- Windows PHP 通配符读文件
- file_get_contents << 通配符
- Windows 8.3 短文件名 PHP
- 备份文件名猜测
- ~1 短文件名
- Windows 文件名匹配特性
---

## 一句话结论

在 Windows + PHP 下，文件函数（`file_get_contents`、`file_exists` 等）走的是 Windows 文件 API，支持 DOS 通配符与 8.3 短文件名：只知前缀的备份/临时文件（如 `abcdefghijk.txt`）可直接用 `file_get_contents("abcdef<<")` 读出内容（单 `<` 有时不稳，用 `<<`），也可用短文件名 `abcdef~1.txt`（同名冲突时 `~2`…）指代长文件名——可用于备份/临时文件名「可猜测」类逻辑漏洞的利用。

## 原理

- **Windows 文件 API 通配语义**：Windows 文件操作对文件名里的 `<`（匹配 0 个或多个字符）、`>`（匹配 1 个字符）、`"`（匹配点号）按 DOS 风格通配处理（同上传覆盖卡实测的语义）。PHP 在 Windows 上的文件函数（`file_get_contents`/`file_exists`/`fopen` 等）经这些 API 打开文件，因此带通配符的字符串可以匹配到实际存在的文件。
- **原文实测**：`echo file_get_contents("abcdef<<");` 读到了前缀为 `abcdef` 的文件内容（如 `abcdefghijk.txt`）；作者称单个 `<` 也可以但测试时表现不稳，故演示用两个 `<`。其来源是 PHPCMS v9「备份文件名可猜测」一类逻辑漏洞：备份导出用当前时间生成文件名（可推算但不确定时），通配符可省去逐字符猜。
- **8.3 短文件名**：Windows 为长文件名生成 8.3 别名：取主文件名前 6 个字符 + `~` + 序号（同一前缀冲突时 1、2…递增）+ 扩展名。`abcdefghijk.txt` 的短名为 `abcdef~1.txt`；若同前缀还有 `abcdefhhhh.txt`，则分别为 `abcdef~1.txt`、`abcdef~2.txt`。文件函数可直接用短名访问。
- **适用面**：审计时凡是「文件名部分可控/部分可知」的文件读取、下载、存在性判断（备份、导出、缓存、临时文件路径）都可在 Windows 上尝试 `<`/`<<`/`~1` 形态。

## 触发条件

- 目标为 Windows + PHP 环境。
- 应用存在以文件名（或其部分/前缀）为参数的文件操作 sink（读文件、判断存在、包含、删除等），且攻击者只能控制/推知文件名的一部分。
- 需匹配的目标文件确实存在且大小写、路径前缀一致。

## 利用步骤

1. 审计/探测：确认 Windows + PHP，找到把用户参数拼进文件名后调用 `file_get_contents`/`file_exists`/`include` 等的点（如备份下载、导出文件读取）。
2. 已知完整文件名 → 直接读；只知道前缀（如按日期/时间的备份名）→ 用通配：`file_get_contents("abcdef<<")`（必要时多试 1 个/2 个 `<`）。
3. 若无通配符路径，可用 8.3 短文件名：`abcdef~1.txt`（同前缀冲突试 `~2`、`~3`）。
4. 读出内容或通过存在性差异确认文件名后，再按业务继续（下载备份、包含等）。

## PoC

```php
<?php
// 原文实测：前缀为 abcdef 的文件（abcdefghijk.txt）被通配符匹配并读出内容
echo file_get_contents("abcdef<<");

// 8.3 短文件名（同一前缀多个文件时序号递增）
// abcdefghijk.txt  -> abcdef~1.txt
// abcdefhhhh.txt   -> abcdef~2.txt
echo file_get_contents("abcdef~1.txt");
```

## 变体与关联

- 关联：[[web-generic-file-upload-windows-wildcard-filename-overwrite-php]]（同一 Windows/PHP 文件 API 通配语义的写侧用法：`<` 0+ 字符、`>` 1 字符、`"` 点号，用于上传文件名覆盖写入 Getshell）；[[pentest-recon-iis-short-filename-enum]]（HTTP 层 IIS 短文件名 404/400 差异枚举）。
- 变体：通配符符号可组合（`<<`、`>`、`"`）；短文件名也常用于路径长度/空格绕过的场景。
- 边界：Linux 上 `<`、`~1` 是普通文件名字符，不成立；若 PHP/Windows 版本限制或目标做了 `realpath`/白名单校验，可能失效，需实测。

## 检测与防御

- 防御：文件路径参数做白名单/固定映射，不接受用户控制的文件名字符；用 `basename()` + 仅允许 `[A-Za-z0-9._-]`；不要在 Windows 上用部分可控路径直接做文件操作。
- 检测：请求参数或文件名中出现 `<`、`>`、`~1`、`~2` 等字符（Windows 通配与短名特征）；审计日志关联「异常文件名 + 读取成功」。
- 排查：查看代码中对 `file_get_contents`/`file_exists`/`fopen`/`include` 等调用是否存在用户可控文件名片段。
