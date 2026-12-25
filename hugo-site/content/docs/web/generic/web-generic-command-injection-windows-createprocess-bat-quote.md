---
id: web-generic-command-injection-windows-createprocess-bat-quote
title: Windows CreateProcess 命令注入成因：.bat/.cmd 目标自动经 cmd.exe /c 与 \" 引号转义缺陷
type: scenario
domain: web
path: web/generic
technique: windows-createprocess-bat-cmd-auto-shell-quote-escape-injection
tags:
- web
- command-injection
- windows
- createprocess
- bat
- cmd
- quote-escape
- java
- php
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1256
  verified_at: '2026-12-14T15:15:27+08:00'
  notes: 已对照原文核对：原文无图片。卡内 Windows CreateProcess 语义与原文一致——.bat/.cmd 作首参数时自动经 cmd.exe /c 解释后续参数，String[]{whoami,&,whoami} 不执行第二条、{sth.bat,&,whoami,&,whoami} 执行两次 whoami；Windows 命令行对 " 处理有误，system('dir "\"&whoami"') 在 Linux 报错、Windows 执行 dir 与 whoami 两条命令（原文示例逐字一致）。原文为成因分析未标注组件版本，affected_versions 留空正确。dedup：top 非自身候选为 Windows 命令混淆（for /f、DOSfuscation）卡（related，0.8853，机制不同）与 Tomcat CVE-2019-0232 CGIServlet 卡（0.8706，产品特定 CVE 实例，仅原理段顺带提及同一语义），本卡为跨 API 通用成因卡并覆盖引号转义缺陷，差异成立；dup-scan.json 无涉及本卡 pair。卡内无 sources 字段、路径 web/generic 合法、domain 与 path 首段一致、无 CTF/比赛名称。未验证点：未在 Windows 实机复现。
url: /docs/web/generic/web-generic-command-injection-windows-createprocess-bat-quote/
draft: false
kb_aliases:
- Windows 命令注入成因
- CreateProcess 执行 bat 自动 cmd.exe /c
- 数组传参命令注入
- Windows 引号转义绕过
- dir \"&whoami
- Runtime.exec bat 注入
---

## 一句话结论

Windows 下即使应用用数组/argv 形式（不经过 shell）调用 `CreateProcess`，只要被执行的目标是 `.bat`/`.cmd`，`CreateProcess` 会自动经 `cmd.exe /c` 解释后续参数，`&` 等元字符照样可注入；此外 Windows 命令行解析对 `\"` 的处理有缺陷，简单的引号转义仍可被 `dir "\"&whoami"` 一类输入绕过，同一 payload 在 Linux 只报错、在 Windows 会执行两条命令。

## 原理

- **`.bat/.cmd` 触发自动 shell**：按 Windows 文档，`CreateProcess` 的 `lpApplicationName`/`lpCommandLine` 首参数为批处理或 cmd 文件时会调用 `cmd.exe` 执行。于是即使 API 本身把参数数组原样传给 `execve`/`CreateProcess`（不经 shell），只要第一个参数是 `.bat`/`.cmd`，后续参数就被 `cmd.exe /c` 当作命令行解释。示例：`String[] cmd={"whoami","&","whoami"}` 不会执行第二条（`&` 只是 whoami 的参数）；而 `String[] cmd={"sth.bat","&","whoami","&","whoami"}` 会执行两次 `whoami`。
- **引号转义缺陷**：Windows 在解析命令行参数时把 `"..."` 中的内容整体作为下一个参数，直到命令行结束或遇到下一个 `"`，但对 `\"` 的处理有误（参见 MSDN 经典文章 "Everyone quotes command line arguments the wrong way"）。因此应用若只把 `"` 简单替换为 `\"` 再拼接命令行，攻击者仍可提前闭合/拼接出新的命令分隔。示例：`<?php system('dir "\"&whoami"');` 在 Linux 下报错，在 Windows 下执行 `dir` 与 `whoami` 两条命令。
- **与 Linux 的差异**：Linux 侧 `popen`/`sh -c` 的注入面来自 shell 本身；Windows 没有 `sh -c`，注入面来自 `CreateProcess` 对批处理目标的隐式 `cmd.exe /c` 与命令行引号规则。两者成因不同，payload 不能直接互用。

## 触发条件

- 目标为 Windows。
- 应用以数组/argv 形式执行外部程序（Java `Runtime.exec`/`ProcessBuilder`、PHP 7.4+ `proc_open` 数组、Python `subprocess` 列表等），且被执行的文件可由攻击者影响为 `.bat`/`.cmd`（如可上传、可写入、路径可控）。
- 或应用对参数做简单 `\"` 转义后拼接命令行，用户输入可进入参数串。
- 执行账号具备调用 `cmd.exe` 的权限（普通用户默认可以）。

## 利用步骤

1. 确认 Windows 目标与执行 API 形态：数组传参不代表安全，检查第一个参数是否可能为 `.bat`/`.cmd`。
2. 若能上传/写入批处理文件并控制执行目标，构造 `sth.bat` 作为首参数，后续参数放 `& whoami &` 等命令；数组形式提交即可。
3. 若应用做 `\"` 转义，构造 `dir "\"&whoami"` 一类输入，利用引号解析缺陷闭合参数并注入 `&` 命令。
4. 观察命令回显/副作用确认执行（如两次 whoami 输出、创建文件）。

## PoC

```java
// 首参数为普通程序：& 只是参数，不执行第二条
String[] a = {"whoami", "&", "whoami"};
Runtime.getRuntime().exec(a);

// 首参数为批处理：CreateProcess 自动经 cmd.exe /c，& 后的 whoami 被执行
String[] b = {"sth.bat", "&", "whoami", "&", "whoami"};
Runtime.getRuntime().exec(b);
```

```php
// Windows 下引号转义缺陷：dir 与 whoami 都会执行；Linux 下报错
system('dir "\"&whoami"');
```

## 变体与关联

- 首参数换成 `cmd.exe`（如 `cmd.exe /c ...`）是显式版本；本卡的隐蔽点在于目标只是 `.bat/.cmd`，调用方以为自己没经过 shell。
- 可上传 `.bat/.cmd` 的功能（计划任务、插件、更新包）都可能成为落点；结合路径可控/覆盖写。
- Linux 侧对应机制是 `popen`/`sh -c` 的 shell 元字符，见 [[web-generic-command-injection-api-shell-semantics]]；Java 单字符串分词见 [[web-java-rce-runtime-exec-string-tokenizer-bash-revshell]]。
- 引号缺陷同样影响服务端拼接 `cmd.exe /c` 命令行的场景，防御应按微软推荐规则完整引用参数而非替换单个字符。

## 检测与防御

- 代码侧：不要执行用户可控的 `.bat/.cmd`；必须执行时按 Windows 参数引用规则（MSDN "Everyone quotes command line arguments the wrong way"）完整转义，或改用不经命令行的 API；对参数做白名单。
- 检测：进程树出现 Web/服务进程 → `cmd.exe /c` → 批处理/系统命令；命令行中出现 `&`、`|`、`\"` 等可疑拼接。
- 防御：上传目录禁止执行/禁止批处理落地；最小权限运行；监控 `cmd.exe` 子进程与 `.bat/.cmd` 创建事件。
