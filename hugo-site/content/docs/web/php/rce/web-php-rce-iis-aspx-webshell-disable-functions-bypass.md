---
id: web-php-rce-iis-aspx-webshell-disable-functions-bypass
title: Windows IIS 同站点启用 ASP.NET：写入 .aspx webshell 绕过 PHP disable_functions
type: scenario
domain: web
path: web/php/rce
technique: iis-aspx-webshell-disable-functions-bypass
tags:
- php
- disable-functions
- iis
- aspx
- aspnet
- webshell
- windows
- bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V944
  verified_at: '2026-11-18T02:58:32+08:00'
  notes: 已对照 content.md 与 18 张图全读核对：图11 disable_functions=exec,system,passthru,popen,pclose,shell_exec,proc_open...；图12 冰蝎 ASPX 马在 D:\web1\...\Upload\head\2020-11-11 执行 whoami 得 iis apppool\... 并列目录，与卡内 PoC 路径与身份一致；图02/04/06/08/09/10（TP3.2.3、IIS7.5、phpMyAdmin、secure_file_priv=NULL、general_log、robots.php 落盘）作为前置链与卡内描述一致；图15-18（CS 上线、烂土豆 SYSTEM、RDP 注册表）与卡内后续步骤一致。IIS 同站点 ASP.NET 解析 .aspx 的前提在原文由图12 实际执行证实。dedup_review 理由成立：与 COM WScript 卡（PHP 内 COM 执行）、SMB 共享写 IIS 站点卡（SMB 入口）、WebDAV PUT 卡均非同链；top 候选 COM 卡 trigram 0.256 但机制/前置条件不同。原文环境版本（Win2008R2/IIS7.5/PHP5.6.40）仅为目标背景，未设 versions。未复跑 PoC。
url: /docs/web/php/rce/web-php-rce-iis-aspx-webshell-disable-functions-bypass/
draft: false
kb_aliases:
- PHP 禁用函数 ASPX 绕过
- IIS 双语言 webshell
- aspx 马绕 disable_functions
- 冰蝎 aspx 马
- Windows PHP 命令执行受限绕过
- 跨语言 webshell
---

## 一句话结论

Windows IIS 站点同时启用 PHP 与 ASP.NET 时，即使 PHP 的 `disable_functions` 已禁用 `exec`/`system`/`shell_exec` 等命令函数，只要能把一个 `.aspx` webshell 写进 Web 目录，IIS 就会把 `.aspx` 请求交给 ASP.NET 处理，命令以 IIS 应用池身份执行，PHP 的禁用列表完全不适用。

## 原理

- `disable_functions` 是 PHP 引擎的限制：它只作用于由 PHP 解释器执行的 `.php` 脚本，拦截的是 PHP 代码里对这些函数的调用。
- `.aspx` 由 ASP.NET 处理程序（ISAPI/CGI 模块）解析，根本不经过 PHP 解释器；IIS 允许在同一站点按扩展名挂不同处理程序，因此 PHP 限制对 `.aspx` 文件无效。
- 一旦攻击者已有 PHP 侧的任意文件写入/上传能力（PHP webshell 的文件管理、上传点、数据库写文件等），就可以把 ASPX webshell 放进可访问目录；访问它时以 `iis apppool\<应用池名>` 身份执行命令。
- 这使“PHP 禁用了命令函数”不再等于“主机不能执行命令”，只是把攻击面从 PHP 引擎换到了同站点的 ASP.NET 处理程序。
- 该身份通常是低权限应用池账号，但足以做系统侦察、读取 Web 目录、上传 C2/提权工具，并配合 Potato 类工具继续提权到 SYSTEM。

## 触发条件

- 目标为 Windows + IIS，站点同时启用 PHP 与 ASP.NET（.NET Framework 已安装、ASPX 处理程序存在）。
- Web 根目录或可访问子目录可写，或存在任意文件上传/写入能力。
- 上传/写入链路不拦截 `.aspx`（扩展名黑名单不全、Content-Type 校验可绕、文件管理功能直接写盘等）。
- AppPool 账号至少能执行系统程序/读取文件；若被 AppLocker 等限制，则只能做文件读取。

## 利用步骤

1. 通过 PHP webshell 执行 `phpinfo()`，确认 `disable_functions` 列表（常见为 `exec,system,passthru,popen,pclose,shell_exec,proc_open` 等）。
2. 通过 PHP webshell 的文件管理/上传功能，把一个 ASPX webshell（如冰蝎/蚁剑的 ASPX 马）写入 Web 根目录或可访问的上传目录。
3. 访问该 `.aspx` 文件，执行 `whoami`/`dir` 验证；正常应返回 `iis apppool\<name>` 与目录列表。
4. 以该命令通道上传 Cobalt Strike 等载荷、做主机侦察（`tasklist`），再用 Potato 类本地提权到 SYSTEM，开辟 RDP/隐藏账号等后续通道。

## PoC

```text
# 1) PHP 侧先确认禁用函数
phpinfo();  // disable_functions: exec,system,passthru,popen,pclose,shell_exec,proc_open,...

# 2) 通过已有 PHP webshell 的文件管理写入 ASPX 马（路径按目标）
D:\web1\<site>\upload\head\2020-11-11\shell.aspx

# 3) 访问 .aspx 马执行命令
whoami   ->  iis apppool\<apppool>
dir      ->  可列目录/读文件
```

ASPX 马本体使用现成工具生成的 webshell 即可，卡内不展开完整代码。

## 变体与关联

- 同类跨语言：写入 `.ashx`/`.asmx`/`.asp`，或在同一主机其它处理程序（JSP/Tomcat、CGI）上放对应脚本；原理都是“目标扩展名由另一个运行时解析”。
- 其它 Windows 下的 PHP `disable_functions` 绕过：COM 组件（WScript.shell/Shell.Application）、宝塔面板删除禁用函数、FFI、LD_PRELOAD（Linux）等，各有独立卡片。
- 关联：phpMyAdmin general_log 写 webshell 卡（本卡的常见文件写入前置）、冰蝎/蚁剑 webshell 流量与免杀卡、Windows Potato 提权卡。
- 边界：IIS 未安装 ASP.NET、ASPX 处理程序被移除、上传目录被配置为禁止脚本执行（请求过滤/处理程序限制）、Web 目录不可写时无效。

## 检测与防御

- 上传白名单只允许业务真正需要的扩展名，显式禁止 `.aspx`/`.ashx`/`.asp`/`.php` 等脚本；上传目录在 IIS 中取消脚本处理程序或设为静态内容，禁止执行。
- 站点不需要 ASP.NET 时，不安装该功能或移除 ASPX 处理程序映射，避免为 PHP 限制留下旁路。
- 监控 Web 根目录新增 `.aspx`/`.ashx` 文件、`w3wp.exe` 拉起 `cmd.exe`/`powershell.exe`、PHP 进程写入脚本文件等行为。
- 以低权限应用池运行 IIS 站点，启用 AppLocker/EDR 限制子进程创建；不要依赖 `disable_functions` 作为主机命令执行的唯一防线。
