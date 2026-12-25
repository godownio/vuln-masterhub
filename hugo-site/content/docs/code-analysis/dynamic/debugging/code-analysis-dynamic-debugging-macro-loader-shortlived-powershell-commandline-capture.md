---
id: code-analysis-dynamic-debugging-macro-loader-shortlived-powershell-commandline-capture
title: 宏下载器三阶段动态分析：VBA 断点单步 + Process Hacker 抓短命 powershell.exe 命令行还原隐藏脚本 + ISE 执行解密函数 dump .NET 源码
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: macro-loader-shortlived-process-commandline-capture-decrypt-dump
tags:
- windows
- office-macro
- vba
- powershell
- dotnet
- dynamic-analysis
- process-hacker
- debugging
- reverse-engineering
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V905
  verified_at: '2026-11-17T13:35:04+08:00'
  notes: 已对照原文与17图核对：Document_Open断点+F8单步、视图→本地窗口观察Lethbridge/Humoursome(3692字节,图08)、Shift+F8步过Win32_Process.Create并用Process Hacker抓住powershell.exe(图09)、属性General页Command line读取隐藏脚本(图10)、删首行与末尾两行改为输出$z24c5732在ISE执行(图11)、保存1.ps1运行得到C#源码(图12)、VS2019分析(图13-16)，步骤与卡一致。dedup：候选均为DOCM/VBE/RTF宏静态取证或投递类，本卡为短命子进程命令行捕获+ISE解密dump动态方法，非同一链。未验证点：方法未逐步复现；图10命令行显示字段可能因宽度截断，需用属性页放大镜查看完整值，但原文完整脚本(3692字节)与该命令行来源一致；frontmatter无sources/source_url；本文非组件漏洞不涉版本。
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-macro-loader-shortlived-powershell-commandline-capture/
draft: false
kb_aliases:
- 宏样本动态调试
- Process Hacker 抓命令行
- 短命子进程命令行捕获
- PowerShell ISE 解密 dump
- Office 宏三阶段分析
---

## 一句话结论

分析“Office 宏 → 隐藏 PowerShell → 内嵌 .NET”三阶段样本时，不必硬啃被 goto 打乱的 VBA：在宏编辑器对 `Document_Open` 下断点单步走完字符串解密，再在 `Win32_Process.Create` 处以 Shift+F8 跨过并用 Process Hacker 抓住一闪而过的 `powershell.exe`，从其属性页 Command line 取到完整隐藏脚本；最后把脚本首行的启动参数与末尾的 `Add-Type`/入口调用删掉、改为输出解密变量，在 PowerShell ISE 中执行即可 dump 出被编译的 .NET 源码，分层还原整条载荷链。

## 原理

- **VBA 混淆适合动态调试**：样本用大量 `GoTo`、字符串拼接与 `StrConv`/`Abs` 逐字节变换隐藏真实字符串，静态排版混乱；但 VBA 调试器支持断点与单步，运行到关键行时“本地窗口”会直接显示已解密变量的真实值（如 WMI 对象名、PowerShell 命令）。
- **入口与关键调用点**：`Document_Open` 是打开文档即执行的入口；样本在其中 `GetObject(Lethbridge(...))` 解密出 `winmgmts:\.\root\cimv2:Win32_Process` 并调用 `Win32_Process.Create` 拉起 PowerShell。`StrConv` 第二参数 128（vbFromUnicode）/64（vbUnicode）与第三参数 LCID（如 1055）决定编码转换，理解后可以预判字节数组的生成方式。
- **短命子进程的观测难点**：脚本以 `-WindowStyle Hidden` 启动、下载执行后立即退出，普通肉眼看不到窗口；单纯 F8 单步执行 `Create` 会让进程“一闪而过”。处理办法是 Shift+F8“步过”创建调用，让进程真实运行，同时用 Process Hacker 的进程列表（按 CPU 排序/搜索 powershell.exe）在它退出前选中并打开属性页。
- **命令行藏在 PEB 里**：Process Hacker 的 General 页 Command line 读取的是进程 PEB 中的命令行参数，即使 PowerShell 窗口隐藏也能读到完整脚本；这正是绕过“脚本被内联在参数里”的关键——不必从 VBA 里逐字符还原。
- **ISE 是现成的解密执行器**：拿到完整 PowerShell 脚本后，其首行只是 `powershell -WindowStyle Hidden`（人工启动不需要），末尾是 `Add-Type -TypeDefinition $src` 与 `[类]::方法()` 调用（会把载荷编译执行，不适合分析）。将这两处删掉、改为 `$src` 或 `Write-Output $src`，在 PowerShell ISE 中执行，就只触发解密函数并把 .NET 源码打印出来，不会执行载荷。

## 触发条件

- 在隔离虚拟机/分析环境打开含宏样本，Office 允许启用宏；具备 VBA 编辑器（Alt+F11）、Process Hacker、PowerShell ISE。
- 样本在打开/启用宏后确实由 Office 进程拉起了子进程；若脚本无文件落地、纯参数传递，则必须走命令行捕获而非抓释放文件。
- 观察进程需要在样本执行窗口内完成（子进程存活时间可能只有数百毫秒到数秒）。

## 利用步骤

1. 在隔离环境打开样本并启用宏；打开 VBA 编辑器（Alt+F11），在 `Document_Open` 行侧边点击设置断点，F8 单步执行。
2. 打开“视图 → 本地窗口”，在 `StrConv`/循环解密后观察变量值，确认 WMI 对象字符串与 PowerShell 命令前缀。
3. 继续 F8 到调用 `Win32_Process.Create` 的行；改用 Shift+F8 步过，同时观察 Process Hacker 进程列表，抓住新出现的 powershell.exe。
4. 在 Process Hacker 中右键 powershell.exe → Properties → General，复制 Command line 中的完整脚本。
5. 清理脚本：删除首行 `powershell -WindowStyle Hidden` 与最后两行（`Add-Type -TypeDefinition ...` 与静态方法调用），改为输出解密变量（如 `$z24c5732`）。
6. 启动 `powershell_ise.exe`，必要时先 `Set-ExecutionPolicy remotesigned`（或仅在 ISE 会话内绕过执行策略），运行修改后的脚本，得到解密出的 C#/.NET 源码。
7. 将 .NET 源码放进 Visual Studio 控制台项目，按 DllImport 导入的 API 与字符串解密函数继续分析下载、补丁与启动逻辑。

## PoC

```text
# 1) VBA 编辑器：Document_Open 下断点 -> F8 单步 -> 本地窗口观察变量
# 2) 在 Create 调用行 Shift+F8，Process Hacker 中抓进程：
#    powershell.exe -> Properties -> Command line:
#    Add-Type -TypeDefinition $z24c5732;[yba2983]::c193b()
# 3) 修改脚本：删首行与末尾调用，改为输出解密结果
```

```powershell
# 原脚本骨架（脱敏）
function y171e { param($z) <# hex+XOR 解密 #> }
$z24c5732 = y171e('<hex 串>')
# Add-Type -TypeDefinition $z24c5732
# [yba2983]::c193b()
Write-Output $z24c5732    # 在 ISE 中运行即可 dump .NET 源码
```

## 变体与关联

- 抓取手段可替换或叠加：Procmon 进程创建事件、Sysmon EventID 1 命令行、PowerShell ScriptBlock/Module 日志（生产环境取证时比手工抓更快）、ETW 订阅、在 `Win32_Process.Create`/`CreateProcessInternalW` 下断点。
- 若脚本解密结果不是可读源码（二次压缩/加密），可把 ISE 中的输出另存文件后用对应解码链处理；若解密函数带环境判断，可先在 ISE 中模拟变量。
- 关联：[[pentest-c2-inprocess-addtype-amsi-scanbuffer-patch-office-macro-chain]]（本文对应样本的完整载荷链与 AMSI 补丁细节）、[[code-analysis-reverse-windows-powershell-polynomial-xor-decrypt-assembly-load-reflect]]（另一类 PowerShell 解密 .NET 加载器的分析）、[[code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode]]（PowerShell 编码/压缩载荷还原）。

## 检测与防御

- 防御侧可开启 PowerShell ScriptBlock Logging 与 Sysmon 进程创建日志：隐藏窗口脚本的完整内容与 `-WindowStyle Hidden` 参数会直接落日志，等效于本卡的捕获步骤。
- 监控 Office 进程（WINWORD/EXCEL）创建 `powershell.exe`、`WmiPrvSE.exe`、`cmd.exe` 等子进程，配置 ASR“阻止 Office 创建子进程”。
- 限制普通用户调用 `Add-Type`/内联编译与 `Win32_Process.Create`；对宏文档启用 Mark-of-the-Web 与受保护视图，默认禁用宏。
