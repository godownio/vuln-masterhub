---
id: code-analysis-reverse-anti-debug-powershell-process-blacklist-shutdown-ntraiseharderror-bsod
title: PowerShell 阶段反分析：Get-Process 进程名黑名单（28 项调试/抓包/沙箱工具）命中即 shutdown /s /f /t 0 强制关机；部分样本比对进程名校验和，命中用 ntdll NtRaiseHardError 造 BSOD；另一样本查 ProgramData 的 Kasper/Panda/ESET 关键字
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: powershell-process-blacklist-shutdown-ntraiseharderror-bsod
tags:
- anti-debug
- anti-analysis
- anti-sandbox
- powershell
- process-enumeration
- blacklist
- windows
- bsod
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T11:00:09+08:00'
  notes: 已对照原文与图 10/12 核对：28 项进程名数组（含 dumpcap 两次）、ps -name 命中即 shutdown /s /f /t 0; exit 的 PowerShell 函数与截图一致；NtRaiseHardError BSOD 校验和变体与 ProgramData 的 Kasper/Panda/ESET 关键字检查（图 12 函数）与原文一致，命中分支截断已注明。未实际复现。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-powershell-process-blacklist-shutdown-ntraiseharderror-bsod/
draft: false
kb_aliases:
- 进程名黑名单强制关机
- shutdown /s /f /t 0 反分析
- NtRaiseHardError 制造蓝屏
- joeboxcontrol joeboxserver 检测
- ProgramData 杀软关键字检查
---

## 一句话结论

PowerShell 阶段（由 WMI/mshta 启动的编码 one-liner 解码后）最先做反分析：`ps -name $p[$i]`（Get-Process -Name）逐个比对硬编码的 28 项分析工具进程名（ollydbg、ProcessHacker、procmon、procexp、idaq、Wireshark、dumpcap、windbg、joeboxcontrol、joeboxserver 等，dumpcap 重复出现一次），命中即 `shutdown /s /f /t 0` 强制关机并 `exit`；文章还说部分样本会对每个运行进程名计算校验和，与硬编码校验和匹配时调用 `ntdll.dll` 的 `NtRaiseHardError` 制造蓝屏。另一样本版本还会检查 `C:\ProgramData` 目录项名称是否含 Kasper、Panda、ESET 关键字。

## 原理

- **名单**（文章截图，28 项，`dumpcap` 出现两次）：`win32_remote`、`win64_remote64`、`ollydbg`、`ProcessHacker`、`tcpview`、`autoruns`、`autorunsc`、`filemon`、`procmon`、`regmon`、`procexp`、`idaq`、`idaq64`、`ImmunityDebugger`、`Wireshark`、`dumpcap`、`HookExplorer`、`ImportREC`、`PETools`、`LordPE`、`dumpcap`、`SysInspector`、`proc_analyzer`、`sysAnalyzer`、`sniff_hit`、`windbg`、`joeboxcontrol`、`joeboxserver`。全部与恶意软件研究人员使用的工具相关（调试器、抓包、进程/注册表监控、沙箱控制端等）。
- **匹配方式**：`for ($i=0; $i -lt $p.length; $i++) { if (ps -name $p[$i] -ErrorAction SilentlyContinue) { shutdown /s /f /t 0; exit } }` —— `ps` 是 `Get-Process` 的别名，`-name` 按进程名（不带 .exe）查找，`-ErrorAction SilentlyContinue` 让未运行的工具不报错。
- **命中后果**：`shutdown /s /f /t 0`（/f 强制关闭应用、/t 0 立即）强关机器并 `exit` —— 分析人员刚启动工具，受控主机立即下线，样本行为在被观察前中止；与“静默退出”不同，这是主动打断分析。
- **校验和变体**：文章称一些样本计算每个运行进程名的校验和并与硬编码校验和比对，匹配则通过 `ntdll.dll` 的 `NtRaiseHardError` 产生 BSOD 效果 —— 名单不以明文出现、避免被字符串查杀，同时把命中反馈做成崩溃而非正常关机。
- **ProgramData 关键字检查**（文章截图）：`$name = (dir c:\programdata) | select Name`，`$array = @("Kasper","Panda","ESET")`，对每个目录项名 `$source | where { foreach($arr in $array){ if($_.Contains($arr)){ $found = $TRUE } } ... }` —— 按杀软厂商关键字找 ProgramData 下的安装目录，判断主机是否装有卡巴斯基/Panda/ESET（截图未显示命中后的动作）。
- **触发位置**：在 PowerShell 阶段开头、C2 通信之前执行；上一阶段是宏→HKCU Run→WMI/mshta→PowerShell one-liner 解码（见关联卡）。

## 触发条件

- PowerShell 阶段已运行（Windows，普通用户即可调用 Get-Process 和 shutdown）。
- 主机上运行着名单中的任一工具（或校验和变体中进程名命中）。
- 校验和变体需要 `ntdll.dll` 的 `NtRaiseHardError` 调用可用。

## 利用步骤

1. 定义进程名数组 `$p`（见上 28 项）。
2. 循环 `ps -name $p[$i] -ErrorAction SilentlyContinue`；命中即 `shutdown /s /f /t 0; exit`。
3. （变体）遍历运行进程名算校验和，与硬编码值比对，命中调 `ntdll.dll!NtRaiseHardError` 触发 BSOD。
4. （另一样本版本）`dir c:\programdata | select Name`，检查名称是否含 Kasper/Panda/ESET。

## PoC

按文章截图还原：

```powershell
function PSAMOOJZJQTTEQZFEXWTZVBJYTJCGX()
{
  $p = @("win32_remote","win64_remote64","ollydbg","ProcessHacker","tcpview","autoruns","autorunsc","filemon","procmon",
         "regmon","procexp","idaq","idaq64","ImmunityDebugger","Wireshark","dumpcap","HookExplorer","ImportREC","PETools","LordPE",
         "dumpcap","SysInspector","proc_analyzer","sysAnalyzer","sniff_hit","windbg","joeboxcontrol","joeboxserver")
  for ($i=0; $i -lt $p.length; $i++) {
    if (ps -name $p[$i] -ErrorAction SilentlyContinue) {
      shutdown /s /f /t 0
      exit
    }
  }
}
```

按文章截图还原的 ProgramData 关键字检查（截图中命中分支后半被截断）：

```powershell
function WFOHWZAFJICTNZXQGFZRXXGYGWAOTJ() {
  $name = (dir c:\programdata) | select Name
  $array = @("Kasper","Panda","ESET")
  $source = $name.Name
  $source | where {
    $found = $FALSE
    foreach($arr in $array){
      if($_.Contains($arr)){ $found = $TRUE }
    }
    if($found -eq $TRUE){ ... }   # 截图截断，命中后的动作文章未显示
  }
}
```

校验和 + `NtRaiseHardError` BSOD 变体文章只给了描述，未给代码/校验和算法。

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-macro-wmi-process-enum-tool-list-count-sandbox]]（同为分析工具进程名单匹配，但发生在 Word VBA 宏阶段、用 WMI 枚举、名单约 26 项并叠加进程数 < 40 的沙箱判定，命中只置标志不终止；本卡是 PowerShell 阶段、Get-Process、命中即关机/BSOD）。
- 关联：[[code-analysis-reverse-anti-debug-process-window-name-hash-monitor-kill]]（进程名哈希黑名单的后台监控线程，命中杀进程/关窗口）。
- 关联：[[code-analysis-reverse-anti-debug-python-stealer-blacklist-environment-gate-decoy-animation]]（Python 窃密器的进程黑名单强杀 + 环境黑名单门控）。
- 关联：[[pentest-persistence-runkey-advpack-inf-scrobj-sct-wmi-powershell]]、[[pentest-persistence-runkey-vbs-mshta-powershell-base64-unicode]]（上一阶段）、[[pentest-initial-access-office-macro-security-protectedview-registry-disable]]、[[pentest-c2-powershell-backdoor-ipify-public-ip-registration-sysid-command-dispatch]]（同阶段后续）。
- 变体：名单改成进程名哈希/校验和（`NtRaiseHardError` BSOD 或直接关机）；查 ProgramData 下杀软目录关键字；查 `Win32_Process`、窗口标题、服务名等。
- 边界：分析工具改名/隐藏进程、在独立主机或沙箱（无这些工具进程）运行即绕开；`NtRaiseHardError` 需正确参数才出 BSOD，文章未给细节。

## 检测与防御

- 检测：`powershell.exe` 调用 `Get-Process -Name` 后紧接创建 `shutdown.exe /s /f /t 0`（Sysmon EID 1 父子进程/命令行）；可疑的 `NtRaiseHardError` 调用（从 PowerShell/脚本宿主）；ProgramData 目录枚举 + “Kasper/Panda/ESET” 字符串（ScriptBlock 4104 日志）。
- 检测：进程名数组里的工具字符串（`joeboxcontrol`、`joeboxserver`、`win32_remote`、`idaq64`、`HookExplorer`、`sniff_hit` 等）是强特征。
- 防御：分析时不要在本机运行这些工具（或改名/隐藏进程）；EDR 阻断由脚本派生的 `shutdown.exe /s /f /t 0`；监控 WMI/Office/脚本宿主派生的 PowerShell 与 Get-Process 行为；沙箱避免使用名单工具的进程名。
