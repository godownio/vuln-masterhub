---
id: code-analysis-reverse-anti-debug-mofcomp-win32-bios-spoof-bypass-wmi-vm-check
title: WMI 反虚拟机检测绕过：mofcomp 编译 MOF 伪造 Win32_BIOS 的 SMBIOSBIOSVersion/Manufacturer 匹配串，并配足内存/核心数、清理分析进程
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: mofcomp-win32-bios-spoof-anti-vm-bypass
tags:
- anti-debug
- anti-vm
- sandbox-evasion
- wmi
- win32-bios
- mofcomp
- powershell
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:54:29+08:00'
  notes: 已对照原文全文与图10（MOF：#pragma namespace root\CIMv2、class Win32_BIOS [key] SMBIOSBIOSVersion/Manufacturer）、图11/12（mofcomp 输出、Manufacturer=Sony、SMBIOSBIOSVersion=Legit_PC）核对：Win32_BIOS SMBIOSBIOSVersion LIKE VBOX/bochs/qemu/VirtualBox/VM、Manufacturer LIKE XEN、TotalPhysicalMemory 2900000000 阈值、NumberOfCores<=1 退出、Wireshark/Sysinternals 进程检查、mofcomp 编译 MOF 的 [DYNPROPS] 覆盖手法及原文 sandbox() 代码片段均与原文一致；无样本家族/APT/来源/作者名与真实 IOC。dedup 候选均为检测侧反 VM 卡，非同一条链（本卡是分析方改 WMI 仓库绕过样本检测），保留。未本地复跑样本。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-mofcomp-win32-bios-spoof-bypass-wmi-vm-check/
draft: false
kb_aliases:
- mofcomp 修改 Win32_BIOS
- SMBIOSBIOSVersion 伪造
- MOF 篡改 BIOS 信息
- WMI 反虚拟机 绕过
- Win32_BIOS Manufacturer XEN
---

## 一句话结论

PowerShell 样本的 sandbox() 会用 WMI 查 `Win32_BIOS.SMBIOSBIOSVersion` 是否含 `VBOX/bochs/qemu/VirtualBox/VM`、`Manufacturer` 是否含 `XEN`，再查物理内存阈值（`2900000000`）与 CPU 核心数（≤1 即退出）并检查 Wireshark/Sysinternals 进程；在虚拟机里用管理员权限 `mofcomp.exe` 编译一个重新声明并覆盖 `Win32_BIOS` 实例的 MOF（`SMBIOSBIOSVersion="Legit_PC"`、`Manufacturer="Sony"`），同时把 VM 内存调到 2.9GB 以上、核心数 ≥2、分析时不运行抓包/逆向工具，即可让全部检测不再命中。

## 原理

- **检测逻辑（原文 sandbox() 代码）**：`$memorySizeLimit = 2900000000`；对 `Win32_BIOS` 依次查 `SMBIOSBIOSVersion LIKE '%VBOX%'`、`'%bochs%'`、`'%qemu%'`、`'%VirtualBox%'`、`'%VM%'`，命中即 `Write-Host "Virtual Machine Founded."` 并 `exit`；再查 `Manufacturer LIKE '%XEN%'`；再取 `Win32_ComputerSystem.TotalPhysicalMemory` 正则 `TotalPhysicalMemory : (\d+)`，`[int64]$memory -lt $memorySizeLimit` 即 `exit`；再取 `win32_Processor | select NumberOfCores`，核心数 ≤1 即 `exit`；最后检查是否存在 Wireshark/Sysinternals 进程。
- **WMI 数据来源可被 MOF 覆盖**：`Win32_BIOS` 来自 WMI 仓库 `root\CIMV2`。`mofcomp.exe` 把 MOF 编译进仓库；MOF 用 `#pragma namespace ("\\\\.\\root\\CIMV2")` 定位命名空间，重新声明 `class Win32_BIOS`（每个属性加 `[key]`），再用 `[DYNPROPS] instance of Win32_BIOS {...}` 给出实例属性值，于是之后 `Get-WmiObject win32_bios` 返回的就是伪造值。
- **为什么能绕过**：样本用的是 `-like` 字符串匹配 WMI 属性值，而不是查固件表/CPUID；改掉 `SMBIOSBIOSVersion` 与 `Manufacturer` 的返回值后所有 LIKE 都不命中。
- **其余检查只能靠环境配置**：内存阈值用 `TotalPhysicalMemory` 比较，给 VM 分配 >2.9GB；`NumberOfCores` 要求 >1，给 ≥2 个 vCPU；进程检查要求不运行 Wireshark/Sysinternals。
- **OS 版本检查**：样本在持久化后会取 `win32_OperatingSystem` 的 `Version` 判断（`$var[0] -eq 6` 且 `[int]$var[1] -lt 3`），说明样本面向 Windows 7 一类 6.x 系统。

## 触发条件

- 待分析样本用 WMI（`Win32_BIOS` / `Win32_ComputerSystem` / `Win32_Processor`）做反虚拟机检查；
- 分析机是虚拟机，且能以管理员身份运行 PowerShell 与 `mofcomp.exe`（可写 WMI 仓库）；
- 能把 VM 规格调到内存 ≥2.9GB、CPU ≥2 核，并避免在样本运行时打开 Wireshark/Sysinternals 等工具。

## 利用步骤

1. 在分析机以管理员 PowerShell 执行 `Get-WmiObject win32_bios`，确认原始值（如 `SMBIOSBIOSVersion : VirtualBox`、`Manufacturer : innotek GmbH`、`Version : VBOX - 1`）。
2. 新建 MOF 文件（如 `anti_anti_vm.mof`），重新声明 `Win32_BIOS` 并用 `[DYNPROPS]` 实例给出伪造值。
3. 管理员运行 `mofcomp.exe <路径>\anti_anti_vm.mof`，看到 `MOF file ... parsing ... Done, Storing data in the repository.`。
4. 再次 `Get-WmiObject win32_bios`，确认变为 `Manufacturer : Sony`、`Name : Computer`、`SMBIOSBIOSVersion : Legit_PC`。
5. 调整 VM：内存 > 2.9GB、CPU 核心 ≥2；运行时不要开 Wireshark/Sysinternals。
6. 重新运行样本，sandbox() 内所有检查均不命中，进入主循环。

## PoC

MOF 文件（按原文截图还原）：

```text
#pragma namespace ("\\\\.\\root\\CIMv2")
class Win32_BIOS
{
    [key] string SMBIOSBIOSVersion;
    [key] string Manufacturer;
    [key] string Name;
    [key] string SerialNumber;
    [key] string Version;
};

[DYNPROPS]
instance of Win32_BIOS
{
    SMBIOSBIOSVersion = "Legit_PC";
    Manufacturer = "Sony";
    Name = "Computer";
    SerialNumber = "13.37";
};
```

```powershell
# 管理员 PowerShell
mofcomp.exe C:\Users\RE\Desktop\anti_anti_vm.mof
Get-WmiObject win32_bios
# 输出：Manufacturer : Sony / Name : Computer / SMBIOSBIOSVersion : Legit_PC / Version : {9017528F-102C-4D3C-A09D-A2F90A2EC6E3}
```

```powershell
# 样本检测逻辑（原文 sandbox() 片段，便于对照）
$memorySizeLimit = 2900000000
$queries = New-Object System.Collections.ArrayList
$queries.Add("select * from win32_BIOS where SMBIOSBIOSVersion LIKE '%VBOX%'") | Out-Null
$queries.Add("select * from win32_BIOS where SMBIOSBIOSVersion LIKE '%bochs%'") | Out-Null
$queries.Add("select * from win32_BIOS where SMBIOSBIOSVersion LIKE '%qemu%'") | Out-Null
$queries.Add("select * from win32_BIOS where SMBIOSBIOSVersion LIKE '%VirtualBox%'") | Out-Null
$queries.Add("select * from win32_BIOS where SMBIOSBIOSVersion LIKE '%VM%'") | Out-Null
foreach ($query in $queries) {
    $result = ''; Clear-Variable result;
    $result = Get-WmiObject -Query $query
    if ($result) { Write-Host "Virtual Machine Founded." -ForegroundColor Red; exit; }
}
$query = "Select * from win32_BIOS where Manufacturer LIKE '%XEN%'"
$result = Get-WmiObject -Query $query
if ($result) { Write-Host "Virtual Machine Founded." -ForegroundColor Red; exit; }
$query = "Select TotalPhysicalMemory from Win32_ComputerSystem" | Out-String
$result = [regex]::Match($result, "TotalPhysicalMemory : (\d+)")
$memory = $result.Groups[1].Value
if ([int64]$memory -lt [int64]$memorySizeLimit) { exit }
$cpuCoreNumber = gwmi -class win32_Processor | select NumberOfCores | Out-String
$cpuCoreNumber = [regex]::Match($cpuCoreNumber, "(\d+)")
$cpuCoreNumber = $cpuCoreNumber.Groups[1].Value
if ([int]$cpuCoreNumber -le 1) { exit }
```

## 变体与关联

- **变体**：样本若改查 `Win32_ComputerSystem`（Model/Manufacturer/SystemFamily）或 `Win32_BaseBoard`，可用同样的 MOF 手法覆盖对应类/实例；也可用注册表 `SystemProductName` 等其它检测面（见同目录既有卡）。
- **关联**：[[code-analysis-reverse-anti-debug-smbios-firmware-table-vm-identification]]（检测方绕过 WMI 监控改用固件表识别虚拟机，本卡是分析方反过来篡改 WMI 仓库）；
  [[code-analysis-reverse-anti-debug-registry-systemproductname-virtual-vm-check]]（注册表 SystemProductName 虚拟机判定）；
  [[code-analysis-reverse-anti-debug-disksize-memory-threshold-vm-terminate]]（磁盘/内存阈值反 VM）。

## 检测与防御

- **检测**：EDR/审计监控 `mofcomp.exe` 执行（它本身很少被普通软件调用）、WMI-Activity 日志中仓库编译事件（5857/5858/5860/5861）；检测落地 `.mof` 文件含 `#pragma namespace`、`[DYNPROPS]`、`instance of Win32_BIOS`。
- **防御（对样本作者一侧）**：不只用 WMI 字符串做反 VM，可结合固件表 `GetSystemFirmwareTable('RSMB')`、CPUID/时序、内存/CPU 阈值、进程与驱动检查多面交叉。
- **分析侧加固**：长期分析机可用干净快照，每次还原 WMI 仓库；避免在样本运行时运行抓包/逆向工具；确认 VM 规格满足阈值。
