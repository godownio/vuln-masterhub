---
id: code-analysis-reverse-anti-debug-vbs-wmi-securitycenter2-antivirus-enum
title: VBS 用 WMI root\SecurityCenter2 的 AntiVirusProduct 枚举已装杀软 displayName：GetObject("winmgmts:{impersonationLevel=impersonate}") + ExecQuery + WScript.Echo 输出
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: vbs-wmi-securitycenter2-antivirusproduct-enum
tags:
- anti-analysis
- anti-debug
- windows
- wmi
- securitycenter2
- antivirus-enumeration
- vbs
- malware-analysis
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:58:54+08:00'
  notes: 已对照原文与图17核对：GetObject(winmgmts:{impersonationLevel=impersonate}!\\.\root\SecurityCenter2)、ExecQuery(select * from AntiVirusProduct)、WScript.Echo 输出 {AV:displayName} 的 VBS 与原文一致；卡内 SecurityCenter2 仅客户端系统有、普通用户可读等为通用背景说明；无 CVE，未设 affected_versions。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-vbs-wmi-securitycenter2-antivirus-enum/
draft: false
kb_aliases:
- WMI 枚举杀毒软件
- SecurityCenter2 AntiVirusProduct
- VBS 查已装 AV
- winmgmts root SecurityCenter2
- 杀软枚举 displayName
---

## 一句话结论

恶意 VBS 脚本用 `GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\SecurityCenter2")` 连到 WMI 的 SecurityCenter2 命名空间，`ExecQuery("select * from AntiVirusProduct")` 遍历实例并 `WScript.Echo` 输出每个 `displayName`（形如 `{"AV":"<产品名>"}`），以此判断受害者机器装了哪些杀毒产品、供后续环境判断/规避分支使用。

## 原理

- **SecurityCenter2 是 Windows 安全中心向 WMI 注册的安全产品数据**：Windows 客户端（Vista 及以后；Windows Server 通常没有该命名空间）在 `root\SecurityCenter2` 下暴露 `AntiVirusProduct`、`FirewallProduct` 等类；每个已安装的杀软对应一个 `AntiVirusProduct` 实例，`displayName` 是产品名。
- **VBScript 经 `winmgmts:` 连接 WMI**：`GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\SecurityCenter2")` 里的 `impersonationLevel=impersonate` 声明模拟级别（可做查询），`ExecQuery("select * from AntiVirusProduct")` 返回 `SWbemObjectSet`。
- **遍历输出**：`For Each objItem in colItems` + `With objItem : WScript.Echo ... .displayName ... : End With`，把每个实例的 `displayName` 打成一行（原文输出形如 `{"AV":"<displayName>"}`）。
- **为什么恶意脚本爱用**：不需要管理员权限就能查询（普通用户通常可读 SecurityCenter2），不依赖进程/窗口枚举即可拿到已注册的 AV 名单；可与 `productState` 等字段结合判断是否启用，也可以据此跳过特定杀软的机器。
- **为什么成立**：`root\SecurityCenter2` 是系统自带命名空间（客户端系统），`winmgmts:` 是 WSH 内置的 WMI 单态对象访问方式，查询语法标准 WQL。

## 触发条件

- 目标为 Windows 客户端系统（`SecurityCenter2` 命名空间存在；Windows Server 通常没有）。
- `wscript`/`cscript` 或其它能调 WMI 的宿主可运行脚本。
- 当前用户对 `root\SecurityCenter2` 有读权限（通常普通用户可查）。
- 样本处于环境探测/规避阶段，或红队做主机画像时。

## 利用步骤

1. 用 `GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\SecurityCenter2")` 打开 WMI 命名空间。
2. `ExecQuery("select * from AntiVirusProduct")` 查询所有已注册的防病毒产品。
3. `For Each` 遍历并输出 `objItem.displayName`（可同时取 `productState`/`instanceGuid` 等字段）；按结果决定后续是否继续投放/规避。

## PoC

```vbscript
Set owMi = GetObject("winmgmts:{impersonationLevel=impersonate}!\\.\root\SecurityCenter2")
Set colItems = owMi.ExecQuery("select * from AntiVirusProduct")
For Each objItem in colItems
    With objItem
        WScript.Echo "{""AV"":""" & .displayName & """}"
    End With
Next
```

等价命令行（可验证命名空间与字段）：

```text
wmic /Namespace:\\root\SecurityCenter2 Path AntiVirusProduct Get displayName
powershell -c "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select displayName"
```

## 变体与关联

- 其它 WMI 杀软相关用法：`pentest-persistence-sysvol-powershell-renamed-binary-scheduled-defrag`（`wmic /Namespace:\\root\SecurityCenter2 Path AntiVirusProduct Get displayName` 做门禁，按杀软名分支）；`pentest-c2-wsc-iwscavstatus-fake-av-defender-disable`（往 SecurityCenter2 注册虚假杀软来停用 Defender）。
- 其它“探测杀软”手法：[[code-analysis-reverse-anti-debug-critical-process-window-title-av-detection]]（枚举窗口标题匹配安全工具名 + 内置杀软名单）、`code-analysis-reverse-anti-debug-file-marker-remotedebugger-av-process-enum`（Toolhelp32 枚举 360tray.exe 等进程）。
- 变体：PowerShell `Get-CimInstance`/`Get-WmiObject -Namespace root\SecurityCenter2 -Class AntiVirusProduct`；C# `ManagementObjectSearcher("root\\SecurityCenter2", ...)`；可换 `FirewallProduct`。

## 检测与防御

- 检测：WMI-Activity 日志里出现对 `root\SecurityCenter2` / `AntiVirusProduct` 的查询；`wscript.exe`/`powershell.exe` 发起该 WMI 查询的进程链；脚本中出现 `winmgmts:` 与 `SecurityCenter2` 字样。
- 防御：对 WMI 命名空间访问做审计/限制（WMI 权限、AppLocker 限制脚本宿主）；在安全产品/EDR 中把 `SecurityCenter2` 查询列为环境探测信号；结合后续行为（写自启、释放文件）判断。
