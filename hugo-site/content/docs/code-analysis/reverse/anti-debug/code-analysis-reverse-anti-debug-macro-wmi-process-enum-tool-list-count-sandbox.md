---
id: code-analysis-reverse-anti-debug-macro-wmi-process-enum-tool-list-count-sandbox
title: Office 宏反沙箱：WMI ExecQuery("SELECT Name FROM Win32_Process") 把进程名 LCase 比对分析工具名单（IDA/ProcExp/Wireshark/Fiddler 等约 26 项），且运行进程数 < 40 即判沙箱
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: macro-wmi-process-enum-tool-list-count-sandbox
tags:
- code-analysis
- anti-debug
- anti-sandbox
- vba
- macro
- wmi
- win32_process
- process-enumeration
- evasion
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T22:59:02+08:00'
  notes: 已对照原文及 img/06 源码截图核对：MSART8 解码后的工具名单约 26 项、InStr(LCase(p.Name), LCase(tool)) 子串匹配、进程数 < 40 置 MINUS 变量、WMI Win32_Process 查询均与原文/截图一致；PoC 为标注的最小骨架，非原文完整样本；原文未给受影响版本，affected_versions 为空正确。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-macro-wmi-process-enum-tool-list-count-sandbox/
draft: false
kb_aliases:
- VBA WMI 进程黑名单反沙箱
- 宏 WMI 枚举进程 分析工具
- 进程数小于 40 判沙箱
- Win32_Process LCase InStr
- macro wmi process enum sandbox check
---

## 一句话结论

恶意 Word 宏在启用后先用 WMI 执行 `SELECT Name FROM Win32_Process` 枚举所有进程：一边把每个进程名 `LCase` 后与一个约 26 项的分析工具名单（解混淆后含 HAcker、Malzilla、ProcExp、Wireshark、HxD、PowerShell ISE、IDA、Olly、Fiddler、VBox、VMware、AutoIt、TcpView、Process Explorer、Visual Basic 等）做 `InStr` 子串匹配，一边统计进程总数——命中任一工具名或进程数少于 40 就把标志变量置为异常值让后续逻辑失效，从而在常见在线沙箱/分析环境中不执行真正的投放与回连。

## 原理

- **WMI 拿进程列表**：VBA 里 `Set svc = GetObject("winmgmts:\\.\root\cimv2")` 后 `Set items = svc.ExecQuery("SELECT Name FROM Win32_Process")` 遍历 `For Each p In items`。VBA 没有原生进程枚举 API，但 `GetObject("winmgmts:...")` 在任何装有 WMI 的 Windows 上都可用，无需声明 Win32 API（也躲开 `Auto_Open`/`CreateToolhelp32Snapshot` 这种静态特征）。
- **工具名单（子串、大小写不敏感）**：名单以字符串数组存放（样本中先用宏自带的字符减常数解码函数包一层，解码后是大小写混杂的分析工具名，如 `HaCKER`、`MalzILlA`、`pRocExP`、`WiREShARK`、`HxD`、`PowERsheLl_iSE`、`idA`、`Olly`、`fiDDLEr`、`VBox`、`vMWaRE`、`AUtOIt`、`TcpVIeW`、`prOCEss expLorer`、`VIsuAl bASiC` 等，共约 26 项）；运行期 `InStr(LCase(p.Name), LCase(tool)) > 0` 做子串匹配，所以 `procexp64.exe`、`OllyDbg.exe` 之类都命中。样本说明这份名单也同样出现在其更早变种的 PowerShell 阶段。
- **进程数阈值**：`n = n + 1` 统计每个进程；循环后 `If n < 40 Then flag = "056:=5<6"`。真实办公主机通常有几十上百个进程，而在线沙箱/精简分析虚拟机往往只有十几到二三十个进程；`<40` 是一刀切的低成本沙箱信号。
- **命中后果**：上述两种判定都把变量 `MINUS` 置成特定字符串（或把解密器入口判错），后续依赖解出的代码/命令走不进真正逻辑，沙箱仅看到「空白文档 / 无网络行为」，于是样本被当成无害。
- **为什么拆两条一起用**：分析人员可能把沙箱进程伪装成正常名字来虚构「繁忙」，但工具名单会抓到 IDA、Wireshark 等；反过来若只查进程数，32 位系统/极简主机可能误伤——两者 OR 在一起提高判定率。
- 原文还给出用途对照：此前该组织在老变种的 PowerShell 阶段也用过同一份工具名单，说明这是可复用的模板化反分析组件。

## 触发条件

- 文档是启用宏的 Word/Excel 文档（`.doc/.docm`），且用户点击启用宏（或通过触发器自动执行）。
- 宏运行在带 WMI 服务的 Windows 上（`winmgmts:\\.\root\cimv2` 可用，通常都有）；不需要管理员权限即可查询 `Win32_Process`。
- 攻击者判定：进程数 < 40 或进程名中出现任一分析工具名（子串、忽略大小写）。
- 沙箱/分析环境在抓不到后续行为时会被骗过，这就是攻击者要利用的「分析环境 ⇒ 不执行」分支。

## 利用步骤

1. 在宏入口先做本检查（通常在 `Sub`/窗体事件触发后的第一段，早于释放文件/调用 PowerShell）。
2. `GetObject("winmgmts:\\.\root\cimv2")` + `ExecQuery("SELECT Name FROM Win32_Process")` 遍历，`For Each p`: `n = n + 1`；内层 `For Each t In 工具数组`: `If InStr(LCase(p.Name), LCase(t)) > 0 Then 置异常标志`。
3. 统计完 `If n < 40 Then 置异常标志`（阈值可按目标环境调整，常见 30~50）。
4. 异常标志置位后跳过后续步骤（不写 HTA、不起 PowerShell），正常标志才继续投放。

## PoC

```vb
' 宏内反沙箱检查的最小骨架（工具名单为示意，子串大小写不敏感）
Function SandboxDetected() As Boolean
    Dim svc, items, p, t, n As Long
    Dim tools As Variant
    tools = Array("hacker", "malzilla", "procexp", "wireshark", "hxd", "powershell_ise", _
                  "ida", "olly", "fiddler", "vmware", "vbox", "autoit", "tcpview", _
                  "process explorer", "visual basic")   ' 约 26 项，按样本解混淆名单填
    Set svc = GetObject("winmgmts:\\.\root\cimv2")
    Set items = svc.ExecQuery("SELECT Name FROM Win32_Process")
    n = 0
    For Each p In items
        n = n + 1
        For Each t In tools
            If InStr(LCase(p.Name), LCase(t)) > 0 Then SandboxDetected = True: Exit Function
        Next
    Next
    If n < 40 Then SandboxDetected = True       ' 进程太少也是沙箱
End Function
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-common-app-process-whitelist]]（要求 QQ/微信/钉钉等常用软件在运行，全部缺失判云沙箱）、[[code-analysis-reverse-anti-debug-file-marker-remotedebugger-av-process-enum]]（Toolhelp32 枚举进程名、查 360tray）、[[code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast]]、[[code-analysis-reverse-anti-debug-defender-emulator-sandbox-checks]]。
- 关联：[[pentest-c2-vbs-wmi-fingerprint-remote-aes-key-gating]] 与 [[pentest-c2-vbs-av-process-fingerprint-per-av-payload]]（VBS 用 WMI/进程枚举做指纹分流的同类）。
- 变体：不查进程数而查 `Win32_ComputerSystem.NumberOfLogicalProcessors`/内存/磁盘大小、`Win32_Process` 中 `explorer.exe` 是否存在、查询用户名是否含 sandbox；或改用 `GetObject("winmgmts:{impersonationLevel=impersonate}")`。
- 变体：黑名单名单改为对进程名取哈希/首字母比对，或用 `Win32_Service` 找分析/监控服务。
- 边界：真实主机进程数 < 40（精简系统）会假阳性不执行，攻击者需按目标环境调阈值；名单若包含 `code.exe`、`notepad.exe` 等常用名会误伤。

## 检测与防御

- 检测：`WINWORD.EXE`/`EXCEL.EXE` 进程发起 WMI 查询 `SELECT Name FROM Win32_Process` 是强可疑行为（Sysmon Event 1 子进程 + WMI 事件/ETW WMI 活动；MS-Office 通常不查进程列表）；Office 进程出现 `GetObject("winmgmts:")` 字符串或 VBA 调用 OLE 自动化到 WMI。
- 分析沙箱改进：让宏看到的进程数足够多（灌入 40+ 进程）、把分析工具进程伪装成普通名或不要在本机运行 IDA/ProcExp 等；模拟环境中隐藏进程名。
- 对宏做静态检测：查找 `Win32_Process`、`winmgmts:`、进程数阈值比较与工具名数组。
- 修复/缓解：企业禁用邮件附件宏（Block macros from internet）、受保护视图 + AMSI for Office；EDR 对 Office 子进程/COM 调用告警。
