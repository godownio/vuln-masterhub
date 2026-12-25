---
id: defense-detection-amsi-etw-wsh-script-content-logman-parse
title: AMSI ETW 捕获 WSH 脚本内容：logman 订阅 Microsoft-Antimalware-Scan-Interface Event1（事件 1101），WSH 事件缺 contentname 致 Get-WinEvent 解析失败时从 ProcessingErrorData 手工还原 JScript/XSL 载荷
type: scenario
domain: defense
path: defense/detection
technique: amsi-etw-1101-wsh-content-logman-capture-processingerrordata-parse
tags:
- defense
- detection
- windows
- etw
- amsi
- logman
- wsh
- jscript
- script-content
- threat-hunting
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1452
  verified_at: '2026-12-21T03:20:45+08:00'
  notes: 已对照原文与附图核对：logman 订阅 Microsoft-Antimalware-Scan-Interface Event1(1101)、WSH 缺 contentname 走 ProcessingErrorData 手工解析脚本与原文一致；附图为原文 AMSI 输出对象（JScript、IWshShell3.Run(cmd.exe)、Hash 一致）；解析脚本已去作者署名注释；无 affected_versions。
url: /docs/defense/detection/defense-detection-amsi-etw-wsh-script-content-logman-parse/
draft: false
kb_aliases:
- AMSI ETW
- Microsoft-Antimalware-Scan-Interface Event1
- EventID 1101
- logman AMSITrace
- WSH 脚本内容捕获
- JScript 扫描事件
- ProcessingErrorData 解析
- AMSI ETW 1101 手工解析
---

## 一句话结论

WSH（JScript/VBScript）以及 XSL 内嵌脚本的内容会经 AMSI 提交扫描，其分析诊断数据由 `Microsoft-Antimalware-Scan-Interface` ETW 提供程序（关键字 Event1、事件 ID 1101）交付：用 `logman start AMSITrace -p Microsoft-Antimalware-Scan-Interface Event1 -o AMSITrace.etl -ets` 开捕获、运行待观察脚本后 `logman stop AMSITrace -ets`，再用 `Get-WinEvent -FilterXPath '*[System[EventID=1101]]'` 解析，即可看到 AppName、扫描状态/结果、Hash 与脚本 Content；但 WSH 提交的事件不填 contentname，Get-WinEvent/事件查看器按 schema 解析会失败（Properties 为空），需退回 `Event.ProcessingErrorData.EventPayload` 的十六进制手工按字段还原（session、scanStatus、scanResult、appname、contentsize、originalsize、content、hash、contentFiltered），从而取证/检测经 WSH 或 XSL 执行的恶意脚本内容。

## 原理

- **AMSI 与 ETW**：AMSI（Microsoft-Antimalware-Scan-Interface）是应用把待执行内容交给反恶意软件扫描的接口；其分析诊断数据通过同名 ETW 提供程序交付。清单显示：provider name=`Microsoft-Antimalware-Scan-Interface`，guid=`{2a576b87-09a7-520e-c21a-4942f0271d67}`，keyword `Event1`（mask 0x1），event value=`1101`（keywords=Event1），模板 `task_0Args`。
- **事件字段（模板 task_0Args）**：session(pointer)、scanStatus(UInt8)、scanResult(UInt32)、appname(UnicodeString)、contentname(UnicodeString)、contentsize(UInt32)、originalsize(UInt32)、content(Binary，长度=contentsize)、hash(Binary)、contentFiltered(Boolean)。
- **提供程序/关键字怎么找**：`logman query providers` 列出已注册的 ETW 提供程序；用 PerfView 把 ETW 清单 dump 成 XML 即可查到关键字（Event1）与事件 ID（1101）。
- **WSH 的 contentname 缺陷**：WSH 记日志时 AMSI 提供程序不填 contentname 属性，Get-WinEvent / 事件查看器按 schema 解析数据失败（`$_.Properties` 为空，事件落到 ProcessingErrorData）；所以不能像 PowerShell 内容那样直接从 Properties 取字段，需要从 `([Xml] $_.ToXml()).Event.ProcessingErrorData.EventPayload` 取十六进制串按字节手工还原。
- **手工还原顺序**：按 OS 指针宽度（32 位读 UInt32 / 64 位读 UInt64）读 session → 读 1 字节 scanStatus → 读 Int32 scanResult → 读以 0 结尾的 Unicode 串 appname → 读 Int32 contentSize、Int32 originalSize → 读 contentSize 字节 content（Unicode 解码）→ 读 0x20 字节 hash（转十六进制）→ 读 Int32 contentFiltered。
- **捕获到的效果**：对恶意 XSL（winrm.vbs `-format:pretty` 加载的 WsmPty.xsl 载荷）执行后，AMSI ETW 事件里 AppName=JScript、ScanStatus=1、ScanResult=1、Content=`IWshShell3.Run("cmd.exe");`、Hash=`4615CECAA29FCB4F202FE8CEDEF966AC3A4E6E1F9BEDF17B01400BA658723526`、ContentFiltered=False——证明可从 AMSI 事件还原出经 WSH/XSL 执行的脚本原文与哈希。

## 触发条件

- Windows 系统 AMSI 启用（Win10 及以后默认开启），用 WSH（cscript/wscript 执行的 JScript/VBScript）或 XSL ms:script 等会经 AMSI 提交脚本的路径执行内容。
- 具备管理员权限来运行 `logman ... -ets` 启动实时 ETW 会话。
- 能触发/复现待观察脚本（样本或恶意 XSL）。
- 分析环境有 PowerShell（Get-WinEvent、BinaryReader、Get-CimInstance 等）。

## 检测步骤

1. 启动跟踪：`logman start AMSITrace -p Microsoft-Antimalware-Scan-Interface Event1 -o AMSITrace.etl -ets`
2. 运行待观察的恶意/可疑脚本（如 winrm.vbs 的 XSL 载荷或 JScript/VBScript）。
3. 停止跟踪：`logman stop AMSITrace -ets`
4. 过滤 EventID=1101：`Get-WinEvent -Path .\AMSITrace.etl -Oldest -FilterXPath '*[System[EventID=1101]]'`
5. 按 `$_.Properties` 是否为空分支：为空（WSH 内容）→ 从 `ProcessingErrorData.EventPayload` 手工还原；否则（如 PowerShell 内容）从 Properties 直接取。
6. 输出 Session/ScanStatus/ScanResult/AppName/ContentName/Content/Hash/ContentFiltered，核对脚本原文与哈希。
7. 生产环境可用 ETW 消费库（如 KrabsETW）实时订阅该提供程序，把 WSH 内容喂给 SIEM/告警。

## PoC

```bat
logman start AMSITrace -p Microsoft-Antimalware-Scan-Interface Event1 -o AMSITrace.etl -ets
<After starting the trace, this is when you'd run your malicious code to capture its context.>
logman stop AMSITrace -ets
```

解析脚本（原文 PowerShell，去掉作者署名行；WSH 内容走 ProcessingErrorData 手工解析）：

```powershell
# logman start AMSITrace -p Microsoft-Antimalware-Scan-Interface Event1 -o AMSITrace.etl -ets
# 此处运行会被 AMSI 记录的脚本
# logman stop AMSITrace -ets

$OSArchProperty = Get-CimInstance -ClassName Win32_OperatingSystem -Property OSArchitecture
$OSArch = $OSArchProperty.OSArchitecture

$OSPointerSize = 32
if ($OSArch -eq '64-bit') { $OSPointerSize = 64 }

$AMSIScanEvents = Get-WinEvent -Path .\AMSITrace.etl -Oldest -FilterXPath '*[System[EventID=1101]]' | ForEach-Object {
    if (-not $_.Properties) {
        # AMSI provider 在记录 WSH 内容时不提供 contentname 属性，导致 Get-WinEvent / 事件查看器
        # 无法按 schema 解析数据（若缺此缺陷，取 WSH 内容本应很简单）。

        $PayloadString = ([Xml] $_.ToXml()).Event.ProcessingErrorData.EventPayload
        [Byte[]] $PayloadBytes = ($PayloadString -split '([0-9A-F]{2})' | Where-Object {$_} | ForEach-Object {[Byte] "0x$_"})

        $MemoryStream = New-Object -TypeName IO.MemoryStream -ArgumentList @(,$PayloadBytes)
        $BinaryReader = New-Object -TypeName IO.BinaryReader -ArgumentList $MemoryStream, ([Text.Encoding]::Unicode)

        switch ($OSPointerSize) {
            32 { $Session = $BinaryReader.ReadUInt32() }
            64 { $Session = $BinaryReader.ReadUInt64() }
        }

        $ScanStatus = $BinaryReader.ReadByte()
        $ScanResult = $BinaryReader.ReadInt32()

        $StringBuilder = New-Object -TypeName Text.StringBuilder
        do { $CharVal = $BinaryReader.ReadInt16(); $null = $StringBuilder.Append([Char] $CharVal) } while ($CharVal -ne 0)
        $AppName = $StringBuilder.ToString()
        $null = $StringBuilder.Clear()

        $ContentSize = $BinaryReader.ReadInt32()
        $OriginalSize = $BinaryReader.ReadInt32()
        $ContentRaw = $BinaryReader.ReadBytes($ContentSize)
        $Content = [Text.Encoding]::Unicode.GetString($ContentRaw)
        $Hash = [BitConverter]::ToString($BinaryReader.ReadBytes(0x20)).Replace('-', '')
        [Bool] $ContentFiltered = $BinaryReader.ReadInt32()

        $BinaryReader.Close()

        [PSCustomObject] @{
            Session = $Session
            ScanStatus = $ScanStatus
            ScanResult = $ScanResult
            AppName = $AppName
            ContentName = $null
            Content = $Content
            Hash = $Hash
            ContentFiltered = $ContentFiltered
        }
    } else {
        $Session = $_.Properties[0].Value
        $ScanStatus = $_.Properties[1].Value
        $ScanResult = $_.Properties[2].Value
        $AppName = $_.Properties[3].Value
        $ContentName = $_.Properties[4].Value
        $Content = [Text.Encoding]::Unicode.GetString($_.Properties[7].Value)
        $Hash = [BitConverter]::ToString($_.Properties[8].Value).Replace('-', '')
        $ContentFiltered = $_.Properties[9].Value

        [PSCustomObject] @{
            Session = $Session
            ScanStatus = $ScanStatus
            ScanResult = $ScanResult
            AppName = $AppName
            ContentName = $ContentName
            Content = $Content
            Hash = $Hash
            ContentFiltered = $ContentFiltered
        }
    }
}

$AMSIScanEvents
```

原文附图输出（捕获恶意 XSL 载荷后的 AMSI 事件对象）：

```text
Session         : 0
ScanStatus      : 1
ScanResult      : 1
AppName         : JScript
ContentName     :
Content         : IWshShell3.Run("cmd.exe");
Hash            : 4615CECAA29FCB4F202FE8CEDEF966AC3A4E6E1F9BEDF17B01400BA658723526
ContentFiltered : False
```

## 变体与关联

- 关联：[[pentest-c2-winrm-vbs-format-xsl-whitelist-bypass-unsigned-code]]——被捕获的 JScript 内容正来自 winrm.vbs 按 `-format:pretty` 加载的恶意 WsmPty.xsl 载荷（XSL ms:script 内嵌 JScript）；AMSI ETW 是发现该绕过的重要手段。
- 关联：[[pentest-initial-access-wmic-format-xsl-jscript]]、[[pentest-initial-access-msc-embedded-js-remote-xsl-script-execution]]——同为 XSL ms:script 执行 JScript/VBScript 的路径，同样可被本卡的 AMSI ETW 捕获。
- 关联（绕过侧）：[[pentest-c2-amsi-wsh-registry-amsienable-disable]]（注册表关 AMSI 对 WSH 的启用）、[[pentest-c2-amsi-bypass-dll-xor1-reflection-subvert]]、[[pentest-c2-amsi-single-byte-jcc-inversion-scan-bypass]]、[[pentest-c2-amsi-text-string-concat-runtime-reconstruct]] 等 AMSI 绕过卡——本卡是检测侧，攻击者若绕过 AMSI 则此事件缺失，应结合其它数据源。
- 变体：PowerShell 脚本内容同样走 AMSI ETW，但 Properties 完整（有 contentname），走脚本的 else 分支即可；非 Windows 或 AMSI 未启用时无此类事件。

## 检测与防御

- 检测：生产环境实时订阅 `Microsoft-Antimalware-Scan-Interface` ETW（KrabsETW 等）或离线索取 ETL，重点看 AppName 为 JScript/VBScript 的事件里 Content 出现 `WScript.Shell`、`ActiveXObject`、`GetObject` 等危险调用，以及 Hash 命中威胁情报；也可看 ScanResult/ScanStatus 字段判读扫描结果。
- 检测：WSH 没有 PowerShell ScriptBlock 日志那样的等价物，AMSI ETW 是补齐 WSH 脚本可见性的关键数据源；对经 winrm.vbs -format 加载的 XSL 载荷、mshta/msc 等宿主执行的脚本同样适用。
- 防御：确保 AMSI 在 Windows 10+ 上保持启用（攻击者可通过注册表等禁用，见 AMSI 绕过卡）；把 AMSI ETW 接入 SIEM 并保留 ETL 证据；在端点侧拦截未签名 XSL/异常 WSH 宿主行为（见 winrm.vbs 卡）。
- 边界：`logman ... -ets` 实时会话需管理员权限；ETL 需人工 stop；WSH 事件因缺 contentname 需要本卡的手工解析；AMSI 可被多种手段绕过（用户态补丁、注册表禁用等），检测需与进程/命令行/文件签名等数据结合。
