---
id: defense-detection-windows-lsa-additional-protection-auditlevel-codeintegrity-3066-monitor
title: Additional LSA Protection 审计模式监控未签名 LSA 插件 DLL：IFEO LSASS.exe AuditLevel=00000008，CodeIntegrity 日志 Event 3065/3066（事件查看器或 wevtutil qe）
type: scenario
domain: defense
path: defense/detection
technique: windows-lsa-additional-protection-auditlevel-codeintegrity-3066-monitor
tags:
- defense
- detection
- windows
- lsass
- lsa-protection
- code-integrity
- event-log
- wevtutil
- audit
- password-filter
- dll-signing
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1470
  verified_at: '2026-12-21T13:07:46+08:00'
  notes: 已对照原文及 img01-05 核对：AuditLevel=00000008、CodeIntegrity 事件 3065/3066、wevtutil qe 查询与清日志、0x05 伪造签名边界均与原文一致；affected_versions 原文属配置前置要求（OS 需 Win8.1+），已按规则清除。
url: /docs/defense/detection/defense-detection-windows-lsa-additional-protection-auditlevel-codeintegrity-3066-monitor/
draft: false
kb_aliases:
- Additional LSA Protection 审计模式
- AuditLevel=00000008
- IFEO LSASS.exe AuditLevel
- CodeIntegrity Event 3066
- CodeIntegrity Event 3065
- Microsoft-Windows-CodeIntegrity/Operational
- wevtutil qe CodeIntegrity
- 未签名 Password Filter DLL 监控
- 未签名 LSA 插件检测
- WHQL catalog 签名 LSA 插件
---

## 一句话结论

Windows 8.1 起的 Additional LSA Protection 要求加载进 LSA 的任何插件 DLL 必须具备 Microsoft WHQL catalog 签名；把 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe` 下的 DWORD `AuditLevel` 设为 `00000008` 并重启后进入审计模式，未具备合法签名的 LSA 插件（如 Password Filter DLL）仍会被加载，但代码完整性会在 `Microsoft-Windows-CodeIntegrity/Operational` 日志记录 Event 3065/3066（含 `lsass.exe` 与尝试加载的 DLL 设备路径），可用事件查看器或 `wevtutil qe Microsoft-Windows-CodeIntegrity/Operational /rd:true /f:text /q:"*[system/eventid=3065 and 3066]"` 查看；伪造微软 Authenticode 签名或自制 catalog 签名并加入本机安全编录数据库都不能绕过该监控。

## 原理

- **Additional LSA Protection**：Windows 8.1 开始为 LSA 提供额外保护，用于防止未受保护的进程读取 LSA 内存和进行代码注入。保护方法是要求加载到 LSA 的任何插件都使用 Microsoft 签名，具体指 catalog 签名且满足 WHQL 认证（不是普通 Authenticode 签名）。
- **AuditLevel=8 审计模式**：在 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe` 新建 DWORD `AuditLevel`，值为 `00000008`，重启系统后生效。系统按审计策略放行签名级别不足的镜像，但把每次事件写入 CodeIntegrity 通道：
  - **Event 3065**：代码完整性检查确定进程（通常是 lsass.exe）试图加载不符合共享段安全要求的特定镜像，但由于设置了系统策略，镜像被允许加载。
  - **Event 3066**：代码完整性检查确定进程（通常是 lsass.exe）试图加载不符合 Microsoft 签名级别要求的特定镜像，但由于设置了系统策略，镜像被允许加载。
- **为什么能发现未签名 LSA 插件**：Password Filter DLL（经 `Lsa\Notification Packages` 由 lsass 加载）、SSP 等注册到 LSA 的 DLL 在加载时要过代码完整性签名级别检查；没有合法 WHQL catalog 签名就会产生 3066。原文明测未签名 Password Filter DLL（`Win32Project3.dll` 以及伪装成 scecli 的 `SCECLI~1.DLL`）时，事件中可见 `\Device\HarddiskVolume1\Windows\System32\lsass.exe` 尝试加载 `\Device\HarddiskVolume1\Windows\System32\Win32Project3.dll` / `SCECLI~1.DLL`（img01、img05）。
- **日志位置与通道**：事件查看器 `Applications and Services Logs\Microsoft\Windows\CodeIntegrity`（img02，来源 CodeIntegrity、事件 ID 3066、级别「信息」）；通道名 `Microsoft-Windows-CodeIntegrity/Operational`，可用 `wevtutil el` 列出日志分类后找到。
- **为什么伪造签名无效（原文 0x05）**：给 Password Filter DLL 添加伪造的微软 Authenticode 签名并修改证书验证机制使其生效，仍无法绕过 Additional LSA Protection 的监控，因为要求的是合法 catalog 签名而非 Authenticode 签名；自己为 Password Filter DLL 制作 catalog 签名并将其加入系统的安全编录数据库，同样无法绕过监控。判断依据是 Microsoft WHQL catalog 信任链。
- **边界**：`AuditLevel=8` 是审计而非阻断——原文总结称未获合法 catalog 签名的 Password Filter DLL 系统能成功检测，但默认不会阻止加载；该通道日志可被管理员用 `wevtutil cl "Microsoft-Windows-CodeIntegrity/Operational"` 清空。

## 触发条件

- 目标为 Windows 8.1 或更新的系统（原文测试环境 Win8.1 x64）。
- 具备管理员权限，能写 `HKLM` 注册表并重启系统以配置审计模式。
- 有签名不满足 Microsoft WHQL catalog 要求的 DLL 被 `lsass.exe` 加载：如 Password Filter DLL（`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Notification Packages`）、SSP 等其他 LSA 插件，或攻击者已植入的未签名 LSA 插件。
- 目的为记录/发现而非阻断（审计模式按系统策略允许加载）。

## 利用步骤

1. 以管理员打开 cmd，写入审计设置（原文命令）：
   ```bat
   REG ADD "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe" /v "AuditLevel" /t REG_DWORD /d "00000008" /f
   ```
2. 重启系统使配置生效。
3. 触发/等待 `lsass.exe` 加载待观察的未签名插件（例如重启时经 `Notification Packages` 加载的 Password Filter DLL），或等待日常登录/业务中产生事件。
4. 事件查看器查看：`事件查看器 → 应用程序和服务日志 → Microsoft → Windows → CodeIntegrity → Operational`，筛选事件 ID 3065/3066（img02 显示 2 条 CodeIntegrity 3066）。
5. 或用命令行查询（原文命令）：
   ```bat
   wevtutil el >1.txt
   wevtutil qe Microsoft-Windows-CodeIntegrity/Operational /rd:true /f:text /q:"*[system/eventid=3065 and 3066]"
   ```
   从 `wevtutil el` 输出中确认日志分类对应的通道名 `Microsoft-Windows-CodeIntegrity/Operational`（原文由 `wevtutil el >1.txt` 找到）。
6. 在事件 Description 中确认操作进程为 `\Device\HarddiskVolume1\Windows\System32\lsass.exe`，尝试加载的镜像是 `\Device\HarddiskVolume...\...\<dll>` 路径（img01 为 `Win32Project3.dll`，img05 为 `SCECLI~1.DLL`），即签名级别不足、按系统策略被允许加载。
7. 测试后用原文补充命令清理日志：
   ```bat
   wevtutil cl "Microsoft-Windows-CodeIntegrity/Operational"
   ```

## PoC

```bat
:: 1) 开启 Additional LSA Protection 审计（Windows 8.1+，管理员，重启生效）
REG ADD "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe" /v "AuditLevel" /t REG_DWORD /d "00000008" /f

:: 2) 重启后查询 CodeIntegrity 通道中的 Event 3065 / 3066
wevtutil el >1.txt
wevtutil qe Microsoft-Windows-CodeIntegrity/Operational /rd:true /f:text /q:"*[system/eventid=3065 and 3066]"

:: 3) 清空审计日志（原文补充；检测方应防止被攻击者执行）
wevtutil cl "Microsoft-Windows-CodeIntegrity/Operational"
```

说明：原文实测为 Win8.1 x64。Event 3066 的 Description 形如 `Code Integrity determined that a process (\Device\HarddiskVolume1\Windows\System32\lsass.exe) attempted to load ... that did not meet the Microsoft signing level requirements. However, due to system policy, the image was allowed to load.`

## 变体与关联

- 强制阻断（非审计）：真正开启 LSA Protection（如 `HKLM\SYSTEM\CurrentControlSet\Control\LSA\RunAsPPL=1` 使 lsass 以 PPL 运行）可阻止未受信代码打开 lsass，见 [[defense-hardening-mimikatz-style-credential-dump-mitigation-checklist]]；本卡是其审计/发现侧的配套配置。
- 配套攻击面：[[pentest-persistence-password-filter-dll-long-unc-trailing-space-shortname-notification-packages]]（Long UNC 尾随空格伪装 Password Filter DLL + Notification Packages 加载，本审计配置可捕获其 Event 3066）；[[pentest-persistence-hook-passwordchangenotify-lsass-plaintext]]、[[pentest-persistence-msvppasswordvalidate-lsass-hook-logon-bypass]]、[[pentest-persistence-lsass-registry-extension-point-dll-load]] 等其他 LSASS 插件/注入路径。
- 绕过边界（原文 0x05）：伪造 Authenticode 签名并改证书校验、自制 catalog 签名加入本地安全编录数据库均无效，仍需合法 WHQL catalog 签名。
- 检测增强：把 CodeIntegrity Operational 日志实时转发到 SIEM/WEF（避免被 `wevtutil cl` 清掉），并结合注册表写入审计。

## 检测与防御

- 检测：监控 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe` 下 `AuditLevel` 的写入，以及 `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` 下 `Notification Packages` 等 LSA 插件注册表项变更；订阅 CodeIntegrity 3065/3066 并告警，重点看 lsass.exe 加载非系统路径 DLL、尾随空格/8.3 短名路径（如 `SCECLI~1.DLL`）或未签名 DLL；Sysmon Event 7 镜像加载作补充。
- 防御：生产环境开启 LSA Protection（RunAsPPL）/Credential Guard；限制管理员权限与对 LSASS 相关注册表的写权限；监控事件日志清理行为并将日志实时外发；确保所有 LSA 插件/密码过滤器 DLL 具备合法 WHQL catalog 签名。
- 响应：出现未签名 LSA 插件 Event 3066 告警时，排查 `Lsa\Notification Packages`、`NTDS\LsaDbExtPt`/`DirectoryServiceExtPt` 等 LSA 插件注册表项及 `System32` 下带尾随空格/短名的可疑文件，清除并轮换相关账号口令。
