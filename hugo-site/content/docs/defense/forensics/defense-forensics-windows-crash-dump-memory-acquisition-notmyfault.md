---
id: defense-forensics-windows-crash-dump-memory-acquisition-notmyfault
title: 应急取证获取 Windows 内存镜像：系统完全内存转储（%SystemRoot%\MEMORY.DMP，重启生效）或 NotMyFault64.exe /crash 触发蓝屏转储，再用 Volatility 查进程/网络/服务/注入/历史
type: scenario
domain: defense
path: defense/forensics
technique: windows-crash-dump-memory-image-acquisition
tags:
- forensics
- memory-dump
- windows
- volatility
- crash-dump
- incident-response
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:52:34+08:00'
  notes: 已对照原文全文与图08（系统属性→高级→启动和故障恢复：写入调试信息=完全内存转储、转储文件=%SystemRoot%\MEMORY.DMP、勾选覆盖任何现有文件）核对：完全内存转储配置+确定后提示重启、NotMyFault64.exe /crash 立即触发蓝屏转储、重启后取 dump 再用 Volatility 做进程/网络/服务/注入/Meterpreter/cmd 历史/IE 历史/启动项/用户/shimcache/userassist/rootkit 隐藏文件/cmdline 分析（原文 2.4.2 列表）均与原文一致；原文未给具体 Volatility 命令，卡片已注明。无作者/厂商名。dedup 候选均为转储后分析卡，非同链，保留。未本地复跑。
url: /docs/defense/forensics/defense-forensics-windows-crash-dump-memory-acquisition-notmyfault/
draft: false
kb_aliases:
- 完全内存转储 取证
- NotMyFault64 /crash
- 蓝屏 内存 dump 获取
- MEMORY.DMP 取证
- Windows 内存镜像获取
---

## 一句话结论

应急取证要在 Windows 主机上拿到内存镜像时，原文给出两条路线：在“系统属性→高级→启动和故障恢复→系统失败”把写入调试信息设为“完全内存转储”（转储文件 `%SystemRoot%\MEMORY.DMP`，确定后提示重启生效），或在管理员命令行运行 Sysinternals `NotMyFault64.exe /crash` 立即触发蓝屏转储；重启后在配置路径取到 dump，再用 Volatility 分析网络连接、进程、服务、驱动模块、DLL、handles、进程注入、Meterpreter、cmd 历史、IE 历史、启动项、用户、shimcache、userassist、rootkit 隐藏文件与 cmdline 等。

## 原理

- **完全内存转储**：包含用户态内存、内核内存与硬件状态的完整镜像，覆盖最全；转储文件位置由“转储文件”字段决定（截图默认 `%SystemRoot%\MEMORY.DMP`），可勾选“覆盖任何现有文件”。
- **配置不是立即生效**：修改“启动和故障恢复”后系统提示需要重启，重启后在下一次系统失败时按配置写出转储。
- **NotMyFault64**：Sysinternals Suite 里的工具，管理员 cmd/PowerShell 运行 `NotMyFault64.exe /crash` 让内核立即崩溃，配合上述转储配置当场得到 dump（无需等下一次自然蓝屏）。
- **为什么选内存**：明文凭据、进程注入、无文件脚本、内存中的网络连接与命令行等都是易失证据，重启即失；磁盘取证与日志分析补足持久化证据。
- **后续分析**：`MEMORY.DMP` 交给 Volatility 做网络连接、进程、服务、驱动模块、DLL、handles、进程注入检测、Meterpreter 检测、cmd 历史、IE 浏览器历史、启动项、用户、shimcache、userassist、部分 rootkit 隐藏文件、cmdline 等分析（原文给出参考链接）。
- **代价**：完全转储体积与物理内存相当；触发蓝屏/重启会中断业务，需评估影响并先固定易失数据（如 `netstat -anob` 输出、进程列表）。

## 触发条件

- 具备目标主机管理员权限，可修改“启动和故障恢复”设置并运行 Sysinternals 工具。
- 主机允许蓝屏/重启（或可接受计划内重启），磁盘空间足以容纳 `MEMORY.DMP`（勾选覆盖现有文件时注意原 dump 会被覆盖）。
- 需要获取内存中的易失证据。

## 利用步骤

1. 先固定易失信息（`netstat -anob`、`tasklist`/Process Explorer 进程与网络、登录会话等，见原文 2.3/2.4）。
2. 方式一：系统属性（计算机属性）→ 高级 → 启动和故障恢复 → 设置 → “写入调试信息”选“完全内存转储”，转储文件 `%SystemRoot%\MEMORY.DMP`，勾选“覆盖任何现有文件”，确定并按提示重启。
3. 方式二：管理员 cmd/PowerShell 执行 `NotMyFault64.exe /crash` 立即触发蓝屏转储。
4. 重启后在配置位置取 `MEMORY.DMP`，复制到分析机（校验哈希）。
5. 用 Volatility 加载镜像：网络连接、进程、服务、驱动、DLL、handles、注入、Meterpreter、cmd 历史、IE 历史、启动项、用户、shimcache、userassist、隐藏文件/rootkit、cmdline。
6. 与磁盘取证、事件日志（System 1001 BugCheck）交叉形成时间线。

## PoC

```text
# 方式一（原文截图：系统属性→高级→启动和故障恢复→系统失败）
#   写入调试信息：完全内存转储
#   转储文件：%SystemRoot%\MEMORY.DMP
#   勾选：覆盖任何现有文件

# 方式二（管理员 cmd / PowerShell，Sysinternals Suite）
NotMyFault64.exe /crash
```

无其它 PoC（原文未给出命令输出或 Volatility 具体命令）。

## 变体与关联

- **变体**：只取单进程内存可用 ProcDump、任务管理器“创建转储文件”或 `comsvcs.dll MiniDumpW`（见 [[pentest-privilege-escalation-comsvcs-minidump-bof-lsass-dump]]）；整机内存用蓝屏转储。
- **关联**：转储后的分析见 [[defense-forensics-volatility3-secondary-dump-process-memmap-dll-dumpfiles]]、[[defense-forensics-memprocfs-mount-findevil-timeline]]。
- **边界**：生产主机蓝屏中断业务；启用 BitLocker 等场景取 dump 前先确认密钥与解密条件。

## 检测与防御

- **检测**：System 日志出现 BugCheck 事件 1001 与异常关机记录、`%SystemRoot%\MEMORY.DMP` 时间戳变化，说明有人触发过转储/蓝屏；结合操作者命令历史与 `NotMyFault64.exe` 执行记录（EDR/Shimcache/Prefetch）核实。
- **防御/合规**：限制管理员权限；转储文件按敏感数据处理（可能含明文凭据），流转需加密与访问控制。
- **取证注意**：先易失后非易失；镜像哈希留证；分析机隔离。
