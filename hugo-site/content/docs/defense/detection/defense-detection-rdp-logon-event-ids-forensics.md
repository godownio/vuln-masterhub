---
id: defense-detection-rdp-logon-event-ids-forensics
title: RDP 远程登录的 Windows 日志指纹：Security 4624（登录类型 10/12）/4648/4778/4779 + TerminalServices-RemoteConnectionManager Operational 1149/21/24/25
type: scenario
domain: defense
path: defense/detection
technique: rdp-logon-event-ids-forensics
tags:
- detection
- windows
- rdp
- event-log
- incident-response
- logon-type
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:52:31+08:00'
  notes: 已对照原文全文与图02（auditpol 输出：登录/注销成功、特殊登录成功）核对：Security 4624/4648/4778/4779、RemoteConnectionManager Operational 1149/21/24/25、登录类型 10 RemoteInteractive 与 12 CachedRemoteInteractive 专属 RDP、其余登录类型 2-13 含义、日志位置 winevt\Logs\*.evtx、Get-WinEvent 命令均与原文一致；无作者/厂商名。dedup 候选（RDP 隧道检测、LogParser 溯源、源网关 SNAT 等）非同链，保留。未本地复跑。
url: /docs/defense/detection/defense-detection-rdp-logon-event-ids-forensics/
draft: false
kb_aliases:
- RDP 登录事件 4624 4648 4778 4779
- RemoteConnectionManager 1149
- 登录类型 10 RemoteInteractive
- RDP 日志取证
- 4624 登录类型 12 CachedRemoteInteractive
---

## 一句话结论

排查 RDP 远程登录时，在 Security.evtx 看 4624（账户成功登录）、4648（使用明文凭证尝试登录）、4778（重新连接到一台 Windows 主机的会话）、4779（断开到一台 Windows 主机的会话），并以登录类型 10（RemoteInteractive）/ 12（CachedRemoteInteractive）确认走的是 RDP；再到“应用程序和服务日志→Microsoft→Windows→TerminalServices→RemoteConnectionManager→Operational”看 1149（用户认证成功）、21（会话登录成功）、24（会话已断开连接）、25（会话重新连接成功）。

## 原理

- **RDP 登录会在源主机与目的主机都生成相应事件**，因此两端都可取证。
- **登录类型 10/12 专属于 RDP**：10 = RemoteInteractive（使用终端服务或远程桌面连接登录）；12 = CachedRemoteInteractive（与 RemoteInteractive 相同，内部用于审计目的）。其余类型如 2 Interactive、3 Network、4 Batch、5 Service、7 Unlock、8 NetworkCleartext、9 NewCredentials、11 CachedInteractive、13 CachedUnlock 可用来区分本地/网络/服务等登录方式。
- **Security.evtx 关键事件**：4624 账户成功登录；4648 使用明文凭证尝试登录；4778 会话重连；4779 会话断开。
- **RemoteConnectionManager Operational 日志**：1149 用户认证成功；21 远程桌面服务会话登录成功；24 会话已断开连接；25 会话重新连接成功。该日志与 Security 4624 互补，可用于确认连接成功与否。
- **审计前提**：用 `auditpol /get /category:*` 确认“登录/注销”等审核策略开启（原文截图：登录/注销 成功、注销 成功、特殊登录 成功），否则事件可能缺失。
- **日志位置**：Vista/7/10/Server2008+ 为 `%SystemRoot%\System32\winevt\Logs\*.evtx`（2000/XP/2003 为 `%SystemRoot%\System32\Config\*.evt`）；可用事件查看器 `eventvwr.msc` 或 `Get-WinEvent -FilterHashtable @{LogName='Security';ID='4624'}` 查询。

## 触发条件

- 目标主机开启了登录审核（登录/注销成功审核等）并保留 Security 与 TerminalServices-RemoteConnectionManager Operational 日志。
- 攻击者或运维通过 RDP 登录过该主机（源/目的主机均可能有事件）。
- 需要有权限读取 Security 日志（管理员）。

## 利用步骤

> 以下为防御方/取证方排查步骤。

1. `auditpol /get /category:*` 确认登录审核策略开启。
2. 从 Security.evtx 筛 4624，逐条展开“登录信息→登录类型”，挑出类型 10/12 的记录，记下账户、源 IP、时间。
3. 查同一时间段的 4648（明文凭证尝试登录）、4778（会话重连）、4779（会话断开）对齐时间线。
4. 打开 RemoteConnectionManager/Operational 日志，查 1149、21、24、25，确认认证成功/会话登录/断开/重连。
5. 将 RDP 登录时间与进程创建、文件落地、其他日志事件关联，确定攻击时段与后续行为。

## PoC

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';ID='4624'}
# 事件属性里看 登录类型 = 10（RemoteInteractive）或 12（CachedRemoteInteractive）
# 再查 4648 / 4778 / 4779
# 日志：应用程序和服务日志 -> Microsoft -> Windows -> TerminalServices -> RemoteConnectionManager -> Operational
# 事件 ID：1149 用户认证成功 / 21 会话登录成功 / 24 会话断开 / 25 会话重连成功
```

```text
auditpol /get /category:*
```

## 变体与关联

- **关联**：隧道化/端口转发 RDP 的检测见 [[defense-detection-rdp-tunnel-snort-hosts-artifacts]]（LocalSessionManager EID 21/25、4624 Type 10 源 IP 为 127.x）；登录事件批量溯源见 [[defense-incident-response-logparser-security-evtx-logon-traceback]]；SID/时间线关联见 [[defense-forensics-windows-sid-correlation-timeline]]。
- **变体**：RemoteConnectionManager 之外，TerminalServices-LocalSessionManager/Operational 也有 21/25 等会话事件，可与本卡的事件互相印证。
- **边界**：未开启审核或日志被清除时事件缺失；需结合 `auditpol` 与实际日志判断。

## 检测与防御

- **检测**：4624 登录类型 10/12 突增、非常规来源 IP、非工作时段登录；同一来源先失败后成功的 RDP 尝试；4778/4779 短时间反复；1149 认证来源异常。
- **防御**：RDP 不对公网暴露（VPN/跳板），启用 NLA 与 MFA，限制来源 IP，强口令；开启并集中采集 Security 与 TerminalServices-RemoteConnectionManager 日志。
