---
id: code-analysis-reverse-windows-pegasus-domain-replication-smb-admin-share-wmi-seeded-dropper
title: Pegasus 银行木马域内复制链：NetServerEnum 枚举域主机 + SMB IPC$/ADMIN$ 验凭据 + 读 %windir% 样本 exe 前 4KB PE 头判架构，机名种子生成 8-15 位十六进制名 RSE dropper 经 WMI 远程执行并由命名管道送入 binpack，事后覆写/改名/删除自清
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pegasus-domain-replication-netbios-smb-wmi-seeded-dropper-pipe
tags:
- windows
- malware-analysis
- pegasus
- buhtrap
- banking-trojan
- lateral-movement
- smb
- admin-share
- wmi
- named-pipe
- process-hollowing
- anti-forensics
- reverse-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:23:16+08:00'
  notes: 已对照原文及 11 张截图片核对：NetServerEnum2 枚举、Tree Connect IPC$/ADMIN$ 验凭据、读 notepad.exe/regedit.exe 前 4096 字节判架构（原文正文 notepad、截图 regedit 已注）、机名种子随机名 RSE dropper 经 WMI 启动、FSCTL_PIPE_WAIT 管道送 binpack、覆写/改名/删除自清与截图一致；固定 IOC 与来源团队名已匿名；未复现。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pegasus-domain-replication-smb-admin-share-wmi-seeded-dropper/
draft: false
kb_aliases:
- Pegasus 域复制
- Pegasus 横向移动 SMB ADMIN$
- NetServerEnum 域主机枚举
- WNetOpenEnum WNetEnumResource 网络枚举
- RSE dropper 机名种子
- SMB 读 notepad.exe 判架构
- WMI 远程执行 dropper
- 命名管道 binpack 注入
- 进程镂空 svchost 五模块结构
---

## 一句话结论

Pegasus 感染后枚举域内主机（NetServerEnum + WNetOpenEnum/WNetEnumResource），用窃取的凭据尝试 SMB 登录 IPC$ 与 ADMIN$（IPC$ 通、ADMIN$ 不通即判凭据无效），读取 %windir% 下样本 exe（原文正文为 notepad.exe，抓包截图为 regedit.exe）的前 4KB PE 头判断目标架构，向 ADMIN$ 写入约 10KB、文件名由目标机名作种子生成的 8–15 位十六进制随机名 RSE dropper，优先经 WMI（比 SCM 日志少）远程启动；dropper 在命名管道上监听接收 binpack 并转入 shellcode，随后按随机数据覆写→清零→改名→删除清理 dropper 文件，再开始下一轮复制。

## 原理

- **模块结构**：InstallerExe 用进程镂空（process hollowing）把主模块注入 svchost.exe；主模块启动五个并行件——域复制、Mailslot Listener（广播窃取的凭据）、Pipe Server Listener（管道名由计算机名派生，用于发现同网 Pegasus 拷贝并通信）、基于 Mimikatz 的 LoginPasswords（每隔几分钟转储内存凭据）、NetworkConnectivity（C&C）；启动代码可见 `pwInitPipeServerAsync(...)`、`mwInitMailslotServer(...)`、`cmStartupNetworkBroadcaster()`。
- **发现**：`NetServerEnum`（依赖 Browser 服务）和 `WNetOpenEnum`/`WNetEnumResource` 列出域主机；随后逐台验证是否已被感染——用生成的管道名每 200ms 轮询一次、重复 20 次以上（原文列为 Pegasus 存在指标之一）。未感染则进入复制。
- **凭据与 SMB**：用已窃取的凭据登录目标 `IPC$` 和 `ADMIN$`（%windir% 的共享别名）；IPC$ 可访问而 ADMIN$ 不可访问即判定该账号权限不足，把凭据标记为无效。
- **判架构**：读 %windir% 下 notepad.exe（抓包截图里是 regedit.exe）的前 4KB 按 PE 头确定体系结构；Windows Server 2012 的 notepad.exe 只存在于 %windir%\System32，找不到就无法感染该服务器，即使有管理员凭据——原文建议改用 regedit.exe 更可靠（截图即显示 Create/Read regedit.exe Len:4096 Off:0）。
- **RSE dropper**：约 10KB 的 Remote Service Exe dropper；名称随机生成，8–15 个十六进制字符，随机数用目标计算机名作种子，重启后名称不变，避免 %windir% 下出现多个 Pegasus 拷贝造成混淆；写入后还要检查完整性、确认杀软未删除。
- **执行方式**：优先用 Windows Management Instrumentation（WMI）远程创建，也支持 Service Control Manager（SCM）但日志痕迹更多故非首选；源码显示作者还打算远程 WSH、远程 PowerShell、计划任务，RDP 执行模块在开发中。
- **载荷交付**：dropper 启动后在命名管道上检查/开始监听（截图 `Ioctl FSCTL_PIPE_WAIT` → Create → Write Len:4096），主控经明文管道下载 binpack；binpack 开头是 561 字节的 `SHELLCODE_CONTEXT`，dropper 随后把控制权交给 shellcode 模块。单向通信（如投递 binpack）不加密。
- **清理痕迹**：镂空注入使磁盘不保留 InstallerExe/RSE dropper 拷贝；若 dropper 仍在，按"随机数据覆写→全零覆写→改名→删除"处理（SMB2 截图为 Write 10240 字节 → `FILE_RENAME_INFO` 改名随机 exe → `FILE_DISPOSITION_INFO` 删除，再 Create 原名返回 `STATUS_OBJECT_NAME_NOT_FOUND`）。成功后域复制重新开始。

## 触发条件

- 已感染主机，且已通过 LoginPasswords 或 mailslot 广播拿到域内有效凭据。
- 目标 445/SMB 可达、凭据对 ADMIN$ 有写权限；域内主机可被 NetServerEnum/WNet 枚举（Browser 服务或等价机制可用）。
- 目标 %windir% 有用于判架构的 exe（notepad.exe；Server 2012 上缺失会阻断复制）；WMI 或 SCM 可远程创建进程。
- dropper 未被 AV 删除（原文会检查 dropper 是否还在）。

## 利用步骤

1. 用 NetServerEnum / WNetOpenEnum+WNetEnumResource 列出域内主机。
2. 对每台主机用已窃取凭据 SMB Tree Connect `\\host\IPC$` 与 `\\host\ADMIN$`；ADMIN$ 失败即把该凭据判为无效。
3. 打开 `%windir%\notepad.exe`（或 regedit.exe）读前 4KB，按 PE 头选 x86/x64 模块；读不到则放弃该目标。
4. 以目标机名作种子生成 8–15 位十六进制文件名，向 ADMIN$ 写入 ~10KB RSE dropper。
5. 经 WMI 远程启动 dropper（备选 SCM）；dropper 监听命名管道等待 binpack。
6. 通过明文命名管道写入 binpack（含 561 字节 SHELLCODE_CONTEXT），转入 shellcode 模块执行。
7. 按覆写/清零/改名/删除清理 dropper，再继续下一台主机。

## PoC

原文未给代码，给出的是 SMB 级抓包序列（可作复现/检测特征）：

```text
SMB1: Get Backup List -> NetServerEnum2 Request (Workstation / Server) -> 主机列表
SMB:  Tree Connect \\DC\IPC$        (成功)
SMB:  Tree Connect \\DC\ADMIN$      (成功与否决定凭据是否有效)
SMB:  Create/Read regedit.exe (或 notepad.exe) Len:4096 Off:0     # PE 头判架构
SMB:  Create 6EB535921.exe -> Write Len:10240 -> Flush -> Close    # RSE dropper，9 位十六进制名
SMB2: Ioctl FSCTL_PIPE_WAIT Pipe:3A61A8140A69ECC17B03 -> Create -> Write Len:4096   # 管道送 payload
SMB2: SetInfo RENAME 6EB535921.exe -> yqxtgfbd1.exe -> SetInfo DISPOSITION_INFO    # 改名 + 删除
      Create 6EB535921.exe -> STATUS_OBJECT_NAME_NOT_FOUND        # 清理完成
```

## 变体与关联

- 同篇同族：[[code-analysis-reverse-windows-pegasus-mailslot-credential-broadcast-xor-envelope]]（邮槽凭据广播，凭据来源之一）、[[code-analysis-reverse-windows-pegasus-c2-buildchain-hash-des-cbc-egress-working-hours]]（C&C 加密与出网探测）、[[code-analysis-reverse-windows-pegasus-cmd-exe-movefileexw-payment-hook]]（cmd.exe 中 hook `MoveFileExW` 截获支付文件的 mod_KBRI 模块）。
- 管道对等通信：管道名由机器名与结构派生使客户端/服务端一致；双向数据用 NetMessageEnvelope（SHA1 校验 + XOR），带 `PMI_SEND_QUERY`/`PMI_CHECK_STATUS_QUERY` 查询 ID；未连外网的机器可借有外网的感染机中转。
- 同类"服务式横向投放"对照：同目录银行木马样本分析卡（DanaBot/Ursnif/Emotet 等）可作加载器侧参考。

## 检测与防御

- **网络**：域主机被 `NetServerEnum2` 批量枚举后紧接 `\\host\ADMIN$` Tree Connect、随机十六进制名 exe 写入（10240 字节）、管道 `FSCTL_PIPE_WAIT`/4096 字节写入等序列；原文给出了 Suricata 特征（公开的 Suricata 规则仓库，suricata-update 可自动拉取）。
- **主机**：WMI 远程创建进程、ADMIN$ 下随机名小 exe 的创建/改名/删除、svchost 进程镂空、对同一管道名每 200ms 轮询 20 次以上。
- **防御**：限制 SMB ADMIN$/IPC$ 与 WMI 远程访问、禁用非必要 Browser 服务、凭据分层隔离、对随机十六进制名服务程序的创建与删除告警、监控 WMI 横向执行。
