---
id: defense-incident-response-petya-variant-ransomware-behavior-chain
title: Petya 新变种勒索行为链：CVE-2017-0199 RTF 邮件投递 → MS17-010/弱口令横向；DLL 提权、DeviceIOControl 覆写 MBR 伪装 CHKDSK 勒索、RSA+AES 加密、释放 PsExec（dllhost.dat）与 wevtutil 清日志
type: scenario
domain: defense
path: defense/incident-response
technique: petya-variant-ransomware-behavior-chain
tags:
- ransomware
- petya
- mbr
- bootkit
- ms17-010
- cve-2017-0199
- psexec
- wevtutil
- rsa
- aes
- lateral-movement
- ttp
- incident-response
cve: []
affected_versions: Windows XP 及以上（原文：影响操作系统）
severity: critical
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1513
  verified_at: '2026-12-22T07:43:57+08:00'
  notes: 已对照原文全文核对：CVE-2017-0199 RTF 附件→Downloader→MS17-010/弱口令传播、SeShutdown/SeDebug/SeTcb 权限请求、WMI 加载与自删、DeviceIOControl 改写 MBR 伪装 CHKDSK、计划任务强制关机、RSA+AES（Microsoft Enhanced RSA and AES Cryptographic Provider）硬编码公钥、dllhost.dat 即 PsExec 且 445/135/139 传输、wevtutil 清日志均与原文一致；原文外链截图未下载，卡片未依赖截图细节；无 PoC 已如实标注，confidence=medium 合理；affected_versions 取自原文「影响操作系统：Windows XP及以上版本」，表述合规；厂商名、人名、受害机构名单、国家列表与真实 IOC 均未入卡；dedup 仅自匹配，无同链重复。
url: /docs/defense/incident-response/defense-incident-response-petya-variant-ransomware-behavior-chain/
draft: false
kb_aliases:
- Petya 勒索软件分析
- Petya 行为链
- 必加勒索软件
- Petya MBR 勒索
- 伪造 CHKDSK 勒索界面
- Petya 变种传播机理
- dllhost.dat PsExec
- Petya 应急响应
---

## 一句话结论

2017 年 6 月爆发的新变种 Petya 是「邮件 + 下载器 + 蠕虫」组合传播的勒索软件：用 CVE-2017-0199 的 RTF 邮件附件释放 Downloader 拉取母体，再靠 MS17-010（永恒之蓝）漏洞与系统弱/空口令横向扩散；勒索模块为 DLL，提权后经 WMI 等方式加载，用 `DeviceIOControl` 改写第一块物理磁盘 MBR 写入勒索界面代码、加计划任务强制关机，重启后先伪装 CHKDSK 界面再显示勒索信，同时用 RSA+AES 加密 `C:\Windows` 之外的磁盘文件，并释放改名为 `dllhost.dat` 的 PsExec 做远程执行、用 `wevtutil` 清除日志。

## 原理

- **组合传播（原文「传播机理」）**：疑似先用 CVE-2017-0199 漏洞的 RTF 格式邮件附件投递 → 释放 Downloader 获取病毒母体形成初始扩散节点 → 通过 MS17-010 漏洞与系统弱口令传播；初步分析其可能具有感染域控制器后提取域内机器口令的能力。原文认为「邮件/下载器/蠕虫」组合使内网穿透能力比 WannaCry（魔窟）更强。
- **勒索模块（DLL）行为链（原文「勒索模块分析」）**：
  - **提权**：加载后请求 `SeShutdownPrivilege`（关闭计算机）、`SeDebugPrivilege`（调试/修改其他进程内存）、`SeTcbPrivilege`（与内核等同的权限）。
  - **加载与自删**：遍历进程列表查询特定进程是否存在；把自身文件内容读入内存后删除该文件；支持多种加载方式（如 WMI 加载）。
  - **改写 MBR**：通过 `DeviceIOControl` 获取磁盘信息后，向第一块物理磁盘写入用于显示勒索信息的代码；同时添加计划任务（以命令行方式加入「关机」），等待一段时间后强制关机。用户重启后在伪造的 CHKDSK 界面之后显示勒索信息界面，系统无法正常进入——把加密过程伪装成系统卷磁盘检查。
  - **加密**：使用微软加密库（RSA + AES，Microsoft Enhanced RSA and AES Cryptographic Provider），公钥硬编码在程序中；除 `C:\Windows` 目录外，所有盘符下所有文件夹的文件均被加密，加密后不修改原文件名和扩展名（受害文件仅内容被换）。
  - **横向执行**：释放名为 `dllhost.dat` 的文件，即微软 Sysinternals 工具集中的 PsExec，用于在远程机器上执行命令；控制端与被控端通过 445（Windows 2000）/ 135 或 139 端口传输。
  - **清日志**：使用 Windows 自带 `wevtutil` 工具清除事件日志。
- **影响面**：影响 Windows XP 及以上版本。
- **原文保留点**：该变种当前版本是否能完成「全盘加密」原文分析组尚在验证；早期版本只加密 MBR 与磁盘分配表；事件不能完全排除是单纯经济目的的恶意代码攻击，亦不能直接判断是针对特定地区的定向攻击。

## 触发条件

- 目标为 Windows XP 及以上主机，未打 CVE-2017-0199 与 MS17-010 补丁，存在空口令/弱口令，且开放 445/135/139 端口。
- 用户打开带恶意 RTF 附件的邮件触发 CVE-2017-0199（初始入口）。
- 样本能以足够权限运行（可请求 SeTcbPrivilege 等并写物理磁盘 MBR、创建计划任务），WMI 服务未禁用。
- 同网段存在弱口令或未打 MS17-010 的机器（横向扩散前提）。

## 利用步骤

说明：以下为原文对样本行为链的复原（恶意代码自身的执行顺序），非攻击者手工 PoC。

1. **初始投递**：发送带 CVE-2017-0199 RTF 附件的邮件；附件触发后释放 Downloader 拉取勒索母体，形成初始扩散节点。
2. **提权加载**：母体加载勒索 DLL（示例为经 WMI 加载），请求关机/调试/内核权限，并读取自身到内存后自删。
3. **改写 MBR**：`DeviceIOControl` 取磁盘信息，把显示勒索信息的代码写入第一块物理磁盘。
4. **强制关机**：添加计划任务执行关机命令，等待一段时间后强制重启。
5. **重启勒索**：开机出现伪造 CHKDSK 界面后显示勒索信息界面，系统无法正常进入；期间按 RSA+AES 加密除 `C:\Windows` 外所有磁盘文件（保持原文件名和扩展名）。
6. **横向扩散**：释放 `dllhost.dat`（PsExec），经 445/135/139 对远端主机执行命令，结合 MS17-010 漏洞与弱/空口令继续传播。
7. **清痕**：用 `wevtutil` 清除系统事件日志。

## PoC

无 PoC：原文为威胁分析与应急响应报告，只给出行为描述与命令/代码截图（截图链接所在站点未随文下载）；文中未提供可直接运行的样本命令或代码。

## 变体与关联

- 关联：[[defense-incident-response-wannacry-behavior-chain-attack-mapping]]（同为 MS17-010 横向的勒索软件行为链与 ATT&CK 映射；WannaCry 以删除卷影/服务持久化/双层密钥为主，Petya 的差异是覆写 MBR + 伪装 CHKDSK 使系统无法启动）。
- 关联：[[defense-incident-response-ransomware-family-fingerprint-triage]]、[[defense-incident-response-ransomware-pre-encryption-cleanup]]、[[defense-incident-response-ransomware-post-encryption-sdelete-wipe-cleanup]]（勒索软件分诊与加密前后处置）。
- 关联：[[pentest-initial-access-cve-2017-0199-rtf-office-word-hta-metasploit-swaks-delivery]]、[[pentest-initial-access-cve-2017-0199-xls-ole-link-hta-delivery]]（CVE-2017-0199 投递手法卡）。
- 关联：[[code-analysis-reverse-windows-smb-worm-port-marker-ms17-010-psexec-autospread]]（SMB 蠕虫经 MS17-010 + PsExec 自动传播的样本分析卡）。
- 边界：主机会话若已禁用 WMI、打了 MS17-010/CVE-2017-0199 补丁、无弱口令且禁止 SMB 互访，则该传播链与横向链受限；MBR 被改写后常规杀软已无法运行，需从外部介质/重装处置。

## 检测与防御

- **防御**：及时打 MS17-010 与 CVE-2017-0199 补丁；禁用 WMI 服务；更改空口令与弱口令为高强度口令；警惕不明 RTF 附件与链接；开启 Windows 自动镜像/备份；利用蠕虫免疫工具。
- **检测**：MBR/引导扇区被改写、重启后出现伪造 CHKDSK 界面的异常；计划任务中出现关机命令（如 shutdown）；`wevtutil` 清日志行为；出现 `dllhost.dat` 进程或 Sysinternals PsExec 服务/管道痕迹；445/135/139 异常连接与 WMI 远程加载；大量文件在保留原扩展名的情况下被改写。
- **处置**：无重要文件建议重装系统并更新补丁；有备份可尝试用系统镜像恢复；等待后续解密工具；排查域控口令是否被提取并改密。
