---
id: code-analysis-reverse-windows-zombieboy-miner-worm-eternalblue-doublepulsar-chain
title: ZombieBoy 挖矿蠕虫投放与传播链：EternalBlue/DoublePulsar 植入首个 dll → 123.exe 下载 Themida 加壳 64.exe 释放 70+ 文件到 C:\Windows\IIS，WinEggDrop 扫 445 + DoublePulsar 装 SMB/RDP 后门横向并跑 XMRIG
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: zombieboy-miner-worm-eternalblue-doublepulsar-spread-chain
tags:
- malware-analysis
- windows
- worm
- cryptominer
- xmrig
- eternalblue
- doublepulsar
- ms17-010
- smb
- rdp
- lateral-movement
- themida
- wineggdrop
- cve-2017-9073
cve:
- CVE-2017-0143
- CVE-2017-0146
- CVE-2017-9073
severity: critical
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:22:03+08:00'
  notes: 已对照原文与 img01/02/03 核对（流程图、ZombieBoyTools/DoublePulsar 模块参数 Protocol SMB/RDP、TargetPort 445）；CVE-2017-0143/0146/9073 与原文一致；真实域名/IP 已去活（posthash[.]org、hashnice[.]org、3222[.]net），钱包地址按原文保留为 IOC；无来源/作者名；无 affected_versions
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-zombieboy-miner-worm-eternalblue-doublepulsar-chain/
draft: false
kb_aliases:
- ZombieBoy
- ZombieBoyTools
- 挖矿蠕虫传播链
- WinEggDrop 445 扫描
- EternalBlue DoublePulsar 多模块投放
- XMRIG 门罗币挖矿模块
---

## 一句话结论

ZombieBoy 是通过漏洞利用传播的加密货币挖矿蠕虫：先用 EternalBlue/DoublePulsar（配套工具 ZombieBoyTools，简体中文 GUI）远程植入首个 dll，再从 HFS 分发服务器下载 123.exe 落为 `C:\%WindowsDirectory%\sys.exe`；123.exe 下载 Themida 加壳的 64.exe 释放 70+ 文件到 `C:\Windows\IIS`（含 XMRIG、漏洞利用与 CPUInfo.exe 副本），用 WinEggDrop 扫 445 端口并用 DoublePulsar 装 SMB/RDP 后门继续传播，同时跑 XMRIG 挖门罗币。

## 原理

- **分发设施**：多个 HFS（HTTP 文件服务器）在 443 端口提供 payload：`ca.posthash[.]org:443/`、`sm.posthash[.]org:443/`、`sm.hashnice[.]org:443/`；另有 C2 `dns.posthash[.]org`。
- **利用的漏洞**：CVE-2017-9073（Windows XP / Server 2003 的 RDP 漏洞）、CVE-2017-0143 与 CVE-2017-0146（SMB）。
- **安装链（原文流程图 img01）**：
  1. 攻击者侧用 ZombieBoyTools（img02，简体中文界面，含 Eternalblue 与 Doublepulsar 两个模块；DoublePulsar 模块参数有 TargetIP、TargetPort、Protocol，Protocol 可选 SMB 或 RDP，见 img03）执行 EternalBlue/DoublePulsar，远程安装并加载恶意软件首个 dll；
  2. 首个 dll 从 `ca.posthash[.]org:443` 下载 123.exe，保存为 `C:\%WindowsDirectory%\sys.exe` 后执行；
  3. 123.exe 从分发服务器下载 64.exe，保存为 boy.exe 并执行；同时释放并执行 74.exe（保存为 `C:\Program Files(x86)\svchost.exe`，形态像 Gh0stRAT）与 84.exe（保存为 `C:\Program Files(x86)\StormII\mssta.exe`，RAT 形态）两个模块。
- **64.exe（传播 + 挖矿模块）**：
  - 反分析：Themida 加壳；运行前检测是否虚拟机，在虚拟机中不运行；
  - 在 `C:\Windows\IIS` 释放 70 多个文件，其中包括 XMRIG 挖矿机、漏洞利用程序和一个名为 CPUInfo.exe 的副本；
  - 连接 `ip.3222[.]net` 获取受害者主机 IP；
  - 用 WinEggDrop 扫描网络找开放 445 端口的目标，再用获取的 IP 与本地 IP 传播；
  - 用 DoublePulsar 安装 SMB 后门与 RDP 后门；
  - 运行 XMRIG 挖门罗币：按已知钱包地址估算算力约 43 KH/s，约合每月 1000 美元；原文称已不再使用 minexmr.com 矿池；同时从受害者主机收集系统架构等信息。
- **模块链总览**：123.exe → { 64.exe/boy.exe（传播 + 挖矿）；74.exe → NetSyst96.dll（Gh0stRAT 型远控）；84.exe → Loader.dll（RAT）}。后两者是独立模块，见「变体与关联」。

## 触发条件

- 目标 Windows 主机开放 445（SMB）或 3389（RDP）且未修补 MS17-010 / CVE-2017-9073 等漏洞；XP/Server 2003 方向用 CVE-2017-9073；
- 被植入主机能出网访问 `ca.posthash[.]org` / `sm.posthash[.]org` / `sm.hashnice[.]org` 的 443 端口以及 `ip.3222[.]net`；
- 64.exe 检测到虚拟机环境会不运行，需真实主机或可通过检测的环境；
- 内网 445 端口互通（WinEggDrop 扫描与 DoublePulsar 投递依赖）。

## 利用步骤

1. 攻击者用 ZombieBoyTools 的 Eternalblue 模块 + Doublepulsar 模块（Protocol 选 SMB 或 RDP，TargetPort 445）对可达主机发起利用，植入并加载首个 dll；
2. 首个 dll 从 `ca.posthash[.]org:443` 下载 123.exe → `C:\%WindowsDirectory%\sys.exe` 并执行；
3. 123.exe 下载 64.exe → boy.exe 并执行，同时释放 74.exe 与 84.exe（见关联卡）；
4. 64.exe 经 Themida 脱壳后检查虚拟机；通过检测则在 `C:\Windows\IIS` 释放 70+ 文件（XMRIG、漏洞利用、CPUInfo.exe 副本）；
5. 64.exe 访问 `ip.3222[.]net` 得到受害者公网 IP；用 WinEggDrop 扫 445；对开放端口的目标用 DoublePulsar 装 SMB/RDP 后门，并结合本地与公网 IP 继续传播；
6. XMRIG 启动挖门罗币，收益进入攻击者钱包；64.exe 同时收集系统架构等信息。

## PoC

无 PoC（原文为样本分析，未给出可执行利用代码；仅给出 HFS 分发地址、C2 域名与两个门罗币钱包地址，见「检测与防御」IOC）。

## 变体与关联

- 同族模块卡：`code-analysis-reverse-windows-zombieboy-netsyst96-gh0st-svchost-service-marktime-vbs-cleanup`（74.exe / NetSyst96.dll Gh0stRAT 变种的伪 svchost.exe 服务持久化与 VBS 清理）、`code-analysis-reverse-windows-zombieboy-loader-dll-memory-decrypt-service-info-collection-c2`（84.exe / Loader.dll 的服务自启与主机画像回传）。
- 与 KB 既有 MS17-010 蠕虫卡 `code-analysis-reverse-windows-smb-worm-port-marker-ms17-010-psexec-autospread` 对比：那条卡是 SMB 弱口令 PsExec + smb_pwn + 65533 端口标记去重；本卡是 EternalBlue/DoublePulsar 投放多模块 + WinEggDrop 445 扫描 + XMRIG 挖矿，触发与过程不同。
- 与 `pentest/lateral-movement` 下的 MS17-010 / DoublePulsar 利用卡互补：这里给出的是恶意软件把 EternalBlue/DoublePulsar 打包成工具（ZombieBoyTools）并串联后续模块的完整投放方式。
- 原文称 ZombieBoy 仍在持续更新，每天都能发现新样本，分发域名与 C2 会变化。

## 检测与防御

- **漏洞面**：及时打 MS17-010（CVE-2017-0143/0146 等）与 CVE-2017-9073 补丁；不对公网开放 445/3389。
- **进程与文件（原文清理清单）**：结束 123.exe、64.exe、74.exe、84.exe、CPUinfo.exe、N.exe、S.exe 以及不在 `C:\Windows\System32` 的 svchost.exe；删除注册表 `SYSTEM/CurrentControlSet/Services/Dazsks Fsdgsdf`、`SYSTEM/CURRENTCONTROLSET/SERVICES/ANqiki cmsuuc`；删除文件 `C:\%WindowsDirectory%\sys.exe`、`C:\windows\%system%\boy.exe`、`C:\windows\IIS\cpuinfo.exe`、`C:\Program Files(x86)\svchost.exe`、`C:\Program Files\AppPatch\mysqld.dll`、`C:\Program Files(x86)\StormII\mssta.exe`、`C:\Program Files(x86)\StormII\*`。
- **主机侧迹象**：`C:\Windows\IIS` 出现 70+ 异常文件（含 XMRIG、CPUInfo.exe）、`Program Files (x86)\StormII\` 目录、`AppPatch\mysqld.dll` 等非预期文件；服务 ImagePath 指向不在 System32 的 svchost.exe 或 `StormII\mssta.exe`。
- **网络 IOC**：HFS `ca.posthash[.]org:443`、`sm.posthash[.]org:443`、`sm.hashnice[.]org:443`；C2 `dns.posthash[.]org`；IP 获取 `ip.3222[.]net`；XMRIG 矿池 stratum 流量。
- **钱包 IOC（原文列出的两个门罗币钱包地址）**：
  ```
  42MiUXx8i49AskDATdAfkUGuBqjCL7oU1g7TsU3XCJg9Maac1mEEdQ2X9vAKqu1pvkFQUuZn2HEzaa5UaUkMMfJHU5N8UCw
  49vZGV8x3bed3TiAZmNG9zHFXytGz45tJZ3g84rpYtw78J2UQQaCiH6SkozGKHyTV2Lkd7GtsMjurZkk8B9wKJ2uCAKdMLQ
  ```
