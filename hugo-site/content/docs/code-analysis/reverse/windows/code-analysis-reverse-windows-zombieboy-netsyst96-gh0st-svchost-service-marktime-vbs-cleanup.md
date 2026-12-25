---
id: code-analysis-reverse-windows-zombieboy-netsyst96-gh0st-svchost-service-marktime-vbs-cleanup
title: ZombieBoy 的 Gh0stRAT 变种 NetSyst96.dll 持久化与自清理：74.exe 下载 dll 为 AppPatch\mysqld.dll → 复制自身为 Program Files (x86)\svchost.exe 注册服务 ANqiki cmsuucs + MARKTIME → CreateToolhelp32Snapshot 发现多个 svchost.exe 时生成 VBS 删除多余进程
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: zombieboy-netsyst96-gh0st-svchost-service-marktime-vbs-cleanup
tags:
- malware-analysis
- windows
- rat
- gh0st
- persistence
- windows-service
- svchost-masquerade
- marktime
- vbscript
- process-enumeration
- desktop-switch
- screen-capture
- keylogger
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:22:16+08:00'
  notes: 已对照原文与 img04/05 核对（解密参数表、Game Over Good Luck By Wind / jingtisanmenxiachuanxiao.vbs 字符串）；74.exe/NetSyst96.dll/ANqiki cmsuucs/MARKTIME/VBS 清理流程与原文一致；真实域名/IP 已去活；无来源/作者名；无 affected_versions；无 CVE
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-zombieboy-netsyst96-gh0st-svchost-service-marktime-vbs-cleanup/
draft: false
kb_aliases:
- ZombieBoy 74.exe
- NetSyst96.dll
- ANqiki cmsuucs 服务
- svchost.exe 伪装持久化
- VBS 删除多余 svchost
- MARKTIME 注册表
- DllFuUpgraddrs
---

## 一句话结论

74.exe 是 123.exe 释放的 Gh0stRAT 型远控加载器：解密参数后检查 `C:\Program Files\AppPatch\mysqld.dll`（NetSyst96.dll），不存在就从 `ca.posthash[.]org:443` 下载；NetSyst96.dll 首次运行时把 74.exe 复制为 `C:\Program Files (x86)\svchost.exe`，注册服务 `ANqiki cmsuucs` 自启并写入 MARKTIME 注册表，再用 `CreateToolhelp32Snapshot` 枚举 svchost.exe，发现超过一个时生成 VBS 脚本删除多余进程；随后经 `www.ip123[.]com[.]cn` 解析 C2 `dns.posthash[.]org` 并等待命令（原文发现 31 个 switch 选项）。

## 原理

- **74.exe 解密的参数（原文 IDA 截图 img04）**：`Dns.posthash[.]org`、`127.0.0.1`、`5742944442`、`YP_70608`、`ANqiki cmsuucs`、`Aamqcygqqeqkia`、`Fngzxzygdgkywoyvkxlpv ldv`、`%ProgramFiles%/`、`Svchost.exe`、`Add`、`Eeie saswuk wso`。
- **dll 检查与下载**：74.exe 调 `CreateFileA`（CreationDisposition = OPEN_EXISTING）检查 `C:\Program Files\AppPatch\mysqld.dll`；找不到就连接 `ca.posthash[.]org:443` 下载 `NetSyst96.dll` 存为该路径。该 dll 导出 `DllFuUpgraddrs` 与 `DllFuUpgraddrs1`，74.exe 调用前先定位 `DllFuUpgraddrs`。
- **NetSyst96.dll 能力**：获取用户屏幕、录音、编辑剪贴板；字符串分析显示会记录键盘输入。解密后可见字符串 "Game Over Good Luck By Wind"、"jingtisanmenxiachuanxiao.vbs"（img05）。
- **首次运行判定**：取 Environment Strings 路径拼出 `C:\Program Files (x86)\svchost.exe`；用 `CreateToolhelp32Snapshot` 搜索 Rundll32.exe 进程判断 dll 是否首次运行。
- **首次运行驻留动作**：
  - 保存 74.exe 副本为 `C:\Program Files (x86)\svchost.exe`；
  - 注册服务 `System/CurrentControlSet/Services/ANqiki cmsuucs`，服务启动时运行 svchost.exe；
  - 把 `MARKTIME`（含上次启动时间）写入注册表；
  - 用 `CreateToolhelp32Snapshot` 寻找 svchost.exe 进程：没找到则启动再找；找到一个则保存并运行；找到超过 1 个则调用函数生成 VBS 脚本删除多余的 svchost.exe。
- **后续运行（连接 C2）**：
  1. 定位并确认 `System/CurrentControlSet/Services/ANqiki cmsuucs` 存在，不存在则创建上面的键；
  2. 创建事件 `Eeie saswuk wso`；
  3. 枚举并切换 input Desktop；
  4. 把 C2 服务器 `dns.posthash[.]org` 传给 C2URL；
  5. 启动 Winsock（WSA 2.0）；
  6. 连接 `www.ip123[.]com[.]cn` 解析 `dns.posthash[.]org` 的 IP（原文称当时真实 IP 为 211.23.47[.]186）；
  7. 重置事件；
  8. 连接 C2 服务器并等待命令。
- **命令分发**：触发函数的命令未知，研究人员发现 31 个 switch 选项，推测是 NetSyst96.dll 的命令选项（原文未逐一给出语义）。

## 触发条件

- 已由 123.exe 释放 74.exe 并执行（或 74.exe 被独立运行）；
- 主机可访问 `ca.posthash[.]org:443`、`www.ip123[.]com[.]cn` 与 `dns.posthash[.]org`；
- 具备创建服务、写注册表权限（注册服务与 MARKTIME）；
- `C:\Program Files\AppPatch\mysqld.dll` 已存在时直接加载已有 dll；首次运行判定依赖查询 Rundll32.exe 进程。

## 利用步骤

1. 123.exe 释放并执行 74.exe；
2. 74.exe 解密参数，检查 `C:\Program Files\AppPatch\mysqld.dll`；不存在则从 `ca.posthash[.]org:443` 下载 `NetSyst96.dll` 到该路径；
3. 74.exe 定位导出函数 `DllFuUpgraddrs` 后调用；
4. NetSyst96.dll 判定首次运行后：复制 74.exe 为 `C:\Program Files (x86)\svchost.exe`、注册服务 `ANqiki cmsuucs`、写 MARKTIME、用 `CreateToolhelp32Snapshot` 找 svchost.exe 并处理多实例（VBS 删除多余进程）；
5. 后续运行按 8 步：检查服务键 → 创建 `Eeie saswuk wso` 事件 → 切换输入桌面 → 启动 Winsock → 经 `www.ip123[.]com[.]cn` 解析 `dns.posthash[.]org` → 连接 C2 等待命令（31 个 switch 选项）。

## PoC

无 PoC（原文为逆向分析，未给出可执行代码；给出的参数表与行为流程已在上文复述）。

## 变体与关联

- 同族卡：`code-analysis-reverse-windows-zombieboy-miner-worm-eternalblue-doublepulsar-chain`（投放链、64.exe 传播与挖矿）、`code-analysis-reverse-windows-zombieboy-loader-dll-memory-decrypt-service-info-collection-c2`（84.exe / Loader.dll）。
- 与 KB 既有 Gh0st 变种卡 `code-analysis-reverse-windows-finghost-gh0st-variant-xor-memory-service-run-rat` 对比：FinGhost 是数据段 XOR 解密内存 PE + `-auto` 服务 + Common Files / Run 双持久化；本卡是 74.exe 下载 dll 到 `AppPatch\mysqld.dll`、伪 svchost.exe 服务 + MARKTIME + VBS 清理多实例 + ip123.com.cn 解析 C2，是不同样本的 Gh0st 变种，触发与持久化过程不同。
- 通用手法：Windows 服务伪装持久化（服务名与 ImagePath 程序名不匹配）、进程枚举自清理。

## 检测与防御

- **服务与注册表**：检查 `HKLM\SYSTEM\CurrentControlSet\Services\ANqiki cmsuucs` 的 ImagePath 是否指向非 System32 的 svchost.exe；关注该服务键下的 `MARKTIME` 值；清理时删除该服务键及 `C:\Program Files (x86)\svchost.exe`、`C:\Program Files\AppPatch\mysqld.dll`。
- **进程与脚本**：同一主机出现多个 svchost.exe 且路径不在 `C:\Windows\System32`；出现用于删除多余 svchost 的 VBS 脚本（如 `jingtisanmenxiachuanxiao.vbs` 一类随机名）。
- **网络 IOC**：与 `dns.posthash[.]org` 的出站连接（原文时点解析 211.23.47[.]186）；对 `ca.posthash[.]org:443` 的 HFS 下载；对 `www.ip123[.]com[.]cn` 的 DNS 解析查询。
- **字符串 IOC**：`Game Over Good Luck By Wind`、`Eeie saswuk wso`、`ANqiki cmsuucs`、`DllFuUpgraddrs`。
- **攻击面**：打 MS17-010 补丁，关闭不必要对外 445/3389。
