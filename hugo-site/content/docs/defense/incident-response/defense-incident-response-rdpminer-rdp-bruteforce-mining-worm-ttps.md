---
id: defense-incident-response-rdpminer-rdp-bruteforce-mining-worm-ttps
title: RDPMiner 挖矿蠕虫 TTP 速查：RDP 3389 弱口令爆破（NLBrute + 42 万 IP 清单）传播 → SFX 加密自解压链 → DefaultAccount 后门账号 + 关 UAC/防火墙 + Run 自启 + 改名 xmrig 挖矿 → 定时清理自删
type: scenario
domain: defense
path: defense/incident-response
technique: rdpminer-rdp-bruteforce-mining-worm-ttps
tags:
- defense
- incident-response
- windows
- mining
- rdp
- bruteforce
- worm
- persistence
- xmrig
- ttps
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1375
  verified_at: '2026-12-18T19:26:19+08:00'
  notes: 已对照原文与截图（Sector 工具包与口令框、svchost 释放 serverGui+Oppps.bat 脚本、EnableLUA/netsh 注册表命令、2017-11 起时间线、regsvr32/ServerGui/SystemUpdate-Manager 迭代、supportxmr 面板 26.11/25.38 KH/s）核对；HashRate 26 KH/s 取面板 24h Avg（正文写约 25KH/s）；dedup 仅自身重复
url: /docs/defense/incident-response/defense-incident-response-rdpminer-rdp-bruteforce-mining-worm-ttps/
draft: false
kb_aliases:
- RDPMiner
- RDP 挖矿蠕虫
- DefaultAccount 后门账号
- NLBrute 3389 爆破
- serverGui.exe 挖矿
- sector-v1.exe 工具包
- c-f4r.exe 下载链
---

## 一句话结论

RDPMiner 是通过爆破 Windows Server 3389（RDP）弱口令传播的挖矿蠕虫：攻陷一台后用 `sector-v1.exe` 工具包从固定下载源取 `c-f4r.exe`，逐级释放 `A-C-M.exe`、`svchost.exe` 等（多为带密码的 SFX RAR 自解压，含 `nl.exe`、清理脚本、`Part1–Part17` IP 清单）；`svchost.exe` 释放基于 xmrig 改名的 `serverGui.exe` 挖门罗币、用 `Oppps.bat` 建 `DefaultAccount` 后门账号（加入 Administrators 与 Remote Desktop Users）、`REG add ... Run` 自启并 `EnableLUA=0` / `netsh advfirewall set allprofiles state off` 关 UAC 与防火墙；`nl.exe`（NLBrute）再加载约 42 万 IP 继续 3389 爆破，最后由 `backdoor-reg-nl-restart` 在 1800/3600 秒后杀进程、删文件、自删清痕。

## 原理

- **入口/传播：RDP 弱口令爆破**。`nl.exe` 即 NLBrute（俄产 3389 爆破器），加载 `Part1`–`Part17` 的 IP 清单（原文去重后约 427,934 / 427,975 个），持续对外爆破约半小时（脚本设 1800 或 3600 秒）；成功后在下一台机重复同一套流程，形成蠕虫式扩散。
- **下载与释放链**：`sector-v1.exe` 工具包（界面含 `C-F 4 reza`、`PROCESS HACKER INSTALLER`、`miner suspender`、`winrar` 等按钮，需密码解密 `C:\Windows\debug\c-f.exe`）选中 `c-f 4 reza` 从 `http://111.63.225.242:8082//c-f4r.exe` 下载，释放 `d-f.exe`、`m-r.exe`、`res.exe`、`A-C-M.exe`；`A-C-M.exe` 再释放 `svchost.exe`、`ds.exe`、`nl.exe`、`user.txt`、`pass.txt`、`backdoor-reg-nl-restart` 与 `Part1–Part17`。
- **获利（挖矿）**：`svchost.exe`（`C:\Windows\debug\svchost.exe`，VMP 强壳）释放 `serverGui.exe`（`C:\Users\Administrator\AppData\Local\Temp\2\ServerGUi.exe`）；该矿工由开源 xmrig 改名改串而来（命令行选项与 xmrig 一致：`--algo`、`-o`、`-u`、`-p`、`--threads`、`--cpu-priority`、`--nicehash`、`-B` 等）；工具名多次迭代（2018-04 regsvr32.exe → 2018-05 ServerGui.exe → 2018-11 SystemUpdate-Manager.exe）躲查杀。矿池含 pool.supportxmr.com:3333、minexmr.com、xmr-asia1.nanopool.org:14444、159.69.206.220:3333；钱包 493NdGNLF2C5EgQ11rYUA5gWqCLKrjY8w6Wrfev2cCXzW7UwepJ4yUv16A2zQfyWsWRk4wnGwpsUd7hLGr5TQFxYDnYK6Ta（攻击者日收益约 8.73 美元，日平均 HashRate 约 26 KH/s）。
- **持久化与对抗**：`svchost.exe` 用 `cmd /c REG add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v ...` 写自启动；用 `cmd /c REG add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD ...` 关 UAC（避免弹框）并 `cmd /c NetSh Advfirewall set allprofiles state off` 关防火墙；所有可执行文件以带密码的 SFX RAR 自解压包（`Setup=nl.exe`、`Setup=backdoor-reg-nl-restart`、`Silent=1`）打包，运行时才落盘。
- **后门账号**：`Oppps.bat`（原文亦写 Opppps.bat）`NET USER DefaultAccount "<口令>" /ADD /y`，已存在（errorlevel 2）则改密，加入 `Administrators` 与 `Remote Desktop Users` 组并 `/active:yes`，然后自删。
- **清痕**：`backdoor-reg-nl-restart` 先 `net user administrator /active:no`，`timeout 1800`（或 3600）后 `taskkill nl.exe/A-C-M.exe`、`DEL` 掉 Part1–17 与各样本/`pass.txt`/`settings.ini`、`echo ... Image File Execution Options [1] >> temp.ini; regini temp.ini` 改 IFEO 键 ACL、`net user administrator /active:yes`、`DEL "%~f0"` 自删，使样本难捕获。
- **活动时间线**：最早 2017-11；2018-03 至 2018-10 nl.exe 对外扫描爆破；2018-05 至 2018-11 serverGui.exe 挖矿；来源 IP 以伊朗、美国为主（中国多为被感染肉鸡）。

## 触发条件

- 目标为 Windows Server 主机，3389 暴露且管理员口令弱。
- 已有一台被攻陷主机作为爆破源（蠕虫式）。
- 样本以带密码 SFX 打包、以改名 xmrig 挖矿。

## 利用步骤

1. 准备 NLBrute（nl.exe）与 IP 清单（Part1–Part17 文本表）。
2. RDP 爆破拿到凭据后，放 `sector-v1.exe` 工具包，选 `c-f 4 reza` 下载 `c-f4r.exe` → `c-f.exe` → `d-f.exe`/`m-r.exe`/`res.exe`/`A-C-M.exe`。
3. `A-C-M.exe` 释放 `svchost.exe`/`nl.exe`/`backdoor-reg-nl-restart`/`Part1–17`；`svchost.exe` 运行 `Oppps.bat` 建 DefaultAccount、写 Run 键、关 UAC/防火墙、启动 `serverGui.exe` 挖矿。
4. `nl.exe` 用 IP 表继续爆 3389；到时间后 `backdoor-reg-nl-restart` 杀进程、删文件、自删。

## PoC

原文无利用脚本；关键样本配置来自原文：

```
;A-C-M.exe 的 SFX 脚本命令
;The comment below contains SFX script commands

Path=C:\Users\Administrator\Desktop
Setup=nl.exe
Setup=backdoor-reg-nl-restart
Overwrite=1
Silent=1
```

```
cmd /c REG add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v ...
cmd /c REG add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
cmd /c NetSh Advfirewall set allprofiles state off
```

## 变体与关联

- 应急侧（同型 xmrig RDP 爆破挖矿取证）：[[defense-incident-response-windows-xmrig-rdp-bruteforce-triage]]；同类挖矿 TTP 速查：[[defense-incident-response-teamtnt-cloud-miner-docker-2375-ttps]]。
- 本链拆出的手法卡：[[code-analysis-reverse-windows-sfx-rar-password-encrypted-setup-command-chain]]（SFX 加密自解压链）、[[pentest-persistence-windows-defaultaccount-backdoor-user-batch]]（DefaultAccount 后门账号批处理）。
- 相关既有卡：[[pentest-privilege-escalation-enablelua-registry-disable-uac]]、[[pentest-lateral-movement-net-use-sc-service-netsh-disable-firewall]]。
- 变体：矿工名从 regsvr32.exe 到 ServerGui.exe 再到 SystemUpdate-Manager.exe；下载源/扫描器（kportscan3.exe）也更换过。

## 检测与防御

- 检测：Security 4625 大量失败登录后紧跟 4624；4720/4732/4722 出现 `DefaultAccount` 建号/加 Administrators 或 Remote Desktop Users/启用；HKLM Run 新增项；EnableLUA=0 与 advfirewall off 的注册表/命令；`C:\Windows\debug\svchost.exe`、Temp 下 `serverGui.exe` 等高 CPU 进程；外连 supportxmr.com / minexmr.com / nanopool 等矿池；`nl.exe` 大量外连 3389。
- 防御：3389 不对公网开放、强口令 + 账户锁定 + 双因素；监控 DefaultAccount 等系统同名账户的状态；禁用/监控 SFX 自解压与 `Part*.txt` 类 IP 表；矿池域名与外连阻断；及时封禁 IOC。
