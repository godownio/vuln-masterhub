---
id: defense-detection-darkpulsar-sipauth32-lsass-socket-445-ioc
title: DarkPulsar 后门检测与 IOC：%SystemRoot%\System32\sipauth32.tsp 与 Telephony\Providers 注册表项，EDFStagedUpload 后 lsass.exe 一对绑定套接字 + 445 持久连接（PeddleCheap 部署时流量激增）
type: scenario
domain: defense
path: defense/detection
technique: darkpulsar-sipauth32-lsass-socket-445-ioc-detection
tags:
- defense
- detection
- windows
- darkpulsar
- ioc
- lsass
- smb
- 445
- network
- edr
- threat-hunting
- backdoor
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1413
  verified_at: '2026-12-20T08:03:01+08:00'
  notes: 已对照原文核对：IOC 三件套(sipauth32.tsp/Telephony\Providers/445 持久连接+lsass 一对绑定套接字)、EDFStagedUpload 后 445 流量与绑定套接字、断开连接后套接字仍在、PcDllLauncher 部署 PeddleCheap 时流量激增、管理模块加密常量可做检测规则均一致。
url: /docs/defense/detection/defense-detection-darkpulsar-sipauth32-lsass-socket-445-ioc/
draft: false
kb_aliases:
- DarkPulsar 检测
- sipauth32.tsp IOC
- lsass 绑定套接字对
- 445 持久连接 后门
- Telephony Providers 检测
- DarkPulsar IOC
- lsass 网络流量 后门检测
---

## 一句话结论

DarkPulsar 后门的落地痕迹可归为三处：`%SystemRoot%\System32\sipauth32.tsp`（DLL，MD5 `96f10cfa6ba24c9ecd08aa6d37993fe4`）、注册表 `HKLM\Software\Microsoft\Windows\CurrentVersion\Telephony\Providers` 里被加入的库名，以及 lsass 的异常网络行为——执行 `EDFStagedUpload` 后受害机建立经 **445 端口**的持久连接，`lsass.exe` 中出现**一对绑定套接字**（断开控制端连接后流量停止，但这对套接字仍保留）；DanderSpritz 的 PcDllLauncher 部署 PeddleCheap 载荷时网络活动急剧增加。管理模块中加密 C&C 与植入物流量的常量也可用来构造检测规则（原文作者正据此做成检测器，几个月后发现样本）。

## 原理

- 为什么是这三处痕迹：DarkPulsar 是 `sipauth32.tsp` 动态库，经 TSP（Telephony Service Provider，注册表 `Telephony\Providers` + TapiSrv 加载）与 SSP/AP（`AddSecurityPackage` → lsass 加载）两条链运行；因此文件与注册表项是持久的落地物，而 lsass 承担它的网络通信（绑定套接字、445 连接）。
- `EDFStagedUpload` 是管理端（FuzzBunch 的 DarkPulsar 插件）向受害机部署/切换更实用植入物（PeddleCheap）的模式：执行后会建立永久连接 → 表现为经 445 端口的流量，且 `lsass.exe` 中多出一对绑定套接字。
- 断开控制连接后网络活动停止，但 lsass 的两个绑定套接字痕迹仍在——这种「流量停了、lsass 套接字还在」的组合是后门驻留的旁证。
- 当 DanderSpritz 通过 `PcDllLauncher`（PeddleCheap DLL Launcher）插件部署 PeddleCheap 载荷时，网络活动急剧增加，是部署窗口的检测信号。
- 为什么常规检测会漏：后门流量挂在 lsass 的认证包/系统协议路径上（SMB/NBT/SSL/RDP），只反映在系统进程里、使用协议保留的系统端口，不以“可疑外部进程 + 非标端口”出现；所以检测要把 lsass 自身的网络行为、445 连接、套接字对纳入视野。
- 关于常量规则：管理模块（Darkpulsar-1.1.0）里用于加密 C&C 与植入物之间流量的常量被作者用于做检测器；在拿到样本时可据此生成网络/内存/文件特征（再结合 IOC 固化）。

## 触发条件

- 主机已被植入 DarkPulsar（管理员权限 + TSP/SSP 加载链）。
- 检测数据源可用：文件哈希扫描、注册表/服务配置快照、lsass 模块清单、主机套接字/连接（netstat、Sysmon EID 3/22、Zeek/NDR）、全流量或 EDR 遥测。
- 运营端有动作窗口：EDFStagedUpload / DisableSecurity / PeddleCheap 部署（PcDllLauncher）等。

## 检测步骤

1. 文件/哈希：在 `%SystemRoot%\System32\` 及全盘按文件名 `sipauth32.tsp`、MD5 `96f10cfa6ba24c9ecd08aa6d37993fe4` 扫描；对非常规的 `.tsp`/非 Microsoft 签名的电话服务提供程序 DLL 告警。
2. 注册表/服务：检查 `HKLM\Software\Microsoft\Windows\CurrentVersion\Telephony\Providers` 是否有指向 `sipauth32.tsp` 或非常规库的值；检查 `TapiSrv`（Telephony）启动类型是否被改成“自动”。
3. 进程/模块/API：lsass.exe 加载模块中出现 `.tsp` 或非常规路径库；EDR 审计 `AddSecurityPackage` 加载事件。
4. 网络（主机/流量）：查 `lsass.exe` 的绑定套接字对与经 445 端口的持久连接；按 lsass 进程 PID 关联 netstat/Sysmon/Zeek 记录；观察 lsass 的 SMB(445)/NBT/SSL/RDP 流量是否与“控制端连接断开后停止但套接字仍在”吻合；部署窗口期（PeddleCheap）看网络活动的异常增长（原文称急剧增加）。
5. 内容/规则：用管理模块的加密常量做 C2 流量内容/熵特征（IDS/NDR/YARA），结合上述行为与 IOC 交叉确认。

## PoC

```text
# 原文 IOCs
implant     96f10cfa6ba24c9ecd08aa6d37993fe4
File path   %SystemRoot%\System32\sipauth32.tsp
Registry    HKLM\Software\Microsoft\Windows\CurrentVersion\Telephony\Providers

# 原文行为痕迹
# 1) 执行 EDFStagedUpload 后：建立永久连接 → 出现经 445 端口的流量；lsass.exe 中出现一对绑定套接字
# 2) 断开与受感染主机的连接后：网络活动停止，只保留 lsass.exe 中两个绑定套接字的痕迹
# 3) DanderSpritz 经 PcDllLauncher 部署 PeddleCheap 载荷时：网络活动急剧增加
```

```powershell
# 主机侧排查示例（读命令）
Get-FileHash C:\Windows\System32\sipauth32.tsp -Algorithm MD5
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Telephony\Providers"
sc.exe qc TapiSrv
netstat -ano | Select-String "LISTENING"   # 关注 lsass.exe PID 的绑定套接字
```

说明：仅用于授权检测/应急；原文未给完整检测脚本，以上为按原文痕迹整理的排查路径。

## 变体与关联

- 植入与运行链：[[pentest-persistence-darkpulsar-tspi-telephony-addsecuritypackage-ssp-lsass]]（TSP/AddSecurityPackage → lsass）、[[pentest-ad-darkpulsar-spacceptlsamodecontext-hook-auth-bypass]]（SpAcceptLsaModeContext 钩子 → DisableSecurity 免密 + 流量伪装）。
- 同平台植入物（DanderSpritz/PeddleCheap/PC_Level3_exe）的协议与加载器取证：[[defense-forensics-danderspritz-modular-backdoor-rsa-aes-protocol]]、[[pentest-c2-danderspritz-modular-loader-export-ordinal-section-map]]。
- 变体：其它借 TSP/SSP 扩展点驻留 lsass 的后门同样会出现「注册表 Providers 键 + lsass 套接字/445 流量」；非 DarkPulsar 场景可用「lsass 异常外联/绑定套接字」作为通用 hunt 假设。
- 边界：EDR 未采集 lsass 网络/模块事件、流量被加密或复用正常 SMB 业务、未部署文件哈希/注册表监控时可能漏检；仅凭 445 流量需排除正常 SMB 业务。

## 检测与防御

- 检测：文件哈希/路径与签名（`sipauth32.tsp`、MD5 96f10cfa6ba24c9ecd08aa6d37993fe4）；`Telephony\Providers` 注册表值变更与 `TapiSrv` 启动类型变更审计；lsass 模块加载与 `AddSecurityPackage` 调用；lsass 套接字对/445 持久连接/部署期流量激增；管理模块加密常量的特征规则。
- 防御：保护/监控 `Telephony\Providers` 与 `TapiSrv` 配置；禁止未签名 SSP/TSP DLL 加载（签名校验、白名单）；最小化管理权限、LSA 保护（RunAsPPL）与安全启动；EDR 盯 lsass 模块与网络；出站 445 仅限必要主机并记录；发现后隔离、清理 `sipauth32.tsp` 与注册表项、重置管理员凭据并排查横向移动。
