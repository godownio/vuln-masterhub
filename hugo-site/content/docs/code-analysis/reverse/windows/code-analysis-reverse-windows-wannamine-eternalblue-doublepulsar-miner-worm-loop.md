---
id: code-analysis-reverse-windows-wannamine-eternalblue-doublepulsar-miner-worm-loop
title: WannaMine 类永恒之蓝挖矿蠕虫传播链：srv 主服务 → spoolsv 扫 445 写 svchost.xml → EternalBlue → spoolsv.xml DoublePulsar → x86/x64.dll 自复制归档装服务循环 + TrueServiceHost 挖矿
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: eternalblue-doublepulsar-miner-worm-self-replicating-loop
tags:
- malware-analysis
- windows
- worm
- cryptominer
- eternalblue
- doublepulsar
- ms17-010
- smb
- lateral-movement
- persistence
- service
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1473
  verified_at: '2026-12-21T13:51:43+08:00'
  notes: 已对照原文与12张截图核对：srv→spoolsv→svchost.xml EternalBlue 2.2.0→spoolsv.xml DoublePulsar 1.3.1→payload 复制归档装服务循环、TrueServiceHost 挖矿一致；C2 域名已 defang；原文无版本区间未标注
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-wannamine-eternalblue-doublepulsar-miner-worm-loop/
draft: false
kb_aliases:
- WannaMine
- 永恒之蓝挖矿蠕虫
- MsraReportDataCache32.tlb
- svchost.xml spoolsv.xml 配置
- tpmagentservice.dll 主服务
- TrueServiceHost.exe 挖矿
- 445 扫描 EternalBlue DoublePulsar 挖矿
---

## 一句话结论

这是一种把 EternalBlue 与 DoublePulsar 打包进自身归档的自动传播挖矿蠕虫：`srv` 主服务（落地为 `tpmagentservice.dll`）开机自启并加载 `spoolsv`，`spoolsv` 扫局域网 445 端口、把开放 445 的目标写进 EternalBlue 攻击程序 `svchost.exe` 的配置 `svchost.xml` 后启动它；溢出成功后修改 DoublePulsar 后门 `spoolsv.exe` 的配置 `spoolsv.xml` 完成装机并加载 payload `x86.dll`/`x64.dll`；payload 把整包 `MsraReportDataCache32.tlb` 复制到新主机、解压、安装 `srv` 服务并启动 `spoolsv` 开始下一轮——每感染一台都重复同一循环，同时把挖矿程序 `hash` 改名 `TrueServiceHost.exe` 放进 System32 连公共矿池挖矿。

## 原理

- **模块与伪装改名**（原文 0x01）：
  - `hash`/`hash64` → `TrueServiceHost.exe`：32/64 位挖矿程序，复制到 `System32` 运行；
  - `spoolsv`/`spoolsv64` → `spoolsv.exe`：32/64 位攻击母体（445 扫描 + 调度利用）；
  - `srv`/`srv64` → `tpmagentservice.dll`：32/64 位主服务、攻击入口，注册为服务实现开机自启；
  - `crypt` 子包：`svchost.exe`（EternalBlue 攻击程序，配置 `svchost.xml`，配置版本 2.2.0 "Eternalblue"）、`spoolsv.exe`（DoublePulsar 后门 1.3.1，配置 `spoolsv.xml`）、`x86.dll`/`x64.dll`（payload DLL）。
- **落地目录**：`C:\Windows\System32\MsraReportDataCache32.tlb`（整包归档）、`C:\Windows\SecureBootThemes\`、`C:\Windows\SecureBootThemes\Microsoft\`、`C:\Windows\SecureBootThemes\Crypt\`——全部借用系统目录/系统组件命名伪装。
- **传播循环（原文 0x03，攻击顺序 1-4）**：
  1. `srv`（`tpmagentservice.dll`）作为主服务开机启动，加载 `spoolsv`；
  2. `spoolsv` 取得本机网段，扫描局域网开放 445 的主机，把 `IP:端口` 写进 `svchost.xml` 的 `TargetIp`/`TargetPort` 参数，`CreateProcessA` 启动 `svchost.exe` 执行 EternalBlue（阶段记录写 `stage1.txt`）；
  3. 溢出成功后把目标写进 `spoolsv.xml`（DoublePulsar 配置：`Protocol=SMB`、`Architecture=x64`、`Function=RunDLL`、`DllPayload`/`DllOrdinal=1`），`CreateProcessA` 启动 `spoolsv.exe` 安装后门并加载 payload `x86.dll`/`x64.dll`（阶段记录写 `stage2.txt`）；
  4. payload 把 `MsraReportDataCache32.tlb` 从本机复制到目标主机并解压，提取 `srv` 到系统目录改名 `tpmagentservice.dll` 并注册为服务，启动 `spoolsv` 对下一批主机继续扫描利用。
- **为什么能自动蔓延**：整个「扫描 → 配置 EternalBlue → 配置 DoublePulsar → payload 回传整包并装服务」由被感染主机自主执行，不依赖攻击者逐台操作；被感染主机既是矿机又是新的传播源。
- **挖矿（0x04）**：`hash` 改名 `TrueServiceHost.exe` 后带 `stratum+tcp://`、`--cpu-affinity`、`--cpu-priority`、`donate-level`、`keepalive`、`log-file` 等参数启动，连 `nicehash.com`、`minergate.com` 公共矿池，是瞄准整个局域网的集体挖矿。
- **持久化与自更新**：服务（`tpmagentservice.dll`）为主；服务安装失败时还有伪装成 `\Microsoft\Windows\UPnP\MaintenanceAgentTask` 的计划任务兜底（见关联卡）；更新走「公网下载 + 局域网微型 Web 服务分发」（见关联卡），主控每次运行先删旧模块再重下，删除单个文件无法清除。

## 触发条件

- 目标 Windows 主机未打 MS17-010 补丁且 445/SMB 可达（SMBv1 可用）；
- 内网主机间 445 互通（蠕虫靠 `spoolsv` 自己扫 445 扩散）；
- 至少一台被感染主机能出网下载新归档（自更新用，非传播必需）；
- 成功拿到 SYSTEM 后 payload 以管理员/系统权限安装服务。

## 利用步骤

1. `srv` 主服务启动，拉起 `spoolsv`；
2. `spoolsv` 扫本网段 445，将开放主机写入 `svchost.xml` 并 `CreateProcessA` 启动 EternalBlue 程序 `svchost.exe`；
3. 溢出成功后在 `spoolsv.xml` 填入目标，启动 DoublePulsar `spoolsv.exe` 装后门并 `RunDLL` 加载 `x86.dll`/`x64.dll`；
4. payload 复制整包 `MsraReportDataCache32.tlb` 到目标、解压、`srv` 改名 `tpmagentservice.dll` 注册服务并启动；目标机进入步骤 1 开始新一轮；
5. `hash` 改名 `TrueServiceHost.exe` 放 System32，连矿池（nicehash.com / minergate.com）挖矿；主控模块定期清理旧模块并重新下载更新。

## PoC

无 PoC（原文为 EDR 遥测与逆向分析，未给出可执行利用代码）。原文截图中 EternalBlue 与 DoublePulsar 的配置结构关键字段：

```xml
<!-- svchost.xml：Eternalblue 2.2.0 配置，由 spoolsv 按扫描结果填写 -->
<parameter name="TargetIp" ... type="IPv4" .../>
<parameter name="TargetPort" description="Port used by the SMB service for exploit connection" type="TopPort">
  <value>445</value>
</parameter>
<parameter name="MaxExploitAttempts" ... type="U32"><value>3</value></parameter>
<parameter name="GroomAllocations" ... type="U32"><value>12</value></parameter>
<paramchoice name="target" description="Operating System, Service Pack, and Architecture of target OS">
  <value>WIN72K8R2</value>
</paramchoice>
```

```xml
<!-- spoolsv.xml：Doublepulsar 1.3.1 配置，溢出成功后由 spoolsv 填写 -->
<parameter name="TargetPort" ... type="TopPort"><value>445</value></parameter>
<paramchoice name="Protocol" description="Protocol for the backdoor to speak"><value>SMB</value></paramchoice>
<paramchoice name="Architecture" description="Architecture of the target OS"><value>x64</value></paramchoice>
<paramchoice name="Function" description="Operation for backdoor to perform"><value>RunDLL</value></paramchoice>
<parameter name="DllPayload" ... type="LocalFile" .../>
<parameter name="DllOrdinal" ... type="U32"><value>1</value></parameter>
```

## 变体与关联

- 同主题已有卡：[[code-analysis-reverse-windows-zombieboy-miner-worm-eternalblue-doublepulsar-chain]]（ZombieBoy 挖矿蠕虫：HFS 分发 + WinEggDrop 扫描 + XMRIG）、[[code-analysis-reverse-windows-smb-worm-port-marker-ms17-010-psexec-autospread]]（端口标记去重 + 弱口令 PsExec + smb_pwn）。
- 工具层利用卡：[[pentest-lateral-movement-ms17-010-eternalpulse-doublepulsar-bind-dll]]（EternalPulse 手工两段式 + RunDLL 投 bind_tcp DLL）、[[pentest-lateral-movement-ms17-010-eternalblue-psexec]]、[[pentest-lateral-movement-ms17-010-dll-payload-batch-admin]]、[[pentest-lateral-movement-ms17-010-xp-x86-fuzzbunch-doublepulsar-arch-payload]]。
- 关联手法：[[code-analysis-reverse-windows-worm-dual-self-update-c2-lan-http-server]]（本蠕虫的双层自更新分发）、[[pentest-persistence-service-fail-scheduled-task-upnp-masquerade-rundll32-export]]（服务安装失败时的计划任务兜底持久化）、[[defense-incident-response-wannacry-behavior-chain-attack-mapping]]（同源 MS17-010 勒索的行为链映射）。
- 变体：配置由 XML（`svchost.xml`/`spoolsv.xml`）驱动的 EternalBlue/DoublePulsar 可换用其他 payload DLL（`RunDLL` + `DllOrdinal`）；矿工命令行与 XMRig 系一致，可替换矿池。

## 检测与防御

- **漏洞面**：打 MS17-010 补丁、禁用 SMBv1、封 445；内网主机间 445 做微隔离。
- **进程/行为**：`spoolsv.exe`/`svchost.exe` 不在 `System32` 却是合法文件名要重点看；`spoolsv.exe` 主动对多台主机发起 445 连接（正常打印后台不会大范围扫 445）；`trueServiceHost`/`TrueServiceHost.exe`、`tpmagentservice.dll` 服务名；`stage1.txt`/`stage2.txt`、`svchost.xml`/`spoolsv.xml` 配置文件出现。
- **文件/目录**：`C:\Windows\System32\MsraReportDataCache32.tlb`、`C:\Windows\SecureBootThemes\`（及其 `Microsoft\`、`Crypt\` 子目录）非系统原生内容；`System32` 下 `TrueServiceHost.exe`。
- **网络 IOC（原文，已 defang）**：自更新下载 `acs.njaavfxcgk3[.]club:4431/f79e53`、`rer.njaavfxcgk3[.]club:4433/a4c80e`、`rer.njaavfxcgk3[.]club:4433/5b8c1d`、`rer.njaavfxcgk3[.]club:4433/d0a01e`；矿池 `nicehash.com`、`minergate.com` 的 stratum 连接（`stratum+tcp://`）。
- **应急（原文）**：隔离感染主机（断网/禁用网卡）、关闭 SMB 445 等共享端口与异常外联、抓包或态势感知找攻击源、用 EDR 查杀。
