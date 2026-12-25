---
id: defense-detection-rdp-tunnel-snort-hosts-artifacts
title: RDP 隧道检测：低端口上的 RDP 握手/Snort 规则、PuTTY/PortProxy 注册表、LocalSessionManager EID 21/25 与 4624 Type10 localhost 源 IP、plink 执行痕迹
type: scenario
domain: defense
path: defense/detection
technique: rdp-tunnel-detection-snort-host-artifacts
tags:
- defense
- detection
- snort
- rdp
- tunnel
- plink
- putty
- netsh
- portproxy
- windows-event-log
- incident-response
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:38+08:00'
  notes: 已对照原文核对：两条 Snort 规则逐字一致；PuTTY/SshHostKeys 与 PortProxy 注册表路径按原文（注明原文写作 HKCU\SYSTEM\...\PortProxy\v4tov）、LocalSessionManager EID 21/25、Security 4624 Type 10 localhost 源 IP、plink 执行痕迹、预防措施均与原文一致；无 CVE/版本。卡片关联链已指向现存 netsh-portproxy-v4tov4-pivot 卡。
url: /docs/defense/detection/defense-detection-rdp-tunnel-snort-hosts-artifacts/
draft: false
kb_aliases:
- RDP 隧道检测
- 隧道化 RDP Snort 规则
- mstshash 低端口
- PortProxy 注册表检测
- LocalSessionManager EID 21 25
- 4624 Type 10 127.0.0.1 隧道登录
- plink 执行痕迹
- RDP 隧道预防
---

## 一句话结论

隧道化 RDP 的检测可从主机与网络两侧入手：网络侧用 Snort 规则识别“低源端口（21/22/23/25/53/80/443/8080 等本属其它协议的端口）出现 RDP 握手特征（`|03 00 00|` + `|e0|` + `Cookie: mstshash=` 或 `|c0 00|Duca` + `rdpdr`/`cliprdr`）”；主机侧查 PuTTY/Plink 注册表（`HKCU\Software\SimonTatham\PuTTY`、`SshHostKeys`）、netsh PortProxy 注册表、TerminalServices-LocalSessionManager EID 21/25、Security EID 4624 Type 10 中源 IP 为 127.x 的隧道式登录，以及 `plink.exe` 的执行痕迹（Shimcache/Amcache/Prefetch/Jump Lists/Service Events/CCM 等）。

## 原理

- **网络侧**：隧道式 RDP 的主要指标是 RDP 握手出现在通常用于其它协议的指定低源端口上（原文）。正常 RDP 从源端高位端口连到目的 3389；经 SSH/端口转发隧道后，外层连接可能来自 80/443/22 等端口，或 RDP 握手出现在非 3389 端口上。
  - 规则1：`alert tcp any [21,22,23,25,53,80,443,8080] -> any !3389 (msg:"RDP - HANDSHAKE [Tunneled msts]"; dsize:<65; content:"|03 00 00|"; depth:3; content:"|e0|"; distance:2; within:1; content:"Cookie: mstshash="; distance:5; within:17; sid:1; rev:1;)`
  - 规则2：`alert tcp any [21,22,23,25,53,80,443,8080] -> any !3389 (msg:"RDP - HANDSHAKE [Tunneled]"; flow:established; content:"|c0 00|Duca"; depth:250; content:"rdpdr"; content:"cliprdr"; sid:2; rev:1;)`
  - 内容检查原则：某端口上的流量未必是它看起来的样子——80/443 上可能是 RDP 隧道而非 HTTP/HTTPS，需深入检查。
- **主机侧注册表**：
  - PuTTY/Plink 默认把会话信息和连过的 SSH 服务器存在 `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY` 与 `HKEY_CURRENT_USER\SoftWare\SimonTatham\PuTTY\SshHostKeys`——可用于识别唯一源系统和目标系统（合法 SSH 与异常隧道活动对比）。
  - netsh portproxy 配置存于注册表（原文写作 `HKEY_CURRENT_USER\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov`）。
- **事件日志**：
  - `%systemroot%\Windows\System32\winevt\Logs\Microsoft-TerminalServices-LocalSessionmanager%3AOperational.evtx`：EID 21 = 成功的交互式本地或远程登录；EID 25 = 正确用户已注销但 RDP 会话未终止时的成功重连接。
  - `Security.evtx`：EID 4624 Type 10 = 成功的远程交互式登录（RDP）；**源 IP 记录为 localhost（127.0.0.1–127.255.255.255）可能表示隧道式登录**（从处于监听状态的本地主机端口路由到本地主机 RDP 端口 TCP 3389）。
  - `plink.exe` “文件执行”操作痕迹：Application Compatibility Cache（Shimcache）、Amcache、Jump Lists、Prefetch、Service Events、WMI 仓库 CCM Recently Used Apps、Registry keys（攻击者可重命名文件）。

## 触发条件

- 主机/网络已部署相应日志（Winevt 通道、Sysmon/执行痕迹产物、Snort/IDS、内容检查）。
- 存在通过 Plink SSH 隧道或 netsh portproxy 等方式隧道化的 RDP 流量。

## 利用步骤

检测步骤（蓝队视角）：

1. 网络：在 IDS 中部署上述两条 Snort 规则，关注低源端口上的 RDP 握手（`|03 00 00|`、`|e0|`、`Cookie: mstshash=`、`|c0 00|Duca`、`rdpdr`、`cliprdr`）；对 80/443 等端口做内容检查确认是否 HTTP/HTTPS。
2. 主机注册表：查 `HKCU\Software\SimonTatham\PuTTY`、`SshHostKeys` 的会话/主机记录；查 PortProxy 注册表配置。
3. 事件日志：查 LocalSessionManager Operational 的 EID 21/25 与 Security EID 4624 Type 10，筛源 IP 为 127.x 的 RDP 登录；查 plink.exe 执行痕迹（Shimcache、Amcache、Jump Lists、Prefetch、Service Events、CCM Recently Used Apps、Registry）。
4. 关联分析：把上述线索与合法的 SSH/管理员 RDP 行为做基线对比，确认每项活动的目的。

## PoC

```text
alert tcp any [21,22,23,25,53,80,443,8080] -> any !3389 (msg:"RDP - HANDSHAKE [Tunneled msts]"; dsize:<65; content:"|03 00 00|"; depth:3; content:"|e0|"; distance:2; within:1; content:"Cookie: mstshash="; distance:5; within:17; sid:1; rev:1;)

alert tcp any [21,22,23,25,53,80,443,8080] -> any !3389 (msg:"RDP - HANDSHAKE [Tunneled]"; flow:established; content:"|c0 00|Duca"; depth:250; content:"rdpdr"; content:"cliprdr"; sid:2; rev:1;)
```

## 变体与关联

- 关联：[[pentest-lateral-movement-plink-rdp-reverse-tunnel]]（Plink 反向 SSH 隧道 RDP）、[[pentest-lateral-movement-netsh-portproxy-v4tov4-pivot]]（netsh portproxy v4tov4 端口转发）、[[defense-incident-response-ssh-tunnel-forwarding-triage-mstshash]]（SSH 隧道转发 + mstshash 应急排查）。
- 配套预防：不需要 RDP 的工作站禁用远程桌面服务；主机防火墙明确拒绝入站 RDP；用 “Deny log on through Remote Desktop Services” 防本地账号/域管理员/服务账号 RDP 登录；强制 RDP 只从指定跳板机/集中管理服务器发起；监控工作站之间的直接通信。
- 边界：流量未见明文/加密隧道（SSH 加密）时 Snort 规则看不到内层 RDP 握手；攻击者改名 plink、清理日志会削弱主机痕迹。

## 检测与防御

- 见“原理/检测步骤”：网络 Snort 规则 + 流量内容检查；主机 PuTTY/PortProxy 注册表、LocalSessionManager EID 21/25、Security 4624 Type 10（127.x 源 IP）、plink.exe 执行痕迹。
- 防御：禁用非必要 RDP、主机防火墙拒绝入站 RDP、“Deny log on through Remote Desktop Services” 限制账号、强制经跳板机 RDP、工作站间通信管控与防火墙规则、出站协议检查。
