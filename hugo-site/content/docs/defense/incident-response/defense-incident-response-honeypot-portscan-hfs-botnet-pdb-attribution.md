---
id: defense-incident-response-honeypot-portscan-hfs-botnet-pdb-attribution
title: 蜜罐 3306 端口扫描告警驱动的 Botnet 溯源：HFS 分发站文件 → 样本沙箱 C&C → 被动 DNS → 样本 PDB 构建路径归因
type: scenario
domain: defense
path: defense/incident-response
technique: honeypot-portscan-hfs-sample-sandbox-pdns-pdb-botnet-attribution
tags:
- incident-response
- threat-intel
- honeypot
- attribution
- passive-dns
- pdb
- hfs
- botnet
- port-scan
- linux
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1467
  verified_at: '2026-12-21T10:30:36+08:00'
  notes: 已对照原文与图01-10核对：蜜罐 PORT SCANNING DETECTED 告警（3306、Port Mapping、45.365 秒）、扫描统计 3306 7.28k/60001 861/80 292、HFS 分发站 8879 端口 6 个文件（4 个 157.5KB exe、1.8MB Linux2.6、978KB me）、IDA 循环 _ConnectServer 与 owner==1 kill(pid,9) 及 usleep(5000000)、沙箱 C&C 域名:2658 与 system32 随机六位字母 exe 自克隆及 DDoS 能力、多引擎 Dofloo 家族、被动 DNS 两次解析（同 /16 同 ASN）、8879 访问峰值约 70 台主机、PE 的 PDB 路径（桌面、源码集合、压力测试工具、NewTest、Release、fack.pdb）、IP 画像同属郑州某 IDC 均与原文及截图一致。原文无版本信息与 CVE；真实 IP、C&C 域名、哈希、IDC 商名、工具名均未入卡，/16 前缀原样出现已改为占位表述。属蜜罐告警驱动的可复用溯源归因流程卡，非纯攻击手法；dedup 全部 new，无重复。
url: /docs/defense/incident-response/defense-incident-response-honeypot-portscan-hfs-botnet-pdb-attribution/
draft: false
kb_aliases:
- 蜜罐端口扫描告警溯源
- 3306 扫描 Botnet 分析
- HFS 分发站样本
- 被动 DNS 反查归因
- 样本 PDB 路径归因
- Botnet 溯源流程
---

## 一句话结论

蜜罐收到 3306（MySQL）端口扫描告警后，可按「告警源 IP → 扫描统计看端口画像 → 蜜罐日志中暴露的分发服务器 → HFS 文件列表取样本 → IDA/沙箱得 C&C 与行为 → 多引擎定家族 → 被动 DNS 找历史解析 IP → 样本 PDB 构建路径反推作者源码目录 → IP 画像确认同一 IDC」这条链路把扫描 IP、分发站、C&C 串成同一 Botnet 基础设施，本例样本为 Dofloo 系变种（ELF + Windows PE，具备 DDoS 能力）。

## 原理

- **告警**：MySQL 蜜罐上报 "PORT SCANNING DETECTED"（Attack Type: Port Mapping，端口 3306，源 IP <SCAN_IP>，持续数十秒）。
- **扫描画像**：在扫描监控平台按该 IP 查 30 天统计——被扫端口以 3306 为主（约 7.28k 次），另有 60001（约 861 次）、80（约 292 次），自 3 月 12 日起活跃，说明是专项扫描器而非随机扫描。
- **分发站浮现**：蜜罐日志中出现一个 HTTP 文件服务器地址（HFS 风格，端口 8879，告警前约 30 分钟上线）；访问可见 6 个文件：多个 157.5KB 的 exe、1.8MB 的 x86 ELF（文件名形如 Linux2.6）和一个近 1MB 文件。
- **样本分析**：ELF 拖入 IDA 呈 Dofloo 家族结构，可见循环 `_ConnectServer()` 与单实例逻辑（`if (owner == 1) kill(pid, 9)`）及 `usleep(5000000)`；沙箱得出 C&C 域名:端口（`<C2_DOMAIN>:2658`，域名解析回 <DIST_IP>）、Windows 端自我克隆到 `C:\WINDOWS\system32\<6位随机字母>.exe`、CC/SYNFlood 等 DDoS 能力；多引擎结果统一指向 Dofloo 家族。
- **被动 DNS**：C&C 域名历史解析到两个 IP——扫描源 IP <SCAN_IP> 与分发站 IP <DIST_IP>，两者同属一个 /16 网段且 ASN 相同（被动 DNS 记录里的 network 与 ASN 字段一致），三者串为同一团伙。
- **传播量估算**：分发服务器 8879 端口访问量有一个高峰（约 70 台主机），可粗略估计肉鸡规模。
- **PDB 路径归因**：PE 样本的 PDB 调试路径暴露编译者桌面路径与源码工程名（形如 `...\桌面\<日期>源码集合\...\<某压力测试工具>源码\NewTest\Release\fack.pdb`），说明样本由市面压力测试（DDoS）工具源码改名编译，可辅助作者/来源归因。
- **IP 画像**：两个 IP 均位于同一 IDC（郑州某机房服务商）网段，说明攻击者租用同一 IDC 的服务器做扫描、分发与 C&C。

## 触发条件

- 防守方拥有蜜罐告警与扫描统计、被动 DNS、样本沙箱与多引擎、IP 画像等数据源（或公开替代数据）。
- 仅用于授权场合的威胁情报分析与防守。

## 利用步骤

1. 解析蜜罐告警：端口、源 IP、攻击类型、持续时间。
2. 用扫描统计平台看该 IP 的端口分布与时间线，判断扫描器画像。
3. 翻蜜罐日志找分发服务器地址，打开其文件列表并下载样本。
4. 样本分析：ELF/PE 用 IDA 看 C&C 循环、自复制逻辑；沙箱取 C&C 域名端口与外联行为；多引擎确认家族。
5. 被动 DNS 反查 C&C 域名历史解析，串联扫描 IP、分发 IP、C&C 域名。
6. 读 PE 的 PDB 路径/构建信息、查 IP 画像与 IDC 归属，辅助归因。
7. 按基础设施（扫描 IP、分发 IP、C&C 域名/端口、HFS 分发端口）做封禁与持续监控。

## PoC

无 PoC（威胁情报分析流程，非漏洞利用）。

## 变体与关联

- [[defense-incident-response-attacker-ip-attribution-icp-aliyun-recovery-cross-validation]]（IP 溯源交叉验证）、[[defense-detection-apt-domain-infrastructure-pivot-passive-dns-whois]]（被动 DNS 基础设施关联）、[[defense-incident-response-rocke-miner-git-hfs-cron-bashf-bashg-termhost-ttps]]（同样用 HFS/自建文件服务托管样本的团伙 TTP）。
- PDB 路径是攻击方 OPSEC 的盲区，与 [[pentest-c2-msvc-release-disable-pdb-debug-info]] 的「关闭 PDB 生成」对抗措施相对。
- 边界：样本消失（分发站下线）、被动 DNS 无历史数据、PDB 被剥离时，归因链路相应环节会失效。

## 检测与防御

- 监控：同一源 IP 对 3306 的大规模扫描；蜜罐日志中的可疑文件服务 URL；C&C 域名历史解析与分发端口访问峰值。
- 防御：MySQL 3306 不暴露公网并强口令；出站拦截可疑 HFS 分发站；将扫描 IP、分发 IP、C&C 域名加入封禁与情报共享；持续观察肉鸡规模变化。
