---
id: defense-incident-response-iis-apppool-rce-impact-delayed-credential-risk
title: IIS apppool 低权 RCE 的影响面与延时利用面：站点目录与 web.config（连接串、machineKey）可读、%TEMP% 可写、可主动出网，「此刻无外联」不等于安全
type: scenario
domain: defense
path: defense/incident-response
technique: iis-apppool-lowpriv-rce-impact-surface-delayed-credential-risk
tags:
- defense
- incident-response
- iis
- aspnet
- apppool
- credential
- machinekey
- impact-assessment
- windows
cve:
- CVE-2026-142748
severity: high
confidence: high
status: draft
affected_versions: .NET Framework 3.5 及 4.6.2 ~ 4.8.1（IIS + 经典 ASP.NET 运行时动态编译）
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/incident-response/defense-incident-response-iis-apppool-rce-impact-delayed-credential-risk/
draft: false
kb_aliases:
- IIS apppool 低权 RCE 影响面
- DefaultAppPool 可达面评估
- 无外联不等于安全
- web.config 连接串泄露延时利用
- machineKey 泄露伪造 ViewState
- apppool 权限可读 web.config
- IIS RCE 凭据面排查
---

## 一句话结论

IIS 站点上已确认 RCE 但执行身份只是 `IIS APPPOOL\DefaultAppPool`（非 SYSTEM）、且当时没有外联，不等于低危：应用池身份能读整个站点目录（源码、上传目录、web.config 里的数据库连接串 / machineKey / SMTP 凭据）、能写 `%TEMP%`、能主动出网。这些凭据和密钥被读走后可以在任意时间、从任意位置使用（延时连库、用 machineKey 伪造 ViewState 或认证票据做无文件持久化），所以影响面要按执行身份的可达面逐项清点，machineKey 与数据库凭据一律轮换止损，并明确哪些结论受证据边界限制。

## 原理

- **低权不等于低危**：应用程序池身份不是 SYSTEM，但运行站点需要读站点目录，因此 RCE 后能读 `web.config`（数据库连接串、显式配置的 machineKey、SMTP 凭据）、站点源码与上传目录；同时应用池身份通常可写 `%TEMP%`（回显文件、临时载荷），并可主动发起出站连接（C2 可能）。「读配置、写临时、出网」三件事凑齐，就能把影响延后。
- **为什么「没有外联」不等于安全**（三类延后利用面）：
  1. `web.config` 里的数据库口令被读走后，攻击者可以在任意时间、从任意位置直连数据库，主机侧看不到外联；要判断数据是否被取走，需要数据库审计日志与网络流量，单靠主机侧看不出来。
  2. `machineKey` 若被站点显式配置并泄露，可用来伪造 ViewState 或认证票据，实现不落文件、不依赖站点写权限的持久化。
  3. 站点源码泄露业务逻辑、内部接口与硬编码凭据。
- **现场边界**：数据库在本机、3306 未对公网开放，属于「没有进一步扩大」的运气成分；能读连接串不等于已经拖库。本次没有内存镜像，只保留了进程快照与日志，无法排除内存马（编译缓存里的注入页会随应用池回收消失，内存中已加载的程序集不会）。

## 触发条件

- 已在 IIS + 经典 ASP.NET 站点上确认命令/代码执行（如 ASP.NET 动态编译注入 RCE，见关联的取证定性卡），执行身份为应用程序池账号。
- 主机侧暂无外联告警，或已查 Established 连接未见异常，需要判断影响面与残余风险。
- 能访问站点目录与 `web.config`、`%TEMP%`、进程与网络连接列表、计划任务/服务、事件日志。

## 利用步骤

1. **按执行身份清点可达面**：站点目录（源码、上传目录、web.config）、`web.config`（connectionString / machineKey / SMTP 凭据）、`%TEMP%` 写权限、出站网络。
2. **检查 web.config 泄露面**：递归找站点 `web.config` 并搜 `connectionString|password|server=|uid=` 与 `machineKey`。
3. **核对数据库暴露面**：`Test-NetConnection -ComputerName 127.0.0.1 -Port 3306`、`Get-NetFirewallRule -DisplayGroup "MySQL"`——确认数据库是否仅本机、3306 是否对公网开放。
4. **核对出站连接**：`Get-NetTCPConnection -State Established`，按远端地址排序，区分业务连接与可疑外联。
5. **核对持久化面**：是否新增计划任务/服务；对既有 Administrator 权限的任务脚本/程序核对文件大小、时间与 SHA-256（确认未被替换）；抽查 WMI 事件订阅与本地用户。
6. **处置**：不论日志能否证明泄露，一律轮换 machineKey 与数据库凭据（成本低）；收敛 3306 等内部端口暴露；补丁根治；之后用数据库审计日志与流量回答「数据是否被取走」。

## PoC

```powershell
# 连接串 / machineKey / 口令暴露面
Get-ChildItem C:\inetpub\wwwroot -Recurse -Filter web.config |
  ForEach-Object { $_.FullName; Select-String $_.FullName -Pattern 'connectionString|machineKey|password|server=|uid=' }

# 数据库是否可达 / 3306 暴露
Test-NetConnection -ComputerName 127.0.0.1 -Port 3306
Get-NetFirewallRule -DisplayGroup "MySQL" -ErrorAction SilentlyContinue

# 当前已建立的外联（区分业务与可疑）
Get-NetTCPConnection -State Established |
  Select-Object RemoteAddress,RemotePort,OwningProcess | Sort-Object RemoteAddress

# 既有管理员任务文件未被替换（大小/时间/哈希）
Get-Item 'D:\...\backup_db.bat','D:\...\main_2.exe' |
  Select FullName,Length,CreationTime,LastWriteTime
Get-FileHash 'D:\...\backup_db.bat','D:\...\main_2.exe' -Algorithm SHA256

# WMI 事件订阅与本地用户
Get-CimInstance -Namespace root\Subscription -Class __EventFilter -ErrorAction SilentlyContinue
Get-LocalUser | Select Name,Enabled,LastLogon
```

```text
现场观察（原文脱敏）：
- 执行身份 IIS APPPOOL\DefaultAppPool，非 SYSTEM
- 数据库在本机，3306 未对公网开放
- 已建立连接未见陌生公网地址；备份任务上次执行结果为失败（结果码 1），
  既可能是攻击者干扰也可能是既有故障，需对比历史记录定性
```

## 变体与关联

- **关联**：[[defense-incident-response-iis-aspnet-dynamic-compile-rce-four-layer-triage]]（如何定性执行）、[[defense-hardening-aspnet-dynamic-compile-rce-patch-switch-filter-machinekey-audit]]（补丁/缓解/轮换步骤）、[[defense-hardening-aspnet-webconfig-connectionstring-machinekey-rsa-encrypt]]（平时把 web.config 的 connectionStrings/machineKey 加密降权）、[[defense-incident-response-wmi-event-subscription-sysmon-triage-cleanup]]（WMI 事件订阅持久化排查）、[[defense-incident-response-windows-persistence-triage-run-schtask-service]]（计划任务/服务/自启项排查）。
- **变体**：站点未显式配置 machineKey 时泄露面不同，但仍建议轮换；数据库与应用同机时重点看 3306 监听地址与防火墙；应用池自定义账号时站点目录 ACL 往往更宽，可达面更大。
- **边界**：无内存镜像不能排除内存马；无数据库审计不能断言未拖库；连接串可读只证明有潜在利用面，不等于已发生取数。

## 检测与防御

- **检测**：对站点目录、`web.config` 的异常读取做审计/告警（EDR 文件访问、Sysmon 文件读取事件）；监控 w3wp 进程异常外联；定期核对计划任务/服务/WMI 订阅的文件完整性。
- **防御**：数据库与 Web 应用分权，数据库账号最小权限且仅本机/内网监听；`web.config` 敏感段加密或改用受管身份/Trusted_Connection；应用池最小权限、禁止向站点目录写入；出站白名单；machineKey 泄露即轮换并作废旧票据；收敛公网暴露面。
