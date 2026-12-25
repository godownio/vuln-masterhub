---
id: web-generic-sqli-mssql-xp-servicecontrol-sharedaccess-agent
title: MSSQL xp_servicecontrol 服务控制：'stop','sharedaccess' 停 ICS 关闭 Windows 防火墙，'start','SQLSERVERAGENT' 启动 SQL Server 代理以运行攻击作业
type: scenario
domain: web
path: web/generic/sqli
technique: mssql-xp-servicecontrol-sharedaccess-agent-service-control
tags:
- sqli
- mssql
- sql-server
- xp-servicecontrol
- service-control
- firewall
- sql-server-agent
- post-exploitation
- t-sql
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1470
  verified_at: '2026-12-21T13:15:02+08:00'
  notes: 已对照原文及 img07/08 核对：exec xp_servicecontrol stop sharedaccess 与 start SQLSERVERAGENT 两条命令与原文一致，停 ICS 即关防火墙/启 Agent 跑 SQL 作业的意图表述与原文一致；原文未给受影响版本，未设 affected_versions。
url: /docs/web/generic/sqli/web-generic-sqli-mssql-xp-servicecontrol-sharedaccess-agent/
draft: false
kb_aliases:
- xp_servicecontrol
- sharedaccess 关闭防火墙
- SQLSERVERAGENT 启动
- MSSQL 启停 Windows 服务
- MSSQL 关防火墙
- xp_servicecontrol start stop
---

## 一句话结论

MSSQL 扩展存储过程 `xp_servicecontrol` 可按 `exec xp_servicecontrol '<start|stop|pause|continue>','<服务名>'` 启停 Windows 服务：攻击者用它 `stop` `sharedaccess`（Internet Connection Sharing / Windows 防火墙相关服务）关闭 Windows 防火墙，再 `start` `SQLSERVERAGENT` 启动 SQL Server 代理服务，以便通过 SQL 作业（Agent job）执行攻击命令。

## 原理

- **xp_servicecontrol**：SQL Server 扩展存储过程，调用 Windows 服务控制管理器启停本机服务；语法 `xp_servicecontrol N'action', N'service'`（action：start/stop/pause/continue；service 为短服务名）。原文未展开权限要求，按 SQL Server 常规需 sysadmin 级高权限（且 SQL Server 服务账户要有控制目标服务的权限）。
- **停 sharedaccess**：`exec xp_servicecontrol 'stop','sharedaccess';` — `SharedAccess` 是 Internet Connection Sharing (ICS) 服务，旧版 Windows（XP/2003）中 Windows 防火墙依赖它；停掉它等于关闭 Windows 防火墙，让主机对外暴露的端口/入站连接不再被拦。
- **启 SQLSERVERAGENT**：`exec xp_servicecontrol 'start','SQLSERVERAGENT';` — SQL Server 代理默认可能未启动；启动后可用 msdb 的 `sp_add_job` / `sp_add_jobstep`（CmdExec/PowerShell 子系统）/ `sp_start_job` 让 SQL 作业以 Agent 服务账户执行命令（原文：启动 SQL Server 代理服务，以运行包含各种攻击命令的 SQL 作业）。
- **为什么成立**：`xp_servicecontrol` 默认扩展过程可用；旧式部署中 SQL Server 服务账户常为 LocalSystem/管理员，能控制本机服务。

## 触发条件

- 已获得 MSSQL sysadmin（或可执行 `xp_servicecontrol` 的高权限）。
- SQL Server 服务账户对目标服务有 SERVICE_START/SERVICE_STOP 权限（LocalSystem/管理员配置常见）。
- 目标为 Windows；关防火墙用旧版含 SharedAccess 服务的系统（XP/2003），启 Agent 需已安装 SQL Server 代理服务。

## 利用步骤

1. 确认 sysadmin 权限与 `xp_servicecontrol` 可用。
2. 关闭防火墙：`exec xp_servicecontrol 'stop','sharedaccess';`
3. 启动 SQL Server 代理：`exec xp_servicecontrol 'start','SQLSERVERAGENT';`
4. 用 Agent 作业执行命令（见关联卡）：`sp_add_job` → `sp_add_jobstep @subsystem='CmdExec'` → `sp_start_job`。
5. 需要时 `exec xp_servicecontrol 'start','sharedaccess';` 恢复（原文未述）。

## PoC

```sql
-- 关闭 Windows 防火墙（停 ICS/SharedAccess 服务）
exec xp_servicecontrol 'stop','sharedaccess';

-- 启动 SQL Server 代理服务，准备运行含攻击命令的 SQL 作业
exec xp_servicecontrol 'start','SQLSERVERAGENT';
```

（原文 img07 / img08 内容；action 与 service 均作为字符串参数。）

## 变体与关联

- 关联 `[[web-generic-sqli-mssql-agent-job-cmdexec-ftp-download]]`：SQL Agent 作业 CmdExec 执行命令/下载。
- 关联 `[[pentest-privilege-escalation-sqlserver-agent-job-service-account-printspoofer]]`：Agent 作业以服务账户运行后用 PrintSpoofer 提权。
- 关联 `[[pentest-initial-access-tftp-put-webroot-cgi-webshell]]`：经 webshell 执行 `net stop sharedaccess` 关 XP 防火墙（同一目的的另一通道）。
- 关联 `[[web-generic-sqli-mssql-default-trace-disable-sp-trace-setstatus]]`：同节观察到的另一类「修改安全配置」操作。
- 关联 `[[pentest-privilege-escalation-mssql-sp-addextendedproc-restore-dropped-xp]]`：`xp_servicecontrol` 等扩展过程被删除后的恢复。
- 变体：`xp_servicecontrol` 还支持 `'pause'`/`'continue'`；可启停的其它服务取决于服务账户权限（原文仅给出 sharedaccess 与 SQLSERVERAGENT 两例）。
- 边界：服务账户权限不足、服务不存在、`xp_servicecontrol` 被移除/禁用、新版系统无 SharedAccess 服务时失效。

## 检测与防御

- 检测：`xp_servicecontrol` 调用（SQL Server Audit/Extended Events 或错误日志）；SharedAccess / SQLSERVERAGENT 服务状态变化（Windows 系统日志 7036）；SQL Agent 新增作业与 CmdExec/PowerShell 步骤；由 SQL Server 进程上下文发起的服务控制。
- 防御：SQL 账号最小权限（普通账号不得 sysadmin）；限制或移除不需要的 `xp_servicecontrol`；SQL Server 服务账户降权为虚拟账户/低权域账户；Windows 防火墙与服务控制权限按最小权限配置；监控 Agent 作业创建/启动与异常服务变更。
