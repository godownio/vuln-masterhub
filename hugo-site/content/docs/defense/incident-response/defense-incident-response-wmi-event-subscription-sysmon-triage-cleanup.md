---
id: defense-incident-response-wmi-event-subscription-sysmon-triage-cleanup
title: WMI 事件订阅后门应急排查与清除：Sysmon 19/20/21 锁定 EventFilter/EventConsumer/Binding，Autoruns WMI 页或 Remove-WmiObject 删除三件套
type: scenario
domain: defense
path: defense/incident-response
technique: wmi-event-subscription-triage-sysmon-19-20-21-remove-wmiobject
tags:
- incident-response
- windows
- persistence
- wmi
- event-subscription
- sysmon
- detection
- cleanup
- command-line-event-consumer
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:42:51+08:00'
  notes: 已对照原文及图片(03/05/06/07/08/10/11)核对：Empire Invoke-WMI 选项、Sysmon 19/20/21 字段、Get-WMIObject/Remove-WmiObject 三连删除与原文一致；已修正 PowerSploit 文件名为 Persistence.psm1；未执行命令
url: /docs/defense/incident-response/defense-incident-response-wmi-event-subscription-sysmon-triage-cleanup/
draft: false
kb_aliases:
- WMI 事件订阅后门排查
- WMI 持久化检测与清除
- WmiEventFilter 检测
- Sysmon 19/20/21 WmiEvent
- Remove-WmiObject 清除 WMI 订阅
- Autoruns WMI 选项卡
---

## 一句话结论

WMI 永久事件订阅后门由 `root\subscription` 命名空间下的 `__EventFilter`（触发条件）、`CommandLineEventConsumer` 等消费者（执行内容）与 `__FilterToConsumerBinding`（绑定）三件套组成；开启 Sysmon 的 WmiEvent 类事件后，三件套的注册分别留下 Event ID 19/20/21 日志（过滤器 WQL、消费者命令行、绑定关系），可据此定位后门；清除时用 Autoruns 的 WMI 选项卡右键 Delete，或用 PowerShell 对三类对象 `Get-WMIObject … | Remove-WmiObject` 删除并复核。

## 原理

- **三件套机制**：WMI 永久事件订阅由三个对象构成，缺一不可：
  - `__EventFilter`：WQL 查询定义触发条件（何时触发）；
  - `__EventConsumer`：定义触发后执行的动作，最常见 `CommandLineEventConsumer`（直接执行命令行）；
  - `__FilterToConsumerBinding`：把指定 Filter 与 Consumer 关联，绑定后订阅才生效。
  三对象存放在 WMI 仓库的 `root\subscription` 命名空间，不在注册表 Run 键或启动目录中，重启后仍然有效；消费者通常以 WMI 服务身份（SYSTEM）运行。
- **本文的复现样本**：Empire 的 `powershell/persistence/elevated/wmi` 模块（Name: Invoke-WMI，源自 PowerSploit 的 Persistence.psm1）一键建立订阅：`NeedsAdmin True`、`OpsecSafe False`，必需参数 `SubName` 取 `Updater`，`AtStartup True` 表示开机 5 分钟内触发，Listener 为 http。运行后回显 “WMI persistence established using listener http with OnStartup WMI subscription trigger.”
  - Filter（Name `Updater`，EventNamespace `root\CimV2`）：`SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND TargetInstance.SystemUpTime >= 240 AND TargetInstance.SystemUpTime < 325`——系统运行满 240 秒且不足 325 秒时触发；
  - Consumer：`CommandLineEventConsumer`，Name `Updater`，Destination 为 `powershell.exe -NonI -W hidden -enc <Base64 stager>`；
  - Binding：`CommandLineEventConsumer.Name="Updater"` ↔ `__EventFilter.Name="Updater"`。
- **为什么 Sysmon 能看见**：Sysmon 配置捕获 WmiEventFilter / WmiEventConsumer / WmiEventConsumerToFilter 时，三个对象被注册的瞬间分别产生三条日志：
  - **Event ID 19** `WmiEvent (WmiEventFilter activity detected)`：记录 WMI 命名空间、过滤器名称与过滤表达式（即完整 WQL）；
  - **Event ID 20** `WmiEvent (WmiEventConsumer activity detected)`：记录消费者名称、类型与目标（Command Line 消费者带出完整命令行，本例即含 Base64 stager 的 powershell）；
  - **Event ID 21** `WmiEvent (WmiEventConsumerToFilter activity detected)`：记录消费者名与过滤器路径（绑定关系）。
  因此一次订阅建立会在时间线上留下相邻的 19 → 20 → 21 三条事件（本例为 18:54:39.869 / 18:54:39.884 / 18:54:56.212，用户 IEWIN7\IEUser，Operation: Created），一次性暴露触发条件、执行载荷与绑定关系。

## 触发条件

- 受检主机为 Windows，攻击者已取得管理员/SYSTEM 权限并可能已在 `root\subscription` 建立永久事件订阅。
- 取证侧已部署 Sysmon 且配置包含 WmiEventFilter / WmiEventConsumer / WmiEventConsumerToFilter 规则（否则无 19/20/21，只能直接查询 WMI 仓库）。
- 清除操作需要管理员权限（读写 `root\subscription`）。
- 原文在 Windows 7（IEWIN7）测试环境复现；凡支持 WMI 永久事件订阅的 Windows 版本均适用同一排查与删除方法。

## 利用步骤

1. **配置 Sysmon 日志**：确保 Sysmon 配置捕获 WmiEventFilter、WmiEventConsumer、WmiEventConsumerToFilter 活动（原文引用 Roberto Rodriguez（@Cyb3rWard0g）的 Sysmon 配置文件可捕获这三类事件），安装/更新命令：
   ```cmd
   sysmon.exe -i -c .\config_file.xml
   ```
2. **读 Sysmon 日志定位三件套**：按 Event ID 19/20/21（rule: WmiEvent）过滤：
   - 19 看 `EventNamespace`、`Name`、`Query`（触发条件，本例 SystemUpTime 240–325 窗口）；
   - 20 看 `Name`、`Type`（Command Line）、`Destination`（完整命令行，本例为 `powershell -NonI -W hidden -enc …`）；
   - 21 看 `Consumer` 与 `Filter` 字段，串起绑定关系。
   三条相邻出现即还原一次订阅建立；名称可能伪装成 `Updater` 这类不起眼字样。
3. **Autoruns 图形清除**：以管理员身份运行 Autoruns → 切到 **WMI** 选项卡 → 在 WMI Database Entries（WMI 数据库条目）中定位可疑消费者条目（如 Updater / Windows PowerShell / powershell.exe）→ 右键 → Delete。
4. **PowerShell 命令行清除**：对三件套先查后删（原文命令，引号已改为 ASCII）：
   ```powershell
   # 查看
   Get-WMIObject -Namespace root\Subscription -Class __EventFilter -Filter "Name='Updater'"
   Get-WMIObject -Namespace root\Subscription -Class CommandLineEventConsumer -Filter "Name='Updater'"
   Get-WMIObject -Namespace root\Subscription -Class __FilterToConsumerBinding -Filter "__Path LIKE '%Updater%'"
   # 删除
   Get-WMIObject -Namespace root\Subscription -Class __EventFilter -Filter "Name='Updater'" | Remove-WmiObject -Verbose
   Get-WMIObject -Namespace root\Subscription -Class CommandLineEventConsumer -Filter "Name='Updater'" | Remove-WmiObject -Verbose
   Get-WMIObject -Namespace root\Subscription -Class __FilterToConsumerBinding -Filter "__Path LIKE '%Updater%'" | Remove-WmiObject -Verbose
   ```
   原文截图回显三条 Remove-WmiObject 均成功（目标依次为 `__EventFilter.Name="Updater"`、`CommandLineEventConsumer.Name="Updater"`、`__FilterToConsumerBinding.Consumer="CommandLineEventConsumer.Name=\"Updater\"",Filter="__EventFilter.Name=\"Updater\""`）。更稳妥的顺序是先删 Binding，再删 Consumer/Filter（避免先删 Filter/Consumer 后残留悬空绑定）；订阅名称未知时，先用 `Get-WmiObject -Namespace root\subscription -Class __EventConsumer` 等全量枚举再删。
5. **复核**：再次运行 Autoruns（WMI 选项卡中该条目应消失），并用上面三条 Get-WMIObject 查询确认无残留；三连查为空才算清除完成。

## PoC

原文 Sysmon 日志截图中的三件套取证样本（Event ID 19/20/21 关键字段）：

```text
Event ID 19  EventType: WmiFilterEvent    Operation: Created    EventNamespace: "root\CimV2"    Name: "Updater"
Query: SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND TargetInstance.SystemUpTime >= 240 AND TargetInstance.SystemUpTime < 325

Event ID 20  EventType: WmiConsumerEvent  Operation: Created    Name: "Updater"    Type: Command Line
Destination: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NonI -W hidden -enc <Base64 stager>

Event ID 21  EventType: WmiBindingEvent   Operation: Created
Consumer: "CommandLineEventConsumer.Name=\"Updater\""    Filter: "__EventFilter.Name=\"Updater\""
```

清除命令见“利用步骤”第 4 步（Get-WMIObject + Remove-WmiObject 三连）。说明：以上为对原文复现结果的取证/清除命令整理，未在本机执行；原文未给出绕过或建立订阅的手工命令（由 Empire 模块生成）。

## 变体与关联

- 攻击侧创建方法与更多变体（ActiveScriptEventConsumer 无文件订阅、实例创建/定时器触发器等）：[[pentest-persistence-wmi-permanent-event-subscription]]。
- 时间窗 WQL 触发 + 白加黑部署的变体：[[pentest-persistence-wmi-event-time-window-clean-binary-sideload]]。
- 其他 Windows 持久化排查面（Run 键/计划任务/服务）：[[defense-incident-response-windows-persistence-triage-run-schtask-service]]；护网前自查基线：[[defense-incident-response-hvv-pre-inspection-windows-linux-baseline]]。
- 变体：消费者换成 `ActiveScriptEventConsumer`（VBScript/JScript 无文件），Event 20 的 Type/Destination 形态不同，需检查 ScriptText；订阅名不一定是 `Updater`，以 19/20/21 中的 Name 为线索。
- 变体：`__FilterToConsumerBinding` 没有独立 Name，`-Filter "Name=…"` 查不到，必须用 `__Path LIKE '%<Name>%'` 或全量枚举。
- 无 Sysmon 时的兜底：直接 `Get-WmiObject -Namespace root\subscription -Class __EventFilter / __EventConsumer / __FilterToConsumerBinding` 全量枚举；WMI-Activity/Operational 日志中的永久订阅注册事件（如 5861）可作补充线索（见关联卡）。
- 边界：Sysmon 配置未包含 WmiEvent 规则，或订阅建立早于 Sysmon 安装，则 19/20/21 无日志，需依赖 WMI 仓库实时查询。

## 检测与防御

- **Sysmon 检测**：Event ID 19/20/21 相邻时间出现；19 的 Query 含 `SystemUpTime`/`Win32_LocalTime` 等延迟窗口；20 的 Destination 含 `powershell -enc`/Base64、cmd、mshta 等；Name 使用 `Updater`、`WindowsUpdate` 类通用伪装名。
- **日志补充**：WMI-Activity/Operational 日志的永久订阅注册事件；审核对 `root\subscription` 的对象创建（如 4662 类审计 / wmic、PowerShell 写 WMI 仓库）；对 `Get-WMIObject`/`Set-WmiInstance` 操作 `root\subscription` 的进程做告警。
- **防御**：最小化管理员权限；对 `root\subscription` 设置 ACL/审计；限制 wmic/PowerShell 滥用（应用白名单、ASR）；部署含 WmiEvent 规则的 Sysmon 配置；EDR 监控 WMI 仓库写入与异常消费者。
- **清除后复核**：Autoruns WMI 页与 Get-WMIObject 三连查均应为空；若只删了 Filter/Consumer，必须额外确认 Binding 无残留；先保留 Sysmon 日志与消费者命令行（Base64 载荷）作为证据再清理。
