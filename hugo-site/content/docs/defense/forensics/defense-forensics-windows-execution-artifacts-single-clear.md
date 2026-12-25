---
id: defense-forensics-windows-execution-artifacts-single-clear
title: Windows 文件执行痕迹 artifacts 位置与单条清除：Prefetch、UserAssist、MUICache、ShimCache、BAM 等
type: scenario
domain: defense
path: defense/forensics
technique: windows-execution-artifacts-single-clear
tags:
- windows
- forensics
- anti-forensics
- registry
- prefetch
- event-log
- execution-artifacts
- shimcache
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1225
  verified_at: '2026-12-14T06:40:33+08:00'
  notes: 已对照原文全文与36张图核对：4688/592、Program-Inventory(800/900/901/903/904/905/907/908)、Program-Telemetry(500/505)、ShimCache 导出-重启-导入、UserAssist/MUICache/RunMRU/AppCompatFlags/BAM/RecentApps、Prefetch/JumpLists/RecentFileCache/Amcache/SRUM/ActivitiesCache.db、计划任务均与原文一致；原文未展开的单条清除已如实注明
url: /docs/defense/forensics/defense-forensics-windows-execution-artifacts-single-clear/
draft: false
kb_aliases:
- Windows 文件执行记录
- 执行痕迹清理
- Prefetch 清理
- UserAssist 删除
- ShimCache 覆盖
- BAM RecentApps
- Amcache 取证
- 反取证单条清除
---

## 一句话结论

Windows 的文件执行痕迹分散在安全日志（4688/592）、Application-Experience 事件日志（Program-Inventory/Program-Telemetry）、注册表（ShimCache、UserAssist、MUICache、RunMRU、AppCompatFlags、BAM、RecentApps）与文件（Prefetch、JumpLists、RecentFileCache/Amcache、SRUM、ActivitiesCache.db、计划任务）等多处；拿到主机权限后可按 artifact 逐项单条删除，其中实时更新的记录直接删键值/文件即可，ShimCache 因只在重启时更新，可用"导出→重启→导入"覆盖来清除。

## 原理

- 这些痕迹是 Windows 兼容性与易用性机制的副产物：AppCompat 缓存（ShimCache/Amcache）、Prefetch、UserAssist、MUICache、BAM、RecentApps、Timeline 等在程序启动、资源管理器打开或兼容性检查时自动记录程序路径与时间。
- 每个 artifact 的存储介质和更新时机独立：事件日志在 `%SystemRoot%\System32\winevt\Logs\*.evtx`，注册表类在 HKLM/HKCU 对应键，Prefetch 在 `C:\Windows\Prefetch\*.pf`，时间轴在 `ActivitiesCache.db`（SQLite），计划任务在任务库。
- 单条清除是否可行取决于更新时机：UserAssist/MUICache/RunMRU/AppCompatFlags/BAM/RecentApps/Prefetch/JumpLists/ActivitiesCache 为实时更新，删除对应键值/文件/数据库记录后，除非程序再次运行否则不会重建；ShimCache 的注册表值只在重启时更新，因此可先导出当前值，操作后重启使其写入新记录，再导入旧值覆盖。
- 取证边界：ShimCache 中存在记录不等于文件一定被执行过（也可能只是路径被检查），需要与 4688、Prefetch、Amcache 等交叉印证；反之，artifact 被删造成的时间线断档本身就是可疑信号。

## 触发条件

- 攻击方：已获得 Windows 主机管理员/SYSTEM 权限，需要清除文件执行痕迹避免取证关联。
- 取证方：已获取主机镜像、注册表导出或在线主机访问权限，需要读取执行痕迹并判断哪些位置可被单条清除。
- 目标系统为 Windows 7/Server 2008 及以上（4688 自 Vista/2008 起；BAM 需 Windows 10 1709+；RecentApps/Timeline 为 Windows 10 特性）。

## 利用步骤

1. 定位并读取各 artifact：
   - 进程创建：安全日志 4688（XP/2003 为 592），`wevtutil qe security /rd:true /f:text /q:"Event[System[(EventID=4688)]]"`。
   - 软件活动：`wevtutil qe /f:text Microsoft-Windows-Application-Experience/Program-Inventory`（800/900/901/903/904/905/907/908）与 `.../Program-Telemetry`（500/505）。
   - 注册表：ShimCache（`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`）、UserAssist（`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`，ROT-13）、MUICache、RunMRU、AppCompatFlags\Layers、BAM（`HKLM\SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}`）、RecentApps。
   - 文件：`C:\Windows\Prefetch`、`%APPDATA%\Microsoft\Windows\Recent`、`C:\Windows\AppCompat\Programs\RecentFileCache.bcf`/`Amcache.hve`、`C:\Windows\System32\sru\SRUDB.dat`、`ActivitiesCache.db`、计划任务。
   - 解析工具按 artifact 选用：AppCompatCacheParser/ShimCacheParser、UserAssistView、MUICacheView、ExecutedProgramsList、PECmd、RecentFileCacheParser、AmcacheParser、srum-dump、sqlite3。
2. 按 artifact 清除：
   - 实时更新的注册表类：删除对应键值（UserAssist/MUICache/RunMRU/AppCompatFlags/BAM/RecentApps）。
   - Prefetch：按 PECmd 结果删除对应 `.pf` 文件。
   - JumpLists：清除 `%APPDATA%\Microsoft\Windows\Recent` 下文件。
   - ActivitiesCache：删除 SQLite 中对应记录。
   - 计划任务：`schtasks.exe /delete /tn <Task_name> /F`。
   - ShimCache：`reg export` 导出当前值 → 重启（仅重启会更新）→ `reg import` 用旧值覆盖。
   - 4688/Program-Inventory/Program-Telemetry/Amcache/SRUM 的单条删除原文未展开（仅给出外部参考），SRUM 原文标注"待补充"。
3. 重新查询对应位置验证记录消失；注意多个 artifact 需同时处理，否则残留会互相印证。

## PoC

```bat
:: ShimCache：导出 -> 重启 -> 导入覆盖
reg export "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache" ShimCache.reg
:: （重启后）
reg import ShimCache.reg

:: 实时更新的注册表痕迹：删除单条键值
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" /v a /f

:: Prefetch / JumpLists
del "C:\Windows\Prefetch\EVIL.EXE-XXXXXXXX.pf"
del "%APPDATA%\Microsoft\Windows\Recent\*"

:: 计划任务
schtasks.exe /delete /tn test /F
```

```text
# BAM 记录的执行时间（FILETIME 64 位小端）可用 w32tm 或 PowerShell 转换
w32tm.exe /ntte 131781889970180000
powershell -c "[datetime]::FromFileTime(0x1d42eee43808fa0)"
```

## 变体与关联

- 变体（Amcache.hve 被占用）：运行时直接解析会报"正由另一进程使用"，用 shadow copy 复制到其他目录后离线解析；清除同理需离线操作。
- 变体（ShimCache 顺序）：先导出干净值，执行敏感操作后重启触发 ShimCache 更新，再导入旧值覆盖，避免重启把新记录写进缓存。
- 关联：[[defense-forensics-multisource-timeline-log-clear]]（事件日志被批量清除后靠多源时间线重建，正对应本条的单条清除边界）；[[defense-detection-lateral-wmi-service-schtasks-log-footprint]]（计划任务/服务在日志中留下的足迹）。
- 边界：单条清除只影响指定记录，不改动其他 artifact；被删除键值/文件后的空缺与时间断档本身就是取证线索。

## 检测与防御

- 检测：同一程序在 4688、Prefetch、UserAssist、Amcache 等 artifact 中记录不一致；RunMRU/MUICache/UserAssist 整键缺失或 MRUList 与键值不匹配；Prefetch 数量异常少或时间线断档；计划任务创建后又被删除；Security 日志出现 1102/104 清除事件。
- 防御：开启"审核进程创建"并记录命令行；事件日志实时转发 SIEM，避免本地被单条删除；定期备份 Prefetch/Amcache 与注册表执行痕迹键；对相关注册表键和目录做完整性监控；最小化管理员权限。
- 取证注意：不要只依赖单一 artifact；发现某类痕迹缺失时，应优先检查其余同类位置是否也被人为清理。
