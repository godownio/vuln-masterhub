---
id: defense-forensics-windows-usb-setupapi-kernelpnp-devicesetup-amcache-timeline
title: Windows USB 设备接入与驱动安装溯源：SetupAPI.dev.log 的 USBSTOR 条目、Kernel-PnP 400/410/420 事件、DeviceSetupManager 就绪事件与 Amcache 驱动记录交叉验证
type: scenario
domain: defense
path: defense/forensics
technique: windows-usb-setupapi-kernelpnp-devicesetup-amcache-timeline
tags:
- windows
- forensics
- usb
- setupapi
- kernel-pnp
- evtx
- amcache
- incident-response
- driver
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1096
  verified_at: '2026-12-12T22:55:55+08:00'
  notes: 已通读全文并逐张核对23张图：setupapi节结构/USBSTOR硬件ID/驱动节点/类GUID、Kernel-PnP 400-430与Driver Watchdog 45、DeviceSetupManager 2206/779、AmcacheParser输出CSV均与卡片一致；无比赛名；原文未声明受影响版本故不设versions；未复跑命令。
url: /docs/defense/forensics/defense-forensics-windows-usb-setupapi-kernelpnp-devicesetup-amcache-timeline/
draft: false
kb_aliases:
- USB 设备接入痕迹排查
- BadUSB 排查
- SetupAPI.dev.log 解析
- USBSTOR 日志取证
- Kernel-PnP 410 设备启动
- DeviceSetupManager 779 就绪
- Amcache DriverPackages
- U 盘插拔时间线
- VID PID 设备识别
---

## 一句话结论

Windows 在每次 USB 设备接入/驱动安装时会在多个相互独立的痕迹里留下带时间戳的记录：`C:\Windows\INF\setupapi.dev.log` 按 `>>>…<<<` 分节记录以 `USBSTOR\DISK&VEN_<厂商>&PROD_<产品>&REV_<版本>\<序列号>` 为硬件 ID 的设备安装全过程；`Kernel-PnP/Configuration` 日志用事件 400/410/411/420/421/430 记录设备"已配置/已启动/启动问题/已删除/无法删除/需进一步安装"；`DeviceSetupManager` 的 Admin 2206 与 Operational 779 记录设备名、容器 ID、任务数与"设备容器已进入就绪状态"；Amcache 则保存驱动包与设备 PnP 元数据。按 VID/PID、序列号与时间窗把四路交叉比对，即可还原"什么时间插过哪个 USB 设备、加载了哪个 INF/驱动、是否可疑"。

## 原理

- **设备安装管线**：USB 设备插入后，PnP 管理器枚举设备、由 hub 驱动按设备描述符生成硬件 ID（`USB\VID_<4位十六进制厂商码>&PID_<4位产品码>&REV_<版本>`，复合设备再带 `&MI_xx` 接口号），SetupAPI 再到驱动仓库里按硬件 ID/兼容 ID 匹配 INF 并安装。每一步都被写入 setupapi 文本日志和 ETW 事件日志，形成互补痕迹。
- **setupapi.dev.log 格式**：每节以 `>>>` 开始、`<<<` 结束，节头带 `[Device Install (…) - <硬件ID>]` 与 `Section start <日期时间>`；行首的类别前缀表示操作类型——`dvi:`（设备安装）、`dvs:`（驱动安装/Driver Setup）、`ndv:`（新建设备向导）、`inf:`（INF 处理）、`sto:`（驱动仓库）、`ump:`（用户模式 PnP）、`reg:`（注册表）、`sig:`（签名验证）、`ui:`、`bak:`、`cci:`、`cpy:`、`flq:`、`prp:` 等。节内可以看到 `DIF_UPDATEDRIVER_UI` 的进入/退出码（`0xe000020e` 表示无更新驱动、`0x4c7` 常见于策略禁用 Windows Update 搜索）、`{Build Driver List}` 依次尝试的硬件 ID、`Created Driver Node`（HardwareID、InfName、DevDesc、Section、Rank、Signer Score、DrvDate、Version）与 `{Select Best Driver}` 选中的 INF 和目标设备类 GUID。
- **日志开关**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\LogLevel` 控制详细程度，常见默认 `0x20004001`——低 16 位里常规级别 `0x1` 表示关闭设备安装日志、设备级别 `0x4000` 表示详细模式记录错误/警告/信息，`0x20000000` 表示写条目后不落盘（崩溃会丢日志）。排查前先读这个值，判断日志可信度与完整性；`LogMask` 控制事件类别，默认不存在即全开。
- **USB 设备标识的读法**：`USBSTOR\DISK&VEN__USB&PROD__SANDISK_3.2GEN1&REV_1.00\0501BA…047` 中 `USBSTOR` 表示 USB 存储类；`DISK` 为子类（磁盘）；`VEN`/`PROD` 为供应商/产品字符串；`REV` 为固件版本；最后一段是设备唯一序列号（同型号不同设备也不同）。`VID_0781&PID_5591` 这类 ID 可用 USB ID 数据库反查厂商与型号（例：VID 0781 为 SanDisk，PID 5591 为 Ultra Flair）——排查时用 VID/PID 判断"这到底是什么设备"，用序列号判断"是不是同一支设备"。
- **为什么必须多源交叉**：setupapi 日志只记录安装动作，不能直接表示设备此后一直在线；Kernel-PnP 的 400/410/420 提供配置/启动/删除的运行时事件；DeviceSetupManager 的 2206（Admin）带 `Prop_DeviceName`、`Prop_TaskCount`、`Prop_ContainerId`，779（Operational）在 `Task: 0` 时表示设备容器配置完成；Amcache 保存持久化的驱动包/设备记录，可在日志被清理后补位。`Prop_ContainerId` 虽是 UUID，但同一设备换接口/重新枚举可能变化（文章实测同一鼠标/U 盘出现过不同 UUID），不能只用它筛选同一设备。
- **取证价值**：BadUSB/恶意 HID、内鬼拷数据、U 盘传播病毒等场景中，"何时接入过什么设备、加载了哪个驱动/INF、序列号是多少"是串联后续文件访问、网络外联时间线的关键锚点；反之攻击者也可能清理日志或改 LogLevel 降低可见性。

## 触发条件

- 拿到可读的 Windows 系统盘镜像/在线主机，能访问 `C:\Windows\INF\setupapi.dev.log`、`C:\Windows\System32\winevt\Logs` 下相关 evtx 与 `C:\Windows\appcompat\Programs\Amcache.hve`。
- 目标机在设备接入时各类日志处于开启状态（setupapi 的 LogLevel 未被关闭；Kernel-PnP/DeviceSetupManager 日志未被清除/禁用）。
- 需要回答的问题属于：USB 接入历史、驱动安装来源、外设身份识别、可疑设备（HID 注入/存储外带）排查。
- 注意：文章环境为 Windows 11（10.0.22631）；Windows 7/10 的日志字段与事件 ID 大体一致，但个别字段（如 DeviceSetupManager）在旧版本可能缺失。

## 利用步骤

1. **先看 setupapi.dev.log 覆盖面**：打开 `C:\Windows\INF\setupapi.dev.log`，确认 `[Device Install Log]` 头与 `[Boot Session]` 分段；同时读注册表 `LogLevel` 判断是否曾关闭/降级记录。
2. **定位 USB 存储设备**：搜索 `USBSTOR\DISK`，取节头中的 `VEN/PROD/REV`、末段序列号与 `Section start` 时间；用 VID/PID 数据库反查厂商型号（如 VID_0781&PID_5591→SanDisk Ultra Flair），并到设备管理器"硬件 ID"核对同一组 `USBSTOR\...` 值。
3. **读节内驱动决策**：记录 `Created Driver Node` 的 `InfName`、`Signer Score`（INBOX 为系统内置）、`Version`，`Select Best Driver` 的设备类 GUID（磁盘类 `4d36e967-e325-11ce-bfc1-08002be10318`），以及 `DIF_UPDATEDRIVER_UI` 的退出码，判断是否加载了非系统 INF。
4. **Kernel-PnP/Configuration 对时间**：在事件查看器按 `Microsoft-Windows-Kernel-PnP/Configuration` 过滤事件 ID 400（已配置）/410（已启动）/411（启动问题）/420（已删除）/421（无法删除）/430（需进一步安装）；在事件详情里看 `DriverSection`、`DriverInf`、`MatchingDeviceId`、`ParentDeviceInstance`（如 `USB\VID_0781&PID_5591\...`），与第 2 步的序列号/时间对齐。
5. **Kernel-PnP/Driver Watchdog**：查事件 45 的"设备启动处理长运行时间线程"，详情含设备实例（如 PCI\VEN_…）与 `Service`，用于发现异常慢启动/可疑驱动服务。
6. **DeviceSetupManager**：Admin 日志的 2206 事件读 `Prop_DeviceName`（如 LEGION M500）、`Prop_TaskCount`、`Prop_ContainerId`、`Prop_WorkTime_Milliseconds`；Operational 日志的 779 事件在 `Task: 0` 时为设备容器已就绪。同一设备在不同时间点任务数/容器 ID 可能变化，按设备名+VID/PID 综合归组。
7. **Amcache 兜底**：执行 `AmcacheParser.exe -f "C:\Windows\appcompat\Programs\Amcache.hve" --csv result`，在 `_Amcache_DriverPackages.csv`/`_DevicePnps.csv`/`_DeviceContainers.csv` 中取驱动 ID、硬件 ID、厂商、设备描述、类 GUID、INF 路径与时间，补齐日志缺失部分。
8. **串时间线**：把四路时间与后续文件拷贝、登录（4624/4625）、网络外联时间对齐，回答"设备何时接入、装了哪个驱动、之后发生了什么"。

## PoC

```text
# 1) setupapi 文本日志中的 USB 存储设备节（关键字检索）
findstr /i "USBSTOR\\DISK" C:\Windows\INF\setupapi.dev.log

# 2) Kernel-PnP 配置事件（PowerShell 按 Provider + EventID 过滤）
Get-WinEvent -FilterHashtable @{ProviderName='Microsoft-Windows-Kernel-PnP'; Id=400,410,411,420,421,430} -LogName 'Microsoft-Windows-Kernel-PnP/Configuration'

# 3) DeviceSetupManager 就绪事件
Get-WinEvent -FilterHashtable @{ProviderName='Microsoft-Windows-DeviceSetupManager'; Id=779} -LogName 'Microsoft-Windows-DeviceSetupManager/Operational'

# 4) Amcache 驱动/设备记录解析
AmcacheParser.exe -f "C:\Windows\appcompat\Programs\Amcache.hve" --csv result
```

说明：前三条为按文章字段（provider、事件 ID、日志路径）写出的等价命令；第 4 条为文章给出的 AmcacheParser 原命令。未在目标机复跑。

## 变体与关联

- **内存镜像变体**：无法访问磁盘时，用 Volatility2 `usbstor` 插件从内存中的 SYSTEM hive 恢复 USBSTOR 序列号、厂商型号与最后连接时间，见 [[defense-forensics-volatility2-usbstor-usb-device-history]]；本卡补的是磁盘日志侧的时间线与驱动安装过程。
- **注册表变体**：磁盘上的 SYSTEM hive 中 `Enum\USBSTOR\<设备类>\<实例ID>` 及 `Properties\{83da6326-…}\0064` 的 Last Connected 时间可作为第五路交叉源。
- **登录时间线关联**：Windows 登录溯源见 [[defense-incident-response-logparser-security-evtx-logon-traceback]]；无图形界面时的事件/命令矩阵见 [[defense-incident-response-windows-cli-only-triage-command-matrix]]。
- **边界**：日志被清空、LogLevel 被改为关闭、设备从未在记录开启后接入、或 Amcache 被清理时，单路证据会缺失，必须明确说明"证据不足"而不是推断设备不存在。

## 检测与防御

- **取证侧要点**：保存 setupapi.dev.log 与相关 evtx 的原始哈希；记录 LogLevel 当前值与修改时间（攻击者可能篡改以降低留痕）；对序列号做十六进制解码（若为不可打印字节）后再与文件系统 USN、LNK/JumpList 等交叉。
- **防守加固**：启用设备安装限制策略（仅允许白名单设备类/ID）；对 USB 存储与 HID 新设备接入做审计；把 `C:\Windows\INF\setupapi.dev.log` 与 Kernel-PnP/DeviceSetupManager 日志纳入集中采集，避免本地被清。
- **检测规则**：出现新的 `USBSTOR\DISK` 序列号且伴随大文件拷贝/外联；`Signer Score` 非 INBOX 且 INF 路径不在 `DriverStore\FileRepository`；短时间内大量 HID 设备安装（BadUSB 特征）；Kernel-PnP 410 与 DeviceSetupManager 779 时间与业务操作异常；setupapi 日志被截断或 LogLevel 被改为 0x1。
