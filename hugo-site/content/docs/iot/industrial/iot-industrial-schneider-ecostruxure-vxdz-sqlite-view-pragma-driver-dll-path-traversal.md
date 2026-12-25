---
id: iot-industrial-schneider-ecostruxure-vxdz-sqlite-view-pragma-driver-dll-path-traversal
title: 施耐德 EcoStruxure Operator Terminal Expert (Vijeo XD) 恶意 .VXDZ 项目文件 RCE：DriverConfig.db 视图 + pragma_database_list 实时泄露随机解压路径，ModuleName 路径遍历加载任意 DLL
type: scenario
domain: iot
path: iot/industrial
technique: schneider-vxdz-sqlite-view-pragma-database-list-driver-modulename-dll-path-traversal
tags:
- iot
- industrial
- hmi
- scada
- windows
- sqlite
- path-traversal
- dll-loading
- client-side
- cve
cve:
- CVE-2020-7494
- CVE-2020-7496
severity: high
confidence: high
affected_versions: V3.1.100.267 (SP1) 及之前版本
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V985
  verified_at: '2026-11-21T01:07:59+08:00'
  notes: 已对照原文核对：.VXDZ 实为 zip、解压到随机 GUID 临时目录、DriverConfig.db 的 Driver_x_Configuration_0 表 ModuleName 驱动 DLL 加载与同名目录+Driver.xml 条件、Bug1 路径遍历(CVE-2020-7494)、Bug2 不安全查询/pragma_database_list 路径泄露(CVE-2020-7496)、VIEW 动态改写 ModuleName 的组合链均与原文一致；截图09的 VIEW SQL 与卡片 PoC 逐字一致并显示实时路径结果，截图06 procmon 显示访问 claroty.dll\Driver.xml，截图07 pragma_database_list 返回完整路径，截图10 显示 POC 打开后拉起 cmd/notepad。译文声明中的原作者/原文URL未写入卡片。dedup top 均为无关新候选，判 new。affected_versions 归一为原文标记 V3.1.100.267 (SP1) 及之前版本。未在真实目标复测。
url: /docs/iot/industrial/iot-industrial-schneider-ecostruxure-vxdz-sqlite-view-pragma-driver-dll-path-traversal/
draft: false
kb_aliases:
- 施耐德工控软件代码执行
- EcoStruxure Operator Terminal Expert RCE
- Vijeo XD 项目文件漏洞
- SQL backflips
- DriverConfig.db 视图注入
- pragma_database_list 路径泄露
- ModuleName 路径遍历
- CVE-2020-7494
- CVE-2020-7496
---

## 一句话结论

施耐德 EcoStruxure Operator Terminal Expert（旧称 Vijeo XD）≤ V3.1.100.267 (SP1) 打开 .VXDZ 项目文件时，会把压缩包解压到随机 GUID 临时目录并读取其中的 SQLite 数据库 `DriverConfig.db`：攻击者把驱动配置表改名为 VIEW，用 `SELECT file FROM pragma_database_list` 在查询时动态取得数据库自身的完整路径（即随机解压目录），拼上 `..\` 遍历与原始 `ModuleName` 值，使软件从“驱动目录之外”的临时解压目录加载攻击者随项目放入的 DLL，双击项目文件即触发应用上下文代码执行（CVE-2020-7494 路径遍历 + CVE-2020-7496 信息泄露组合，Pwn2Own Miami 2020）。

## 原理

- **项目文件即压缩包**：.VXDZ 是存放项目全部文件的压缩目录，含 `.db`（SQLite3，如 `DriverConfig.db`）与 `.inf/.dat`（JSON 屏幕/组件配置）。打开时解压到 `C:\Users\<USER>\AppData\Local\EcoStruxure\Temp\Schneider\<CURRENT_VERSION_FULL>\<GUID>\ProjectFiles`；GUID 每次随机，路径不可预测。.NET zip 库阻止了 zip 路径遍历，只能写到随机目录。
- **驱动加载机制**：HMI 需要与 PLC 通信，项目通过 “Drivers” 功能指定厂商驱动。`DriverConfig.db` 中 `Driver_X`、`Driver_X_Configuration_X`（设置/元数据，含 `ModuleName`）、`Driver_X_Equipment_X`（PLC 信息）三张表；软件读取 `Driver_X_Configuration_X.ModuleName`，从预定义驱动目录（如 `...\EcoStruxure Operator Terminal Expert 3.1 Service Pack\Drivers\Drivers`）加载同名 DLL。加载条件：DLL 必须位于同名目录中，且旁边存在 `Driver.xml`——例如 `ModuleName=Claroty` 时加载 `...\Drivers\Drivers\Claroty\Claroty.dll`，且需要 `...\Drivers\Drivers\Claroty\Driver.xml`。
- **Bug 1（CVE-2020-7494 路径遍历）**：`ModuleName` 直接来自攻击者可控的 SQLite 数据库且未做路径规范化，写入 `..\..\..\..\claroty.dll` 可从驱动目录跳出，加载系统任意位置的 DLL（procmon 可见软件去访问 `...\EcoStruxure Operator Terminal Expert 3.1 Service Pack 1\claroty.dll\Driver.xml`）。限制是仍需“同名目录 + Driver.xml”结构，且要知道 DLL 所在路径。
- **Bug 2（CVE-2020-7496 信息泄露/不安全查询）**：软件加载并查询攻击者提供的数据库，但不知道文件被解压到哪个随机 GUID 目录。SQLite 的 `PRAGMA database_list`/`pragma_database_list` 表函数在查询时返回当前连接数据库的完整文件路径（如 `C:\Users\user\AppData\Local\EcoStruxure\Temp\Schneider\Imagine3.1ServicePack1\<GUID>\ProjectFiles\DriverConfig.db`），正好暴露随机解压目录。
- **用 VIEW 把路径注入 ModuleName**：把原配置表改名，新建一个与软件查询名同名的 VIEW，使 `ModuleName` 行的值在查询时实时计算：`'..\..\..\..\...' || SUBSTR(file,3) || '\..\'` 把 `pragma_database_list` 的数据库路径（去掉盘符 `C:`）接到若干 `..\` 之后，再拼上原始 `ModuleName` 值。最终路径从驱动目录向上回到盘根、再沿泄露的临时路径进入 `ProjectFiles` 的上一级（`\..\`），指向攻击者随项目解压出的 `ClarotyModule` 目录——软件查询视图时“透明地”得到该计算值，并按它加载 DLL。
- **组合链**：恶意 .VXDZ 内含 `ClarotyModule/Driver.xml` 与 `ClarotyModule/ClarotyModule.dll`（以及改过的 `DriverConfig.db`）→ 受害者双击 → 解压到随机 GUID 目录 → 软件查询 VIEW → `ModuleName` 变成指向解压目录的遍历路径 → 满足同名目录 + Driver.xml 条件 → 加载 `ClarotyModule.dll` → DLL 代码在应用上下文执行（原文演示启动 cmd/notepad）。

## 触发条件

- 目标安装并运行存在漏洞的 EcoStruxure Operator Terminal Expert ≤ V3.1.100.267 (SP1)（旧称 Vijeo XD），默认配置即可。
- 受害者打开（双击）攻击者构造的 .VXDZ 项目文件——需要用户交互。
- 攻击者能构造项目压缩包内容（含自定义 `DriverConfig.db`、DLL、`Driver.xml`）。
- 目标环境中 SQLite 支持 `pragma_database_list` 表函数与 VIEW（SQLite3 常规功能）。
- 驱动加载目录与临时解压目录的相对层级与目标版本一致（`..\` 数量需按实际路径计算）；DLL 需与目录同名且带 `Driver.xml`。

## 利用步骤

1. 在软件中正常创建一个含驱动的项目，定位 `DriverConfig.db` 与 `Driver_0_Configuration_0` 等表。
2. 确认软件查询配置表的表名与 `ModuleName` 字段；记录驱动目录与临时解压目录的相对深度。
3. 把原配置表改名（如 `Driver_0_Configuration_0_0`），创建同名 VIEW：非 `ModuleName` 行原样返回；`ModuleName` 行返回 `'..\..\...\' || SUBSTR(file,3) || '\..\' || Value`，其中 `file` 来自 `pragma_database_list`。
4. 在项目目录中加入 `ClarotyModule/`，放入导出的恶意 `ClarotyModule.dll` 与 `Driver.xml`。
5. 把项目重新打包为 .VXDZ。
6. 诱导受害者双击；软件解压后查询视图，`ModuleName` 解析为遍历路径并加载 DLL，执行任意代码。
7. 授权测试时用无危害 DLL（弹 cmd/notepad 或写标记文件）验证，记录 procmon 的 LoadImage 与子进程证据。

## PoC

项目结构（示意）：

```text
payload.vxdz (zip)
├─ DriverConfig.db                  # 改过的 SQLite（原名表 + 恶意 VIEW）
├─ ...                             # 其它合法项目文件
└─ ClarotyModule/
   ├─ Driver.xml
   └─ ClarotyModule.dll             # 恶意 DLL
```

`DriverConfig.db` 中 VIEW 的构造（原文 SQL，源表为改名后的配置表；VIEW 名需与软件查询的表名一致）：

```sql
SELECT Name, Value FROM Driver_0_Configuration_0_0 WHERE name != 'ModuleName'
UNION
SELECT Name,
       (SELECT '..\..\..\..\..\..\..\..\..\..\' || SUBSTR(file, 3) || '\..\'
          FROM pragma_database_list)
       || Value AS Value
FROM Driver_0_Configuration_0_0 WHERE name = 'ModuleName';
```

查询结果中 `ModuleName` 形如：

```text
..\..\..\..\..\Users\user\AppData\Local\EcoStruxure\Temp\Schneider\Imagine3.1ServicePack1\<GUID>\ProjectFiles\..\ClarotyModule
```

即从驱动目录遍历到盘根、沿泄露的随机解压路径进入 `ProjectFiles` 上一级，指向随项目解压出的 `ClarotyModule` 目录。`..\` 数量按目标安装路径深度调整。未在真实目标复跑。

## 变体与关联

- **路径泄露替代来源**：任何在运行时返回自身路径/临时目录的 SQLite 机制（`pragma_database_list`、临时表、附加数据库、错误信息）都可替换本链的信息泄露步骤；核心是“数据库查询结果被直接用于文件路径”。
- **DLL 加载变体**：`ModuleName` 的遍历也可指向用户可写目录（Downloads、Temp 共享路径）中的既有 DLL，绕过随机目录限制；或利用 DLL 搜索顺序/侧加载。
- **攻击面延伸**：不限于 Driver 配置，项目内 `.db/.dat/.inf` 均可作为恶意输入载体；同类“打开项目文件即执行”问题常见于工控 HMI/组态软件，测试时优先审计项目解析、脚本/驱动加载与路径拼接。
- **关联卡**：`[[iot-industrial-modicon-umas-reservation-bypass-downgrade-native-rce]]`（同厂商 Modicon PLC 攻击面）；客户端恶意文件投递与执行可参考 `[[pentest-initial-access-chm-html-js-dotnet-binaryformatter-staged-payload]]` 等初始访问卡。

## 检测与防御

- **修复**：升级到施耐德安全公告 SEVD-2020-133-04 之后的版本；不打开来源不明的 .VXDZ/项目文件，邮件网关与终端阻断可疑工控项目附件。
- **代码层**：对 `ModuleName` 做规范化与白名单校验，拒绝 `..`、绝对路径与盘符，确保解析后路径仍位于 Drivers 根目录；对加载的 DLL 做签名校验；不要在无沙箱/无提示的情况下加载项目内 DLL。
- **系统层**：工程工作站启用 AppLocker/WDAC 限制非受信目录 DLL；驱动目录 ACL 收紧；用受控共享/只读介质传递项目文件并做完整性校验。
- **检测**：EcoStruxure 进程访问 Drivers 目录之外的 DLL/Driver.xml（procmon/Sysmon ImageLoad 路径异常）；EcoStruxure 进程拉起 cmd/powershell/notepad 等子进程；项目临时目录中出现额外 DLL 与 Driver.xml；SQLite 查询包含 `pragma_database_list` 或异常 VIEW 定义。
