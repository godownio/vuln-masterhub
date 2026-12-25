---
id: code-analysis-reverse-windows-xagent-loader-modules-persistence
title: X-agent 木马模块化样本分析：释放 GUID 命名 DLL 经 rundll32 init 加载，ose00000.exe 延迟 120s 写 HKCU Run「Shared Printer Service」并自删；mailslot 指令通道、AttachThreadInput 键盘记录、GDI+ 截屏 base64、FindFirstFile/ShellExecuteW 文件模块
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: xagent-loader-modules-persistence
tags:
- malware-analysis
- reverse
- x-agent
- apt28
- persistence
- rundll32
- mailslot
- keylogger
- screenshot
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1285
  verified_at: '2026-12-15T04:40:57+08:00'
  notes: 已对照原文与 35 张 IDA 截图核对：spoolhost.exe 释放 GUID DLL + ose00000.exe、rundll32 init、邮槽 dns_check_mes_v47313 与 SCREEN 指令、AttachThreadInput 键盘记录、GDI+ 截屏 base64 <img>、File/ShellExecute 模块、ose00000.exe Sleep 120s 写 HKCU Run Shared Printer Service 并自删均与截图一致；未动态验证
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-xagent-loader-modules-persistence/
draft: false
kb_aliases:
- X-agent 样本分析
- 83D2CDE2-8311-40CB-B51D-EBE20FA803D1.dll
- ose00000.exe 持久化
- Shared Printer Service Run 键
- dns_check_mes_v47313 邮槽
- X-agent 模块 ID
---

## 一句话结论

X-agent（APT28 的二阶段木马）由释放器 `spoolhost.exe` 释放 `C:\WINDOWS\83D2CDE2-8311-40CB-B51D-EBE20FA803D1.dll` 并经 `rundll32.exe "<dll>",init` 启动；DLL 以 AgentKernel 为核心 + AgentModuleRemoteKeyLogger / ModuleFileSystem / ProcessRetranslatorModule（modProcRet）模块化组织，通过邮槽 `\\.\mailslot\dns_check_mes_v47313` 接收 `SCREEN` 等指令，支持前台窗口键盘记录（AttachThreadInput+GetKeyboardState）、GDI+ 截屏转 base64 `<img>`、FindFirstFile/DeleteFileW/ShellExecuteW 文件操作；另释放的 `ose00000.exe` 负责持久化：Sleep 120s、删除自身、写 HKCU `...\Run` 值 `Shared Printer Service` = `rundll32.exe "<dll>",init`。

## 原理

- **释放与加载**：`spoolhost.exe` 释放 `ose00000.exe` 与 `83D2CDE2-8311-40CB-B51D-EBE20FA803D1.dll` 到 `C:\WINDOWS`，CreateProcess 执行 `rundll32.exe` + `"<dll>",init`（`L"\"%s\",%s"` 拼接 lpBuffer / L"init"）。
- **init 导出**：`GetTempPathW(0x104,&Buffer)` 取临时目录，`CreateThread(0,0,StartAddress,&Buffer,0,&ThreadId)` 起工作线程；主线程 `while (GetMessageW(&Msg,...))` 消息循环。
- **AgentKernel 核心**：vftable `AgentKernel::\`vftable\``；构造中 `sub_10002000(..., "AgentKernel", 0xB)` 注册；`GetVolumeInformationW` 取 `VolumeSerialNumber`（案例 0x5C997933）写入对象；配置模块：`sub_10003960` → AgentModuleRemoteKeyLogger、`sub_10007540` → ModuleFileSystem、`sub_100050A0` → ProcessRetranslatorModule（对象尺寸 0x5C/0x40 等）。
- **模块记录**：内存 hex 可见 `"AgentKernel"` / `"modProcRet"` 等模块名与 `01 00` / `01 13` 模块 ID、`0xA4` 字段；`#`(0x23) 分隔的模块 ID 列表（0100 AgentKernel、0110 modKey、0111 modFS、0113 modProcRet）。
- **临时文件**：写 `zdg6EF885E2.tmp`：开头 4 字节 size，随后 4 字节卷序列号 0x5C997933、`01 00`（AgentKernel 必需）、后面 `#` 分隔模块 ID 表。
- **内部指令通道**：`CreateMailslotW(L"\\\\.\\mailslot\\dns_check_mes_v47313",0,0xFFFFFFFF,0)`；循环 `Sleep(0x14)` + `GetMailslotInfo`，读到消息后 ReadFile，`strncmp(v3,"SCREEN",6)==0` 时调 `sub_10003E20(1,v1)` / `sub_10003FB0(v1)` 触发截屏。
- **截屏**：`GetDC`→`GetForegroundWindow`/`GetWindowRect`（或 GetDeviceCaps 10/8 取全屏尺寸）→`CreateCompatibleBitmap`→`BitBlt(...,0xCC0020)`→`Gdiplus::Bitmap::\`vftable\`` / `GdipCreateBitmapFromHBITMAP`→`CreateStreamOnHGlobal`+`GdipSaveImageToStream`（JPEG）→ base64 → 拼 `<img src="data:image/jpeg;base64,..." width=800 height=500 /><br>`。
- **键盘记录与窗口监控**：`GetKeyboardState(lpKeyState)` + `AttachThreadInput(GetWindowThreadProcessId(GetForegroundWindow()), ...)` 取前台线程键盘状态，虚拟键映射字符（过滤控制字符，处理 VK 范围与 0x80 高位）；窗口切换时 `WideCharToMultiByte(0xFDE9 /*UTF-8*/, ...)` 把窗口标题与按键写文件；另有 `GetCursorPos` + `GetTickCount` 差值判断（0x1E4）做活动检测/触发 `SCREEN` 拉取。
- **文件模块（modFS / modProcRet）**：`FindFirstFileW`/`FindNextFileW` 遍历（`FileTimeToSystemTime`+`SystemTimeToTzSpecificLocalTime` 转时间，判 `dwFileAttributes & 0x10` 目录），按命令字段 `switch`：1=列文件、2=`DeleteFileW`、3=`ShellExecuteW(0,L"open",...)`。
- **持久化 ose00000.exe**：`GetTickCount` 时间检查后 `Sleep(120000)`；`CommandLineToArgvW(GetCommandLineW())` 取 `argv[2]` 并 `DeleteFileW` 自删；`RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, 0x20006, &h)`；`RegSetValueExW(h, L"Shared Printer Service", 0, 1, Data, ...)`，Data = `rundll32.exe "<dll>",init`（sub_401000 用 `L"%s \"%s\",%s"` 拼）；`RegCloseKey`。
- **反分析**：`GetTickCount` 计时 + 0x186A0 次 `rand()` 空循环，耗时超过 0x14 即认为被调试退出；ose 也有 `GetTickCount()-v4>=0x14 → return`。

## 触发条件

- 拿到同类 Windows 木马样本（DLL + 自删除 exe 组合），需还原加载、持久化与模块功能。
- 典型行为线索：`rundll32.exe` 加载 `C:\WINDOWS\<GUID>.dll,init`；HKCU Run 出现 `Shared Printer Service`；进程创建邮槽 `dns_check_mes_v47313`；输出含 `<img src="data:image/jpeg;base64` 的文件内容。

## 利用步骤

1. 逆向 `spoolhost.exe`：定位 CreateProcess 的 `rundll32.exe` 命令行与释放的 DLL 名（GUID.dll）。
2. 逆向 DLL 导出 `init`：线程入口 → AgentKernel vftable → 三个模块构造调用（0x10003960 / 0x10007540 / 0x100050A0）。
3. `GetVolumeInformationW` 卷序列号与临时文件 `zdg6EF885E2.tmp` 格式对照。
4. 定位 mailslot 名与 `SCREEN` 命令处理（`strncmp(...,"SCREEN",6)`）→ 截屏函数（BitBlt→GDI+→base64 `<img>`）。
5. 键盘记录/窗口监控函数（GetKeyboardState + AttachThreadInput + GetForegroundWindow + WideCharToMultiByte）。
6. 文件模块 switch（1 list / 2 DeleteFileW / 3 ShellExecuteW）。
7. `ose00000.exe`：argv[2] 自删 + HKCU Run 键写入。
8. 与协议卡交叉：URL `webhp?rel=psy&hl=7&ai=` 与 RC4+自定义 base64 载荷（见关联卡）。

## PoC

无 PoC（样本分析）；关键 IOC/特征：

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    Shared Printer Service = rundll32.exe "<C:\WINDOWS\83D2CDE2-8311-40CB-B51D-EBE20FA803D1.dll>",init
C:\WINDOWS\83D2CDE2-8311-40CB-B51D-EBE20FA803D1.dll   SHA-256 5f6b2a0d1d966fc4f1ed292b46240767f4acb06c13512b0061b434ae2a692fa1
spoolhost.exe                                         SHA-256 dfba21b4b7e1e6ebd162010c880c82c9b04d797893311c19faab97431bf25927
\\.\mailslot\dns_check_mes_v47313
%TEMP%\zdg6EF885E2.tmp
adobeincorp.com / 94.23.254.109 / 216.244.65.34
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-xagent-c2-rc4-custom-base64-protocol]]（C2 加密格式与模块 ID 数据包）、[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（计时类反调试对照）。
- 变体：同家族组件文件名/邮槽名可变化；模块 ID 按其协议（0100/0110/0111/0113）；截屏 <img> 宽高硬编码 800x500。
- 边界：分析结论来自 IDA 截图与原文描述（无运行动态验证），confidence=medium。

## 检测与防御

- 检测：`rundll32.exe` 加载 `C:\WINDOWS\<GUID>.dll,init`；HKCU Run 出现 `Shared Printer Service` 指向 rundll32；进程创建 `dns_check_mes_v47313` 邮槽；临时文件 `zdg6EF885E2.tmp`；`<img src="data:image/jpeg;base64` 拼装；跨进程 `GetKeyboardState`/`AttachThreadInput` 键盘采集；BitBlt/GDI+ 截屏。
- 防御：监控 Run 键值与 rundll32 命令行；审计 mailslot 访问；EDR 对自删除、跨进程 AttachThreadInput、异常截屏行为告警；封禁 C2 IOC。
- 加固：应用白名单限制 `C:\WINDOWS` 写入与 rundll32 加载非系统 DLL；限制 Run 键写入。
