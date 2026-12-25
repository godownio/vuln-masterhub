---
id: code-analysis-reverse-windows-emotet-macro-culturesource-service-run-persistence
title: Emotet 变种执行链与双持久化：Word 宏 PowerShell 下载 → SHFileOperationW 自迁 %LocalAppData%\culturesource → Timer 回调状态机装 culturesource 服务 + HKCU Run 自启
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: emotet-macro-culturesource-move-service-run-persistence
tags:
- windows
- malware-analysis
- emotet
- persistence
- service
- run-key
- timer
- self-relocation
- dropper
- reverse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:27+08:00'
  notes: 已对照原文与 8 张图核对：PAY09735746167553.doc 宏→PowerShell -e 下载→%temp% exe→CreateDirectoryW+SHFileOperationW(FO_MOVE) 自迁 %LocalAppData%\culturesource\culturesource.exe→CreateProcessW；SetTimer(1000) Timer_fun case1-4 状态机、OpenSCManagerW 建 culturesource 服务（图5 Path C:\Windows\system32\culturesource.exe、Automatic）、HKCU\...\Run\cultruesource（图8 RegSetValueEx）、C2 响应 PE 自升级（图10）、62 个硬编码 C2 与 IoC 均与原文一致，已保留译者注说明；无 CVE/版本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-emotet-macro-culturesource-service-run-persistence/
draft: false
kb_aliases:
- Emotet 变种
- Emotet Word 宏
- culturesource 服务
- culturesource.exe
- SHFileOperationW 自迁移
- Emotet Timer 回调状态机
- Emotet 持久化
- Emotet 自升级
---

## 一句话结论

一个 Emotet 变种通过带恶意 VBA 宏的 Word 文档投递：用户 Enable Content 后宏生成并执行 PowerShell，从若干动态生成的 URL 下载真正的 Emotet 到 `%temp%`；下载的 exe 判断自身路径后用 `CreateDirectoryW` + `SHFileOperationW(FO_MOVE)` 把自己搬到 `%LocalAppData%\culturesource\culturesource.exe`（名字来自内存解密常量）并 `CreateProcessW` 重启；随后由 `SetTimer(1000ms)` 回调状态机依次完成受害者标识（计算机名/卷信息/EXE CRC32）、通过 `OpenSCManagerW` 注册 `culturesource` 自启服务并把 exe 复制到 `%windir%\system32`、解密 urlmon/userenv/wininet 等 API，首次 C2 响应后在 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 写入 `cultruesource` 自启动项——服务 + Run 键双持久化，并把 C2 回传的 PE 解密出来自升级。

## 原理

- **Word 宏投递**：样本 `PAY09735746167553.doc` 含恶意 VBA 宏；文档正文用“This document is protected… Click Enable editing… Enable content”的诱饵提示（图1）。启用宏后 VBA 自动运行，过一段时间生成并执行一段很大的 PowerShell（`powershell -e <base64>`），从几个动态生成的 URL 下载真正的 Emotet 到 `%temp%`，文件名是随机字符串（图2）。
- **自迁移 / 重定位**：Emotet 运行时判断自身文件路径，如果不在 `%LocalAppData%\culturesource\` 下，就 `CreateDirectoryW` 创建目录，再在 Timer 回调里调用 `SHFileOperationW`（`SHFILEOPSTRUCTA`，`wFunc=FO_MOVE=1`，`pFrom`=当前 `%temp%` 路径，`pTo`=`%LocalAppData%\culturesource\culturesource.exe`）搬移自身，然后 `CreateProcessW` 启动 `culturesource.exe` 并退出原进程；`culturesource` 是内存中解密出的常量字符串。
- **Timer 回调状态机**：第二份 `culturesource.exe` 用 `SetTimer`（间隔 1000ms）直接注册 Timer 回调函数（此变种不再用 WindowProc 捕获 Timer 消息）。`Timer_fun` 以 `qword_307C94` 做状态机（高 DWORD=case，低 DWORD=下次触发时间：`GetTickCount()%0xBB8 + GetTickCount() + 3000` 毫秒）：
  - Case 1：完成自身文件搬到目标路径；调用 `GetComputerNameW`、`GetVolumeInformationW` 收集计算机名、文件系统、卷信息作为 C&C 用的受害者 ID；计算 EXE 的 CRC32 保存到全局变量，供首个 C2 包使用；
  - Case 2：`OpenSCManagerW` 打开服务管理器，创建名为 `culturesource` 的 Windows 服务（开机自启，图5 `Path to executable: "C:\Windows\system32\culturesource.exe"`，Startup type: Automatic），同时把 `culturesource.exe` 移到 `%windir%\system32`；
  - Case 3：初始化 DLL 模块并解密将要用到的 API（urlmon.dll、userenv.dll、wininet.dll 等）；
  - Case 4：设置主功能回调——收集系统数据发往 C&C，并执行 C&C 下发指令。
  - 原文译者注：原文 case 1-4 分支功能与 Fortinet 原文不同，译者认为原文有误（本卡按译文整理，具体分支以样本实测为准）。
- **双持久化**：首次收到 C2 响应后，在 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 创建名为 `cultruesource`（原文拼写）的自动运行条目（图8 `RegSetValueEx`），与 `culturesource` 服务合计两种开机启动方式。
- **自升级**：解密 C2 返回的数据得到另一个 PE 文件——是另一个 Emotet，用来升级自身（图10 为解密数据的内存 PE 头）。
- **C2 硬编码**：C2 的 IP 列表硬编码在内存全局变量中，每个 IP+端口占 8 字节，共 62 个 C&C 服务器（端口含 20/21/22/53/80/143/443/993/995/7080/8080/50000 等）。

## 触发条件

- 用户打开恶意 Word 文档并点击 Enable Content（宏被启用）。
- 目标可出站访问下载 URL 与 C2（HTTP/明文端口）。
- 以普通用户权限运行即可（写 HKCU Run 键；创建服务需要更高权限，原文译文未说明权限来源）。

## 利用步骤

样本执行链（分析视角）：

1. `PAY09735746167553.doc` 打开 → 诱饵提示 Enable Content → VBA 宏运行 → 生成并执行 PowerShell，从动态 URL 下载 Emotet 到 `%temp%`（随机文件名）。
2. 运行 exe → `CreateDirectoryW` + `SHFileOperationW(FO_MOVE)` 自迁到 `%LocalAppData%\culturesource\culturesource.exe` → `CreateProcessW` 重启，首进程退出。
3. `SetTimer(1000)` 回调状态机：收集计算机名/卷信息与 EXE CRC32；通过 `OpenSCManagerW` 创建 `culturesource` 服务并把 exe 放到 `%windir%\system32`；解密 urlmon/userenv/wininet 等 API。
4. 与硬编码的 62 个 C2 之一通信，执行 C2 指令；首次收到响应后写 `HKCU\...\Run\cultruesource` 自启动项。
5. 解密 C2 返回的 PE（另一个 Emotet）实现自升级。

## PoC

无独立 PoC（原文为样本分析报告）。原文 IoC：

```text
PAY09735746167553.doc SHA256: 1194bab2c4a8e63e59ef01220ebe8e4d3511b12a16da30e713c2fbee6c2cb520
Downloaded Emotet exe SHA256: 7C5CDC5B738F5D7B40140F2CC0A73DB61845B45CBC2A297BEE2D950657CAB658
hxxp://muathangnhom.com/6DOpkmOL9_yfO
hxxp://gmcvietnam.vn/abMbIaTzHSDkAq
hxxp://hugoclub.sk/yCq4xkYzeqAJK_v
hxxp://foreprojects.webedge.com.ng/Lc3UYXyQixr_Dp
hxxp://evonline.liceoriosdechile.com/NpDgofVhpankbq_I8AaJbzQj
```

## 变体与关联

- 变体：早期版本用 WindowProc 捕获 Timer 消息执行恶意行为；此变种直接用 `SetTimer` 回调（1000ms）。
- 关联：[[code-analysis-reverse-windows-emotet-variant-anti-analysis-cookie-c2]]（同一样本变种的反分析与 C2 协议）、[[code-analysis-reverse-obfuscation-emotet-stack-api-hash-export-resolve]]（Emotet API 哈希解析）、[[code-analysis-reverse-windows-finghost-gh0st-variant-xor-memory-service-run-rat]]（服务 + Run 键双持久化样本）。
- 边界：宏被禁用/Protected View、`Enable Content` 未点击、出站被拦、杀软查杀（原文 FortiGuard 已标记 VBA/Agent.AFD!tr.dldr、W32/Kryptik.GBUH!tr）时该链不成立。

## 检测与防御

- 检测：Word 派生 PowerShell；`%temp%` 随机名 exe → `%LocalAppData%\culturesource\culturesource.exe` 的 `SHFileOperationW` 移动；服务名 `culturesource`（Path=system32\culturesource.exe）与 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\cultruesource`；`SetTimer` 回调 + `OpenSCManagerW` 行为；出站到 62 个硬编码 IP/非标准端口。
- 防御：禁用 Office 宏/受信任位置；ASR 阻止 Office 子进程；监测服务创建与 Run 键写入；封锁 IoC 与 C2；安全产品查杀 VBA/Agent.AFD!tr.dldr、W32/Kryptik.GBUH!tr。
