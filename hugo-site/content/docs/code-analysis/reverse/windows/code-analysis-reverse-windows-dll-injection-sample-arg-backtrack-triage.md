---
id: code-analysis-reverse-windows-dll-injection-sample-arg-backtrack-triage
title: DLL 注入样本逆向：从 OpenProcess/WriteProcessMemory/CreateRemoteThread 参数回溯还原目标进程、DLL 路径与载荷行为
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: dll-injection-sample-arg-backtrack-triage
tags:
- windows
- reverse
- malware-analysis
- dll-injection
- process-injection
- argument-backtrack
- ida
- ollydbg
- procmon
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1120
  verified_at: '2026-12-13T05:30:12+08:00'
  notes: 已对照原文与29张图逐张核对；参数回溯链(0x43A/explorer.exe/GetCurrentDirectoryA+Lab12-01.dll/LoadLibraryA)与截图一致，Procmon与IAT证据吻合；未运行样本，PoC为分析流程
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-dll-injection-sample-arg-backtrack-triage/
draft: false
kb_aliases:
- DLL 注入样本分析
- 注入三要素定位
- 注入 API 参数回溯
- OpenProcess dwDesiredAccess 0x43A
- WriteProcessMemory lpBuffer 回溯 DLL 路径
- CreateRemoteThread LoadLibraryA 注入
- explorer.exe 被注入
---

## 一句话结论

分析一个疑似 DLL 注入的 EXE 时，先定位 `OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread` 调用簇，再在 IDA/OD 中把每个调用点的参数沿赋值链向上回溯：`OpenProcess` 的 PID 来自遍历进程数组并用比较函数匹配进程名、`WriteProcessMemory` 的 `lpBuffer` 来自 `GetCurrentDirectoryA` 拼接 DLL 文件名、`CreateRemoteThread` 的入口是 `GetProcAddress(kernel32!LoadLibraryA)`——三点合起来即可回答"注入哪个进程、注入哪个 DLL、DLL 做什么"；最后用 Procmon/火绒剑观察目标进程对该 DLL 的读取/加载行为完成验证。

## 原理

- **注入簇的参数语义**：经典 DLL 注入固定为四步——`OpenProcess` 拿目标进程句柄（权限掩码决定能做什么）、`VirtualAllocEx` 在目标进程分配参数内存、`WriteProcessMemory` 写入 DLL 路径这样的参数、`CreateRemoteThread` 以 `LoadLibraryA` 为线程入口执行加载。每个参数在调用点都由寄存器/栈给出，来源通常就在附近几条指令或一个封装函数里，这是静态回溯可行的原因。
- **目标进程回溯**：本例 `OpenProcess` 的 `dwDesiredAccess` 为 `0x43A`（`PROCESS_CREATE_THREAD|PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|PROCESS_QUERY_INFORMATION`，正好覆盖注入所需权限）；`dwProcessId` 来自一个进程 ID 数组的循环，循环内调用比较函数——该函数打开进程、读取进程名并与 `explorer.exe` 比较，相等返回 1，于是循环在命中 explorer.exe 的 PID 时退出。
- **注入载荷回溯**：`WriteProcessMemory` 的 `lpBuffer` 指向一个栈缓冲区，该缓冲区由 `GetCurrentDirectoryA` 取当前目录、`lstrcatA` 追加 `\` 和 DLL 文件名拼成（本例为当前目录下的同族 DLL）；`CreateRemoteThread` 的 `lpStartAddress` 是 `GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA")` 的返回值，`lpParameter` 是远端路径缓冲区。
- **为什么用当前目录拼路径**：恶意样本通常把 DLL 与 EXE 放在同一投放目录，运行时以自身所在目录为基准拼出绝对路径再注入，避免依赖系统目录或环境变量。
- **动态验证依据**：注入成功后是 explorer.exe 进程去读取并映射该 DLL，Procmon 中会出现 explorer.exe 对投放目录下 DLL 的 `ReadFile`/`Load Image` 事件；火绒剑的模块列表也可直接看到 explorer.exe 下多出非系统模块。
- **载荷行为判定**：拿到 DLL 后无需运行，直接静态看导入表/导出表/入口即可画像；本例 DLL 仅导入 `Sleep` 与 `MessageBoxA`，行为是定时循环弹窗，属于恶作剧级载荷，而非窃密/远控。

## 触发条件

- 样本为 32/64 位 PE，导入表或动态解析中出现 `OpenProcess`、`VirtualAllocEx`、`WriteProcessMemory`、`CreateRemoteThread` 的组合（也可能通过 `GetProcAddress` 隐藏导入）。
- 具备 IDA 静态分析环境，以及 OD/x64dbg 等动态调试器用于补充确认。
- 需要在不运行破坏性载荷的前提下回答"注入了谁、注入什么、载荷干什么"（样本分析/应急取证/沙箱报告复核）。
- 目标进程（如 explorer.exe）在当前环境中存在且未被保护机制阻止注入，才可做动态验证。

## 利用步骤

1. 在导入表或字符串中定位注入 API，对 `CreateRemoteThread`/`WriteProcessMemory` 做交叉引用，找到注入函数（本例封装在单一函数内，四步顺序出现）。
2. 先看 `CreateRemoteThread` 的 `lpStartAddress`：若为 `LoadLibraryA/LoadLibraryW` 则是 DLL 注入；若为 `VirtualAllocEx` 返回的地址则是 shellcode 直接注入——这决定后续回溯方向。
3. 回溯 `WriteProcessMemory` 的 `lpBuffer`：向上追 `mov/lea`，本例见 `GetCurrentDirectoryA` → `lstrcatA("\\")` → `lstrcatA("<name>.dll")`，得到注入的 DLL 路径。
4. 回溯 `OpenProcess` 的 `dwProcessId`：追到循环变量与数组，进入被调用的比较函数，看到进程快照/进程名比较逻辑与 `explorer.exe` 字符串；同时记录 `dwDesiredAccess`（本例 0x43A）。
5. 动态验证：运行样本（隔离环境），用 Procmon 过滤目标进程的 `Process and Thread`/`File System` 事件，观察 explorer.exe 读取投放目录 DLL 并 `Load Image`；火绒剑查看 explorer.exe 模块列表。
6. 静态画像载荷 DLL：查看导入表（本例 `Sleep`/`MessageBoxA`）、导出表、入口逻辑，判定其行为与危害等级。

## PoC

无 PoC（本文为样本分析流程，不做攻击复现）。回溯关键点速查：`CreateRemoteThread.lpStartAddress` → 判定注入类型；`WriteProcessMemory.lpBuffer` → DLL 路径；`OpenProcess.dwProcessId` → 目标进程；`OpenProcess.dwDesiredAccess` → 权限意图（0x43A 为注入常用组合）。

## 变体与关联

- **直接注入 shellcode**：同一注入簇但 `CreateRemoteThread` 入口是 `VirtualAllocEx` 返回值，`lpBuffer` 是 shellcode 密文/明文；分析时应在解码完成后 dump 内存（见同批的分析卡思路 [[code-analysis-reverse-windows-selfdecoding-shellcode-entry-jmp-peb-hash-c2-analysis]] 若已入库）。
- **TLS 回调隐藏注入器**：把同一注入流程放进 TLS 回调、main 只做诱饵，参数回溯方法不变，见 [[code-analysis-reverse-windows-pe-tls-callback-decoy-main-remote-thread-injection]]。
- **钩取 CreateProcess 传播注入**：不是一次性注入某一进程，而是钩 `CreateProcessA/W` 对每个新进程注入并沿进程树传播，见 [[code-analysis-reverse-windows-createprocess-hook-child-process-injection]]。
- **进程替换（hollowing）**：同样出现 `WriteProcessMemory`+`CreateRemoteThread`，但伴随 `NtUnmapViewOfSection`/`ResumeThread`、目标为挂起的新进程，`lpBuffer` 是完整 PE，可用断点 carve 法还原，见 [[code-analysis-reverse-unpacking-writeprocessmemory-memory-block-pe-carve]]。

## 检测与防御

- **行为检测**：EDR/Sysmon 关联"高权限 `OpenProcess` → `VirtualAllocEx(PAGE_EXECUTE_READWRITE)` → `WriteProcessMemory` → `CreateRemoteThread(LoadLibraryA)`"链；Sysmon 事件 8（CreateRemoteThread）、10（ProcessAccess）对跨进程写入与远程线程创建告警。
- **模块完整性**：监控 explorer.exe 等常驻进程加载非系统目录、无签名 DLL；对进程模块列表与磁盘文件做签名/哈希核对。
- **分析侧取证**：Procmon/火绒剑保留目标进程读取投放目录 DLL 的证据链；内存中扫描无对应磁盘路径的模块（反射/DLL 注入残余）。
- **缓解**：WDAC/AppLocker 限制未签名程序与 DLL 加载目录；开启 CFG/CIG；浏览器/资源管理器启用受保护进程或模块签名策略。
