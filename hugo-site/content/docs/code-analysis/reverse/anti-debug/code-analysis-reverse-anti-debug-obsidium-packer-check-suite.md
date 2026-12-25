---
id: code-analysis-reverse-anti-debug-obsidium-packer-check-suite
title: Obsidium 商业壳反调试检查组合：窗口回调内 NtQueryInformationProcess 三连、SystemKernelDebuggerInformation、调试器驱动/窗口类名/设备与 0xCC 断点自检
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: obsidium-anti-debug-check-suite
tags:
- windows
- anti-debug
- packer
- obsidium
- ntqueryinformationprocess
- ntquerysysteminformation
- reverse-engineering
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1370
  verified_at: '2026-12-18T17:31:05+08:00'
  notes: 已对照原文及 9 张图核对：10 类反调试检查（窗口回调 NtQueryInformationProcess 三连、SystemKernelDebuggerInformation、CloseHandle 无效句柄异常、SICE/NTICE/NTFIRE 设备、EnumWindows 回调 InternalGetWindowText/IsWindowVisible、SetLastError/GetLastError、ThreadHideFromDebugger、CheckRemoteDebuggerPresent、FindWindowW 类名、VBoxGuest 设备）与 0xCC 自检均与原文一致；「各调两次」措辞已按原文改为「再次调用 API 两次」；原文未给受影响版本，未设 affected_versions 正确；dedup 候选均为 related 非同链
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-obsidium-packer-check-suite/
draft: false
kb_aliases:
- Obsidium 反调试
- Obsidium anti-debug
- Imminent RAT 加壳反调试
- NtQueryInformationProcess 窗口回调检查
- SystemKernelDebuggerInformation 反调试
- SICE NTICE NTFIRE 设备检查
- InternalGetWindowText IsWindowVisible 检测
- ThreadHideFromDebugger 反调试
---

## 一句话结论

被 Obsidium 商业壳保护的 32 位 RAT 样本在解出原始载荷前会做一整套反调试检查：在窗口回调里用 `NtQueryInformationProcess` 查 `ProcessDebugPort`/`ProcessDebugObjectHandle`/`ProcessDebugFlags`，用 `NtQuerySystemInformation(SystemKernelDebuggerInformation)` 查内核调试器，对无效句柄 `CloseHandle` 用异常判断调试器，`CreateFileA` 试探 `\\.\SICE`/`\\.\NTICE`/`\\.\NTFIRE`，`EnumWindows` 回调里看 `InternalGetWindowText`/`IsWindowVisible`，`SetLastError`/`GetLastError` 自检，`NtSetInformationThread(ThreadHideFromDebugger)`、`CheckRemoteDebuggerPresent`、`FindWindowW` 匹配调试器窗口类名、`CreateFileW` 判断 `\\.\VBoxGuest`——任何一项判定被调试都不会解出完整载荷。

## 原理

- Obsidium 是商用软件保护/加壳器，被恶意软件（如 Imminent RAT）借来对抗分析与检测；这些检查分布在解密控制流建立之后、原始 payload 解压之前，绕过它们是拿到完整解密镜像的前提。
- 具体检查项：
  1. **NtQueryInformationProcess 三连（藏在窗口回调里）**：注册窗口类时把回调经 `CreateWindowEx` → `CallWindowProc` 调用，回调函数调用 `NtQueryInformationProcess` 依次请求 `ProcessDebugPort`，以及未文档化的 `ProcessDebugObjectHandle` 与 `ProcessDebugFlags`（对后两者再次调用 API 两次）。
  2. **内核调试器检查**：`NtQuerySystemInformation(SystemKernelDebuggerInformation)` 返回 `SYSTEM_KERNEL_DEBUGGER_INFORMATION`（`UCHAR KernelDebuggerEnabled`、`UCHAR KernelDebuggerNotPresent`），按这两个标志判断内核调试器是否存在。
  3. **无效句柄异常**：调用 `CloseHandle` 传入无效句柄；被调试时句柄跟踪会抛出异常而不是返回失败，异常处理最终走到 `EnumWindows` → `MessageBoxA` 弹 "Debugger detected ..."。
  4. **SoftICE 类驱动设备名**：多次 `CreateFileA` 尝试打开 `\\.\SICE`、`\\.\NTICE`、`\\.\NTFIRE`。
  5. **EnumWindows 回调检测**：解出 20 多个 API 后，最后几个 API 中出现 `InternalGetWindowText`、`IsWindowVisible`、`EnumWindows`；其回调里再调 `InternalGetWindowText`/`IsWindowVisible` 作独立调试器检测（原文提示：看到 `EnumWindows` 已是不好的信号）。
  6. **SetLastError/GetLastError 自检**：`SetLastError` 写入任意值后 `GetLastError` 验证值是否被保持。
  7. **隐藏线程**：`GetCurrentThread` → `NtSetInformationThread(ThreadHideFromDebugger)`，若在调试则把进程从调试器分离。
  8. **CheckRemoteDebuggerPresent**。
  9. **调试器窗口类名**：`FindWindowW` 按窗口类名（不是窗口名）匹配 `ObsidianGUI`、`WinDbgFrameClass`、`ID`、`OLLYDBG`。
  10. **虚拟机设备**：`CreateFileW` 检查 `\\.\VBoxGuest` 打开是否失败。
- 另有 **0xCC 断点自检**：封装器在重定向前会检查目标处是否被下软件断点（`0xCC`/int 3），所以直接对 API 下 `0xCC` 断点会被发现。

## 触发条件

- 样本被 Obsidium 壳保护并在解出原始 payload 前运行反调试例程（本案例为 32 位 PE，未启用 SafeSEH）。
- 在调试器中运行样本且未绕过上述检查时，壳不会解出完整镜像。
- 需要熟悉 Windows 反调试 API 与 SEH/异常处理机制。

## 利用步骤

1. 在 `ntdll!KiUserExceptionDispatcher` 等异常分发处下断，或直接在 `NtQueryInformationProcess`/`NtQuerySystemInformation` 上观察参数，识别被请求的 `ProcessInformationClass`/`SystemInformationClass`。
2. `ProcessDebugPort`/`ProcessDebugObjectHandle`/`ProcessDebugFlags`：在调试器里把返回值改成“无调试器”的形态（0/无有效句柄），或用 hook 改写返回。
3. `SystemKernelDebuggerInformation`：把 `KernelDebuggerEnabled`/`KernelDebuggerNotPresent` 两个标志（`KernelDebuggerEnabled=0`、`KernelDebuggerNotPresent=1`）按结构写回。
4. `CloseHandle` 无效句柄：调试器里忽略该非法句柄异常，别让它进入壳的异常处理。
5. `CreateFileA` 的 `\\.\SICE`/`\\.\NTICE`/`\\.\NTFIRE` 与 `CreateFileW` 的 `\\.\VBoxGuest`：让调用失败（如 hook 返回无效句柄）。
6. `EnumWindows` 回调：在 `InternalGetWindowText`/`IsWindowVisible` 下断处理并迭代，确认被调用时修改返回。
7. `SetLastError`/`GetLastError` 保持返回一致；`NtSetInformationThread(ThreadHideFromDebugger)` 可忽略或放行（只影响是否脱离调试器）；`CheckRemoteDebuggerPresent` 改返回 FALSE。
8. `FindWindowW`：避免以被检测的类名创建窗口，或 hook 返回 NULL。
9. 不要在会被 0xCC 自检的代码/API 地址下软件断点，改用硬件断点或在 API 内部调用点之前下断。
10. 全部检查通过后，按原文做法在裸机（非虚拟机）主机上脱壳 dump，得到最终 RAT。

## PoC

无 PoC（原文为动态分析记录，未给出可直接运行的脚本/命令）。

## 变体与关联

- 单点检测卡（可对照）：CloseHandle 无效句柄 [[code-analysis-reverse-anti-debug-handle-tracing-closehandle-invalid-handle]]、NtQueryInformationProcess 家族 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]、内核调试器标志 [[code-analysis-reverse-anti-debug-kddebuggerenabled-kernel-debugger-check]]、FindWindow 调试器检测 [[code-analysis-reverse-anti-debug-debugger-process-window-detect-rename-bypass]]、0xCC 断点校验 [[code-analysis-reverse-anti-debug-software-breakpoint-function-crc-checksum]]。
- 同类“多检查组合门禁”卡：[[code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast]]。
- 本例壳的 SEH 异常驱动解密控制流与 `KiUserExceptionDispatcher` 分析见 [[code-analysis-reverse-unpacking-obsidium-seh-exception-decrypt-context]]。

## 检测与防御

- 检测：沙箱/EDR 关注进程对 `\\.\SICE`、`\\.\NTICE`、`\\.\NTFIRE`、`\\.\VBoxGuest` 的 `CreateFile` 访问，`NtQuerySystemInformation` 的 `SystemKernelDebuggerInformation` 调用，`NtSetInformationThread` 的 `ThreadHideFromDebugger` 标志，`FindWindowW` 的调试器类名。
- 分析：加壳器特征可做 YARA 规则（Obsidium 标签、API 序列、`Obsidium_CPU_AES_*` 符号）；在隔离/裸机环境运行，避免对敏感 API 下 0xCC 断点。
- 检测方：商业保护器被恶意软件滥用本身是信号，但单靠 PUA 检测并不总能覆盖，需要结合行为检测。
