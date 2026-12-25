---
id: code-analysis-reverse-anti-debug-kuser-shared-data-7ffe02d4-kernel-debugger
title: KUSER_SHARED_DATA 0x7FFE02D4 检测内核调试器：读固定共享只读页 +0x2D4 低两位均为 1（0x03）即内核调试器启用且在线，配合 NtQuerySystemInformation(SystemKernelDebuggerInformation)
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: kuser-shared-data-7ffe02d4-kernel-debugger
tags:
- windows
- anti-debug
- kuser-shared-data
- kernel-debugger
- shareduserdata
- ntquerysysteminformation
cve: []
severity: low
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-kuser-shared-data-7ffe02d4-kernel-debugger/
draft: false
kb_aliases:
- KUSER_SHARED_DATA 0x2D4
- 2147353300
- SharedUserData 内核调试器检测
- KdDebuggerEnabled SharedData
- 用户态内核调试器检测
---

## 一句话结论

用户态直接读内核共享只读页 `KUSER_SHARED_DATA`（固定映射 `0x7FFE0000`）的偏移 `0x2D4`（即 `0x7FFE02D4`）：低两位都是 1（`0x03`）表示内核调试器已启用且在线；同时用 `NtQuerySystemInformation(SystemKernelDebuggerInformation)` 交叉验证。无需任何 API Hook 或系统调用即可查内核调试状态。

## 原理

- **KUSER_SHARED_DATA 固定映射**：Windows 在每个进程地址空间固定映射只读的 `KUSER_SHARED_DATA` 页（x86/x64 都是 `0x7FFE0000`），内核与用户态共享，不受 ASLR 影响。
- **0x2D4 处的调试状态**：`0x7FFE0000 + 0x2D4` 的字节是 `KdDebuggerEnabled` 字段；低两位都为 1（`0x03`）表示内核调试器启用且在线（`0x01` 启用、`0x02` 不在线/未启用等组合由内核设置）。
- **直接读内存即可**：不需要调用 `NtQuerySystemInformation`，也不会触发用户态 API Hook；但可再用 `NtQuerySystemInformation(SystemKernelDebuggerInformation)` 返回的 `SYSTEM_KERNEL_DEBUGGER_INFORMATION.DebuggerEnabled` 做交叉验证。
- **为什么有效**：内核调试器（WinDbg 内核附加、`bcdedit /debug on`、串口/网络内核调试）启用时内核会设置该字段；普通用户态调试器不会设置它。
- **绕过**：在 hypervisor 层隐藏调试状态、patch 检测分支/返回值，或让检测函数直接返回 0；该字段只读页，直接写用户态会访问违例。

## 触发条件

- 目标为 Windows PE，在启动/主逻辑中读 `0x7FFE02D4`（或 `KUSER_SHARED_DATA` 结构字段）并配合 `NtQuerySystemInformation(SystemKernelDebuggerInformation)`。
- 系统启用了内核调试（WinDbg 内核附加、`bcdedit /debug on` 等）。
- 分析者能在检测前 patch 分支/返回值，或在 hypervisor 层隐藏调试状态。

## 利用步骤

1. 在样本中搜常量 `0x7FFE0000`/`0x7FFE02D4` 或 `0x2D4` 读取，以及 `NtQuerySystemInformation` 的 `SystemKernelDebuggerInformation` 信息类。
2. 在读取/比较处下断，确认判定条件是 `(value & 0x03) == 0x03`。
3. 分析时若要绕过：把读取结果/比较分支 patch 掉，或让 `NtQuerySystemInformation` 返回 `DebuggerEnabled = 0`。
4. 若检测同时使用 `NtQuerySystemInformation`，两处都要处理。

## PoC

```c
// 直接读 KUSER_SHARED_DATA + 0x2D4
volatile BYTE *p = (volatile BYTE *)(0x7FFE0000ULL + 0x2D4);
if ((*p & 0x03) == 0x03) {
    // 内核调试器启用且在线
}

// 交叉验证：NtQuerySystemInformation(SystemKernelDebuggerInformation)
SYSTEM_KERNEL_DEBUGGER_INFORMATION info = { 0 };
NtQuerySystemInformation(SystemKernelDebuggerInformation, &info, sizeof(info), NULL);
// info.DebuggerEnabled == 1 -> 内核调试
```

## 变体与关联

- **内核导出变量变体**：内核驱动直接读 `ntoskrnl.exe` 导出的 `KdDebuggerEnabled`，见 [[code-analysis-reverse-anti-debug-kddebuggerenabled-kernel-debugger-check]]。
- **NtQuerySystemInformation 变体**：`SystemKernelDebuggerInformation` 的 `DebuggerEnabled` 检查，见 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]。
- **用户态调试器检测**：`ProcessDebugPort`/`ProcessDebugFlags`/`ProcessDebugObjectHandle` 与 PEB 字段，见 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]、[[code-analysis-reverse-anti-debug-peb-fields-patch]]。

## 检测与防御

- **检测特征**：样本读取 `0x7FFE02D4` 并检查低两位是否 `0x03`；常与 `NtQuerySystemInformation(SystemKernelDebuggerInformation)` 成对出现。
- **分析侧绕过**：patch 读取/比较分支；Hook `NtQuerySystemInformation` 让 `DebuggerEnabled=0`；在 hypervisor 层隐藏内核调试状态。
- **误报注意**：该字段只在系统启用内核调试时非零；普通用户态调试器（x64dbg/IDA）不影响它，不要拿它当用户态调试检测。
- **对抗升级**：样本可再叠加 `KdDebuggerEnabled` 导出变量、`ProcessDebugPort` 等交叉验证。
