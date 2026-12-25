---
id: code-analysis-reverse-anti-debug-ntcreatethreadex-hide-from-debugger-flag
title: NtCreateThreadEx 线程隐藏反调试：CreateFlags 置 THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER(0x4) 使新线程对调试器隐身，hook 清标志绕过
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: ntcreatethreadex-hide-from-debugger-flag
tags:
- windows
- anti-debug
- ntdll
- ntcreatethreadex
- thread-hide
- hook
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1309
  verified_at: '2026-12-15T21:16:11+08:00'
  notes: 已对照原文全文（无图片）核对：NtCreateThreadEx 签名、Vista 引入、CreateFlags 各标志值（CREATE_SUSPENDED 0x1 / SKIP_THREAD_ATTACH 0x2 / HIDE_FROM_DEBUGGER 0x4 / HAS_SECURITY_DESCRIPTOR 0x10 / ACCESS_CHECK_IN_TARGET 0x20 / INITIAL_THREAD 0x80）、THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER 与 NtSetInformationThread ThreadHideFromDebugger 等效、hook NtCreateThreadEx 重置该标志的绕过描述均与原文一致。原文未给代码，卡片已明示 PoC 为按签名的最小化示意。原文无受影响版本表述，未设 affected_versions；无 sources 字段，路径合法。dedup 仅自身 duplicate，其余候选 related/new 非同链；dup-scan.json 不涉及本篇。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-ntcreatethreadex-hide-from-debugger-flag/
draft: false
kb_aliases:
- THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
- NtCreateThreadEx 反调试
- 0x4 隐藏线程
- NtCreateThreadEx HideFromDebugger
- 创建线程隐藏标志
- CreateFlags 清除绕过
---

## 一句话结论

Windows Vista 引入的 `NtCreateThreadEx` 在 `CreateFlags` 中接受 `THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER(0x4)`：带该标志创建的新线程从创建起就对调试器隐藏（效果等同 `NtSetInformationThread(ThreadHideFromDebugger)`），样本可把安全校验逻辑放进该线程；绕过方式是 hook `NtCreateThreadEx`，把 `CreateFlags` 的 0x4 位清零后再调用原函数。

## 原理

- **NtCreateThreadEx**（Vista 引入，签名）：
  ```c
  NTSTATUS NTAPI NtCreateThreadEx(
      PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
      HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument, ULONG CreateFlags,
      ULONG_PTR ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PVOID AttributeList);
  ```
- **CreateFlags 取值**：`THREAD_CREATE_FLAGS_CREATE_SUSPENDED 0x1`、`SKIP_THREAD_ATTACH 0x2`、`HIDE_FROM_DEBUGGER 0x4`、`HAS_SECURITY_DESCRIPTOR 0x10`、`ACCESS_CHECK_IN_TARGET 0x20`、`INITIAL_THREAD 0x80`。
- **反调试含义**：若新线程带 `THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER(0x4)`，创建时即对调试器隐藏，与 `NtSetInformationThread` 设置的 `ThreadHideFromDebugger` 等同（线程不向调试器上报调试事件）。样本可把负责安全任务（反调试检测、解密等）的代码放在这种线程中执行，逃避调试器跟踪。
- **绕过**：hook `NtCreateThreadEx`，在转调原函数前 `CreateFlags &= ~THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER`，其余参数不变；线程创建后不再隐藏，调试器能看到其调试事件。
- 原文仅给出 API/标志说明与一句绕过描述，未给代码。

## 触发条件

- 目标为 Windows Vista 及以上系统的样本，调用 `NtCreateThreadEx` 且 `CreateFlags` 含 `0x4`。
- 分析者能在用户态 hook `ntdll!NtCreateThreadEx`（Mhook/Detours 等）。

## 利用步骤

1. 在样本的 `NtCreateThreadEx` 调用处下断或静态查看参数，`CreateFlags & 0x4` 非 0 即命中。
2. `GetProcAddress(ntdll, "NtCreateThreadEx")` 取原地址并挂钩。
3. 钩子中执行 `CreateFlags &= ~0x4` 后原样转调原函数。
4. 新线程不再对调试器隐藏，可正常下断点/单步跟踪其 StartRoutine。

## PoC

无官方 PoC（原文只描述“hook NtCreateThreadEx 重置 THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER 标志”，未给代码）。按签名的最小化示意：

```c
NTSTATUS NTAPI HookNtCreateThreadEx(
    PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument, ULONG CreateFlags,
    ULONG_PTR ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PVOID AttributeList)
{
    CreateFlags &= ~THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER; /* 0x4 */
    return g_origNtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes,
        ProcessHandle, StartRoutine, Argument, CreateFlags, ZeroBits,
        StackSize, MaximumStackSize, AttributeList);
}
```

## 变体与关联

- `NtSetInformationThread(ThreadHideFromDebugger=0x11)` 是等价的线程隐藏手段（另一个 API，见相关卡）；两者的 hook 可统一拦截。
- 同一 `CreateFlags` 还有 `CREATE_SUSPENDED(0x1)`、`SKIP_THREAD_ATTACH(0x2)` 等选项，与反调试无关但常在一个调用中出现，hook 时只清 0x4 位、保留其余位。

## 检测与防御

- 样本侧：对 ntdll 代码段做完整性校验可发现 `NtCreateThreadEx` 被内联 hook；也可混用 `NtSetInformationThread` + 线程内自检。
- 分析侧：使用内核调试器或 ETW 观察线程创建；若无法 hook ntdll，可在调试器选项中确认新线程对调试事件可见。
