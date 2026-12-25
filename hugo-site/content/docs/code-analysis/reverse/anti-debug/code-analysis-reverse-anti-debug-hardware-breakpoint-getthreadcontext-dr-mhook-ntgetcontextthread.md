---
id: code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread
title: 硬件断点检测与绕过：GetThreadContext(CONTEXT_DEBUG_REGISTERS) 查 DR0–DR3 任一非零即判调试（SetThreadContext 可清零），绕过用 Mhook 钩 NtGetContextThread/NtSetContextThread 在调用原函数前清掉 ContextFlags 的 CONTEXT_DEBUG_REGISTERS 位再恢复
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: hardware-breakpoint-getthreadcontext-dr-check-mhook-ntgetcontextthread
tags:
- windows
- anti-debug
- hardware-breakpoint
- dr-register
- getthreadcontext
- ntgetcontextthread
- mhook
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:42:56+08:00'
  notes: 已对照原文全文（无图）核对：GetThreadContext(CONTEXT_DEBUG_REGISTERS) 查 DR0–DR3 非零、SetThreadContext 清零、GetThreadContext 内部调 NtGetContextThread、mhook 钩 NtGetContextThread/NtSetContextThread 在调原函数前清 ContextFlags 的 CONTEXT_DEBUG_REGISTERS 位再恢复，均与原文一致；与 VEH DR 检查卡不同触发点，dedup_review 成立。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread/
draft: false
kb_aliases:
- GetThreadContext 硬件断点检测
- DR0 DR3 非零检测
- CONTEXT_DEBUG_REGISTERS
- NtGetContextThread hook
- NtSetContextThread 清硬件断点
- Mhook 清 DR 寄存器
- SetThreadContext 重置硬件断点
---

## 一句话结论

样本用 `GetThreadContext(GetCurrentThread(), &ctx)`（`ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS`）读当前线程的调试寄存器：`Dr0`–`Dr3`（各存一个硬件断点线性地址）任一非 0 即说明调试器设了硬件断点，判调试退出；也可用 `SetThreadContext` 传清零的 CONTEXT 把 DRx 重置。绕过：`GetThreadContext` 内部调 `NtGetContextThread`、`SetThreadContext` 内部调 `NtSetContextThread`——用 Mhook 钩住这两个函数，在调用原函数前把 `pContext->ContextFlags &= ~CONTEXT_DEBUG_REGISTERS` 去掉调试寄存器标志位、返回后恢复原 ContextFlags，样本即可拿到全 0 的 DRx。

## 原理

- **调试寄存器**：x86 的 DR0–DR7 中 DR0–DR3 存硬件断点线性地址（转换物理地址前比较）、DR6 指示哪个断点被激活、DR7 定义激活模式（读/写/执行）；属特权资源，CPL=0 才可直接操作，用户态通过 CONTEXT 接口读写。
- **检测代码**：`CONTEXT ctx = {}; ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS; if (GetThreadContext(GetCurrentThread(), &ctx)) { if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) exit(-1); }`——调试器设硬件断点（如常驻在 `KiUserExceptionDispatcher`、`NtContinue` 上的 DR 断点）就会留下非零 DRx。
- **清零检测的对称操作**：`SetThreadContext(GetCurrentThread(), &ctx)`（ctx.ContextFlags=CONTEXT_DEBUG_REGISTERS 全 0）可把 DRx 全部置 0。
- **为什么 Mhook 有效**：`GetThreadContext` 只是 win32 包装，反汇编可见其 `call [KERNELBASE!_imp__NtGetContextThread]`；样本不会直接发系统调用号时，把 ntdll 的 `NtGetContextThread` 与 `NtSetContextThread` 挂钩即可在参数上做手脚。
- **钩子手法**：在 `HookNtGetContextThread` 里先备份 `pContext->ContextFlags`，清掉 `CONTEXT_DEBUG_REGISTERS` 位（`&= ~CONTEXT_DEBUG_REGISTERS`），再调原函数（内核不填充 DRx，保持调用方缓冲区初值 0），返回后恢复 `pContext->ContextFlags = backup`；`HookNtSetContextThread` 同理（防止样本通过 set 检查/操作 DRx 时影响判断）。这样样本既读到 Dr0–Dr3 全 0，又通过 ContextFlags 检查看到“完整”的调试寄存器上下文。

## 触发条件

- 目标 Windows PE 用 `GetThreadContext`（CONTEXT_DEBUG_REGISTERS）检查当前/目标线程 DR0–DR3 是否被设置硬件断点；
- 分析者能注入 DLL（Mhook）或改 ContextFlags/返回值；样本不直接发系统调用（SSN）；
- 目标线程号可获取（此例 GetCurrentThread）。

## 利用步骤

1. 定位样本对 `GetThreadContext` / `NtGetContextThread` 的调用，确认其检查 DR0–DR3。
2. 方案 A（调试器侧）：命中检测分支时把 ContextFlags/Dr0–3 改 0，或把检查跳转 patch 掉；也可用命令行清掉自己的硬件断点（清除调试器设置的 DR 断点）。
3. 方案 B（Mhook 注入 DLL）：`GetProcAddress(ntdll, "NtGetContextThread")` / `"NtSetContextThread"`，`Mhook_SetHook` 到自定义钩子；钩子里备份并清掉 `ContextFlags` 的 `CONTEXT_DEBUG_REGISTERS` 位，调原函数后恢复。
4. 继续运行确认不再退出；注意样本若交叉检查 ContextFlags 原值，需保持恢复后的值一致。

## PoC

```c
CONTEXT ctx = {};
ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
if (GetThreadContext(GetCurrentThread(), &ctx))
    if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0)
        exit(-1);                       // 硬件断点被检测

// ---- 绕过：Mhook 钩 NtGetContextThread / NtSetContextThread ----
NTSTATUS NTAPI HookNtGetContextThread(HANDLE th, PCONTEXT pContext) {
    DWORD backup = pContext->ContextFlags;
    pContext->ContextFlags &= ~CONTEXT_DEBUG_REGISTERS;
    NTSTATUS st = g_origNtGetContextThread(th, pContext);
    pContext->ContextFlags = backup;
    return st;
}
NTSTATUS NTAPI HookNtSetContextThread(HANDLE th, PCONTEXT pContext) {
    DWORD backup = pContext->ContextFlags;
    pContext->ContextFlags &= ~CONTEXT_DEBUG_REGISTERS;
    NTSTATUS st = g_origNtSetContextThread(th, pContext);
    pContext->ContextFlags = backup;
    return st;
}
// HookThreadContext(): GetProcAddress(ntdll,...) 后 Mhook_SetHook 两个函数
```

## 变体与关联

- **变体**：VEH 在 int 1h 异常 Context 里查 Dr0–Dr3（见关联卡）；内核驱动定时 `__writedr(0..3,0)` 清 DR；`SetThreadContext` 清零重置硬件断点的防守动作。
- **关联**：[[code-analysis-reverse-anti-debug-veh-dr-check-ki-user-exception-dispatcher-hook]]（VEH 异常上下文 DR 检查 + hook KiUserExceptionDispatcher 清 DR 的既有卡，触发点/钩子点不同，见 dedup review）、[[code-analysis-reverse-anti-debug-kernel-writedr-clear-hardware-breakpoints]]（内核清 DR）、[[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]（同文 NtQueryInformationProcess 相关）、[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（异常/校验家族）。
- **边界**：样本直接系统调用（SSN）或内核驱动检查时用户态 Mhook 失效；若调试器 hook 了相关 API 本身并做完整性校验需先处理。

## 检测与防御

- **检测**：样本调用 GetThreadContext 且 ContextFlags 含 CONTEXT_DEBUG_REGISTERS；ntdll 的 NtGetContextThread/NtSetContextThread 被 hook（代码段被改/跳转）；同一进程反复查 DR。
- **防御（反反调试）**：用内核态/直接系统调用检查调试寄存器、交叉验证上下文；分析侧优先在调试器里清自身硬件断点、在检测分支处修改返回值，尽量避免注入 DLL 的痕迹。
