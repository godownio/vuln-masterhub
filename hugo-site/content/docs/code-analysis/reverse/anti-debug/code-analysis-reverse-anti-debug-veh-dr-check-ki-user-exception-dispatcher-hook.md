---
id: code-analysis-reverse-anti-debug-veh-dr-check-ki-user-exception-dispatcher-hook
title: VEH 硬件断点检查反调试与绕过：int 1h 异常里查 CONTEXT.Dr0–Dr3 非零即退出，Mhook 钩 KiUserExceptionDispatcher 清空调试寄存器
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: veh-context-dr-check-ki-user-exception-dispatcher-hook
tags:
- windows
- anti-debug
- veh
- exception-handling
- hardware-breakpoint
- dr-register
- hook
- reverse-engineering
- x86
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1309
  verified_at: '2026-12-15T21:15:24+08:00'
  notes: 已对照原文全文（无图片）核对：VEH 注册加 int 1h 触发、ExceptionHandler 检查 ContextRecord 的 Dr0–Dr3 非零即 exit(-1) 与 ctx->Eip += 2、Mhook 钩 ntdll!KiUserExceptionDispatcher 在 ContextFlags 含 CONTEXT_DEBUG_REGISTERS 时清 Dr0-Dr3/Dr6/Dr7 并清标志位、调用栈与 main+0x59 cd02 int 1 均与原文一致；卡片已如实标注原文 HookKiUserExceptionDispatcher 内联汇编取参/清栈为示意写法。原文无受影响版本表述，未设 affected_versions；无 sources 字段，domain code-analysis 等于 path 第一段，路径合法。dedup 仅自身 duplicate，其余候选（veh-invisible-breakpoint 等）为 related、非同链；dup-scan.json 不涉及本篇。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-veh-dr-check-ki-user-exception-dispatcher-hook/
draft: false
kb_aliases:
- VEH 硬件断点检测
- Dr0 Dr3 检查反调试
- CONTEXT_DEBUG_REGISTERS 检测
- hook KiUserExceptionDispatcher
- 清空调试寄存器 CONTEXT
- int 1h 反调试
- 向量异常处理器硬件断点
---

## 一句话结论

样本注册 VEH（`AddVectoredExceptionHandler`）后执行 `int 1h` 触发异常，在处理函数里检查 `ExceptionInfo->ContextRecord` 的 `Dr0`–`Dr3`：任一非 0 即说明调试器设了硬件断点，判定被调试并退出；绕过方法是用 Mhook 钩 `ntdll!KiUserExceptionDispatcher`，在异常分发给用户态处理程序之前把 ContextFrame 的 `Dr0`–`Dr3`/`Dr6`/`Dr7` 清零并去掉 `ContextFlags` 的 `CONTEXT_DEBUG_REGISTERS` 位，VEH 处理函数读到的调试寄存器就全是 0。

## 原理

- **VEH 与 SEH 相互独立**：Windows XP 引入向量化异常处理（VEH），处理程序列表保存在 `ntdll!LdrpVectorHandlerList`（未导出），通过 `AddVectoredExceptionHandler(FirstHandler, VectoredHandler)` / `RemoveVectoredExceptionHandler` 增删，添加 VEH 不影响 SEH 链。回调签名 `LONG CALLBACK VectoredHandler(PEXCEPTION_POINTERS ExceptionInfo)`，`EXCEPTION_POINTERS` 含 `ExceptionRecord` 与 `ContextRecord` 两个指针。
- **样本侧检测代码**：`AddVectoredExceptionHandler(0, ExceptionHandler); __asm int 1h;`；处理函数取 `PCONTEXT ctx = ExceptionInfo->ContextRecord`，若 `ctx->Dr0 != 0 || ctx->Dr1 != 0 || ctx->Dr2 != 0 || ctx->Dr3 != 0` 则输出 "Stop debugging program!" 并 `exit(-1)`；否则 `ctx->Eip += 2`（跳过 2 字节的 `int 1h`，即 `CD 01`），返回 `EXCEPTION_CONTINUE_EXECUTION` 继续。
- **为什么成立**：硬件断点只能通过调试寄存器 DR0–DR3/DR7 设置；异常发生时内核把包含调试寄存器快照的 CONTEXT 经 `ContextRecord` 交给用户态异常分发链（`KiUserExceptionDispatcher` → `RtlDispatchException` → `RtlpCallVectoredHandlers` → 样本 VEH）。调试器设了硬件断点时 Dr 非 0，样本借此发现调试器。
- **绕过的关键**：`ntdll!KiUserExceptionDispatcher` 是内核返回用户态的异常分发入口，签名 `VOID NTAPI KiUserExceptionDispatcher(PEXCEPTION_RECORD pExcptRec, PCONTEXT ContextFrame)`。在它上面挂钩子，先判断 `ContextFrame` 非空且 `ContextFlags & CONTEXT_DEBUG_REGISTERS`，把 `Dr0`–`Dr3`、`Dr6`、`Dr7` 全部置 0，并 `ContextFlags &= ~CONTEXT_DEBUG_REGISTERS`，再转入原函数。之后 VEH/SEH 处理程序通过 ContextRecord 看到的调试寄存器全为 0，检测失效，硬件断点仍可正常使用。
- 原文调用栈（windbg `kn`）印证分发路径：`AntiDebug!ExceptionHandler` ← `ntdll!RtlpCallVectoredHandlers+0xba` ← `ntdll!RtlDispatchException+0x72` ← `ntdll!KiUserExceptionDispatcher+0xf` ← `AntiDebug!main+0x59`（`main+0x59` 处为 `cd02 int 1`）。

## 触发条件

- 目标为 Windows PE 样本，使用 VEH + 自触发异常（如 `int 1h`）并检查 `ContextRecord->Dr0..Dr3` 做硬件断点反调试。
- 分析者在被调试环境下需要保留硬件断点（或调试器会把 DR 寄存器写入 CONTEXT）。
- 能在用户态对 `ntdll!KiUserExceptionDispatcher` 下 inline hook（Mhook/Detours 等，需可写 ntdll 代码页）。

## 利用步骤

1. 附加调试器触发样本首个异常，看调用栈：命中样本 `ExceptionHandler` 时路径为 `KiUserExceptionDispatcher → RtlDispatchException → RtlpCallVectoredHandlers → ExceptionHandler`；反汇编 `main+0x59` 可见 `cd 02`（`int 1`）并确认 VEH 在检查 `ContextRecord->Dr0..Dr3`。
2. 在分析工程中加载 Mhook，`GetProcAddress(ntdll, "KiUserExceptionDispatcher")` 取地址并 `Mhook_SetHook(&g_origKiUserExceptionDispatcher, HookKiUserExceptionDispatcher)`。
3. 钩子内调用处理函数：当 `ContextFrame` 非空且 `ContextFlags` 含 `CONTEXT_DEBUG_REGISTERS` 时清零 `Dr0–Dr3/Dr6/Dr7` 并清 `ContextFlags` 的该标志位，然后再跳回原 `KiUserExceptionDispatcher`。
4. 继续运行：VEH 处理函数读到 Dr 全 0，不走 `exit(-1)` 分支，执行 `ctx->Eip += 2` 越过 `int 1h` 后以 `EXCEPTION_CONTINUE_EXECUTION` 继续，样本绕过硬件断点检测。

## PoC

```c
typedef VOID (NTAPI *pfnKiUserExceptionDispatcher)(
    PEXCEPTION_RECORD pExcptRec, PCONTEXT ContextFrame);
pfnKiUserExceptionDispatcher g_origKiUserExceptionDispatcher = NULL;

VOID NTAPI HandleKiUserExceptionDispatcher(PEXCEPTION_RECORD pExcptRec, PCONTEXT ContextFrame)
{
    if (ContextFrame && (CONTEXT_DEBUG_REGISTERS & ContextFrame->ContextFlags))
    {
        ContextFrame->Dr0 = 0;
        ContextFrame->Dr1 = 0;
        ContextFrame->Dr2 = 0;
        ContextFrame->Dr3 = 0;
        ContextFrame->Dr6 = 0;
        ContextFrame->Dr7 = 0;
        ContextFrame->ContextFlags &= ~CONTEXT_DEBUG_REGISTERS;
    }
}

void SetHook()
{
    HMODULE hNtDll = LoadLibrary(TEXT("ntdll.dll"));
    g_origKiUserExceptionDispatcher = (pfnKiUserExceptionDispatcher)
        GetProcAddress(hNtDll, "KiUserExceptionDispatcher");
    Mhook_SetHook((PVOID*)&g_origKiUserExceptionDispatcher, HookKiUserExceptionDispatcher);
}
```

（原文 `HookKiUserExceptionDispatcher` 的内联汇编取参顺序 `mov eax,[esp+4]; mov ecx,[esp]; push eax; push ecx` 与标准签名不一致且未清栈，属示意写法；复现时按 `KiUserExceptionDispatcher(pExcptRec, ContextFrame)` 标准签名取参并保证转调原函数前栈与入口一致。）

## 变体与关联

- 另一类 VEH 反调试是“注册 VEH 后抛自定义异常，看 VEH 是否被调用/延迟”来判定调试器，以及劫持 VEH 双链表移除保护处理程序（见相关卡）；本卡是 VEH 处理函数内查硬件断点寄存器 + 钩异常分发入口清 CONTEXT，机制与绕过点均不同。
- 不清 CONTEXT 而是彻底不用硬件断点（改用内存断点/单步）也能让该检测失败，但会失去硬件断点隐蔽性，且软件断点可能被 `0xCC`/CRC 检查发现。
- 内核驱动 `__writedr(0..3,0)` 直接抹掉真实 DR 寄存器是另一种“清调试寄存器”路径（见相关卡），与用户态清 CONTEXT 快照互补。

## 检测与防御

- 样本侧（反反调试）：校验 `ntdll!KiUserExceptionDispatcher` 等关键函数字节是否被 hook；同时用 PEB/NtQueryInformationProcess/执行时间等多路检测交叉验证；把检测放到多个线程/异常链（VEH+SEH）中。
- 分析侧：hook 时避免破坏入口栈；如目标校验 ntdll 完整性，可改在 VEH 处理函数或 `RtlpCallVectoredHandlers` 返回处修改 CONTEXT，或使用虚拟机/内核调试器。
