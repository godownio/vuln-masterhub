---
id: code-analysis-reverse-anti-debug-seh-int3-handler-debugger-detection
title: SEH 反调试：手工挂 fs:[0] 异常链 + int 3h，未调试时自定义 ExceptionRoutine 被调用（g_isDebuggerPresent=FALSE 且 Eip+=1 跳过 int3 返回 ExceptionContinueExecution），被调试时调试器吃掉断点异常不进处理器
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: seh-chain-int3-handler-debugger-detection
tags:
- windows
- anti-debug
- seh
- int3
- exception
- exception-registration-record
- x86
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:42:59+08:00'
  notes: 已对照原文全文（无图）核对：fs:[0] 手工挂 ExceptionRoutine(Next,Handler)、int 3h、未调试时处理器置 g_isDebuggerPresent=FALSE 并 Eip+=1 返回 ExceptionContinueExecution、AeDebug 键与 !exchain 说明，均与原文一致。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-seh-int3-handler-debugger-detection/
draft: false
kb_aliases:
- SEH int3 反调试
- fs:[0] 异常链挂 handler
- int 3h 看 SEH 是否执行
- ExceptionRoutine 检测调试器
- ExceptionContinueExecution Eip+1
- 异常是否被调试器截获
---

## 一句话结论

SEH 链头在 `fs:[0]`，指向 `_EXCEPTION_REGISTRATION_RECORD { Next, Handler }`；样本手工把自定义处理器 `ExceptionRoutine` 挂到链首（`push ExceptionRoutine; push fs:[0]; mov fs:[0], esp`），再执行 `int 3h`：若被调试，断点异常被调试器先截获、处理器不被调用，`g_isDebuggerPresent` 保持 TRUE → 退出；未调试时系统把异常分发给 SEH，处理器把 `g_isDebuggerPresent = FALSE`、`ContextRecord->Eip += 1` 跳过 int 3h 字节并返回 `ExceptionContinueExecution` 继续执行，恢复了原 SEH 头后检查标记即知有无调试器。

## 原理

- **SEH 机制**：结构化异常处理允许进程接收异常通知（除零、非法指针、受限指令等）。SEH 框架是栈上结构，当前链头在 `fs:[0]`，指向 `ntdll!_EXCEPTION_REGISTRATION_RECORD { +0x000 Next; +0x004 Handler; }`。异常发生时控制权交给当前处理器，处理器按情况返回 `EXCEPTION_DISPOSITION`：`ExceptionContinueExecution`（继续执行）、`ExceptionContinueSearch`（交给链上下一处理器）等；链条末尾是系统默认处理器（再查 `HKLM\Software\Microsoft\Windows NT\CurrentVersion\AeDebug` 决定终止还是交给调试器）。WinDbg 的 `!exchain` 可查看当前异常链。
- **处理器签名**：`EXCEPTION_DISPOSITION ExceptionRoutine(PEXCEPTION_RECORD, PVOID EstablisherFrame, PCONTEXT ContextRecord, PVOID DispatcherContext)`；`ContextRecord->Eip` 可改返回后继续执行的指令地址。
- **反调试逻辑**：样本把自己的处理器挂到 fs:[0] 链首，制造 `int 3h` 断点异常。被调试时调试器按断点先截获异常（不传给进程），处理器不执行，`g_isDebuggerPresent` 仍为 TRUE → 打印退出。未被调试时异常分发给处理器：把标记置 FALSE，`Eip += 1` 跳过 `int 3h` 这条指令（若跳过，PDF 记述为跳过 int3h），返回 `ExceptionContinueExecution`；之后恢复原 `fs:[0]`（`mov eax,[esp]; mov fs:[0],eax; add esp,8`）并检查标记 → 未调试继续。
- **为什么成立**：同一异常在“有调试器”和“无调试器”时走不同路径——调试器优先接管断点异常，进程能观察到「自己的处理器有没有被调用」这一差异。

## 触发条件

- 目标 Windows PE 手工或借 __try/__except 挂 SEH 处理器并执行 `int 3h`，以处理器是否被调用判断调试器；
- 分析者用调试器附加，调试器按默认行为截获 Breakpoint 异常（不传递给被调试者）；
- 样本没有对异常链/上下文、分发路径做其它交叉校验。

## 利用步骤

1. 定位 `fs:[0]` 写入/`int 3h` 序列（或 WinDbg `!exchain` 查看链条上的自定义 handler）。
2. 绕过：在调试器异常处理选项中把 Breakpoint 异常“传递给被调试程序”（或设置忽略），使异常仍分发给 SEH 处理器——处理器执行后把标记置 FALSE、Eip+1 继续，检测失效。
3. 也可在 `ExceptionRoutine` 处下断点，命中后直接把 g_isDebuggerPresent/检查分支改掉，或单步把 Eip 改到 int 3h 之后跳过异常路径。
4. 继续运行确认不再退出。

## PoC

```c
BOOL g_isDebuggerPresent = TRUE;
EXCEPTION_DISPOSITION ExceptionRoutine(
    PEXCEPTION_RECORD ExceptionRecord, PVOID EstablisherFrame,
    PCONTEXT ContextRecord, PVOID DispatcherContext)
{
    g_isDebuggerPresent = FALSE;
    ContextRecord->Eip += 1;             // 跳过 int 3h
    return ExceptionContinueExecution;
}
int main() {
    __asm {
        push ExceptionRoutine           // 挂自定义 SEH 处理器
        push dword ptr fs:[0]
        mov dword ptr fs:[0], esp
        int 3h                          // 生成断点异常
        mov eax, [esp]                  // 恢复原 SEH 链
        mov dword ptr fs:[0], eax
        add esp, 8
    }
    if (g_isDebuggerPresent) { /* debugger detected */ exit(-1); }
    return 0;
}
```

## 变体与关联

- **变体**：`SetUnhandledExceptionFilter` 顶层异常过滤器、`AddVectoredExceptionHandler(VEH)`、`INT 2D`/`ICEBP`/单步异常等其它异常源做同样“异常是否到达程序”的判定；调试器侧用 `ntdll!ExecuteHandler2` 的 `call ecx` 统一拦截 SEH 处理程序调用。
- **关联**：[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（SEH/INT 2D/TF/RDTSC/校验和家族卡，含 SEH/int3 概念）、[[code-analysis-reverse-anti-debug-seh-dispatch-executehandler2-call-ecx-breakpoint]]（在 ExecuteHandler2 call ecx 下断拦截 SEH 处理器调用）、[[code-analysis-reverse-anti-debug-veh-custom-exception-debugger-detection-hijack]]（VEH 接管异常判调试器）、[[code-analysis-reverse-anti-debug-setunhandledexceptionfilter-toplevel-filter]]（TopLevel 异常过滤）。
- **边界**：调试器把异常传给程序即失效；样本若同时用 VEH/TopLevelFilter 多处交叉验证需一并处理；x64 用表驱动 SEH（非 fs:[0] 直挂）机制不同。

## 检测与防御

- **样本侧**：`fs:[0]` 链出现自定义处理器 + `int 3h`/异常指令；处理器内改写 Eip 并返回 ContinueExecution 是典型特征。
- **分析侧**：调试器异常选项设置“把异常传递给程序”/忽略 Breakpoint，或 handler 断点后改标记；也可直接 patch 检查分支。
- **加固**：异常类检测配合多线程/计时/校验交叉验证；不要把单一异常分发路径当唯一判据。
