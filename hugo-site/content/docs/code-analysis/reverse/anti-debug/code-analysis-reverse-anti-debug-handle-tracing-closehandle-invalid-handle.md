---
id: code-analysis-reverse-anti-debug-handle-tracing-closehandle-invalid-handle
title: 句柄跟踪反调试：SEH 内调用 CloseHandle(无效句柄)，被调试时抛 EXCEPTION_INVALID_HANDLE 即判调试
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: handle-tracing-closehandle-invalid-handle-exception
tags:
- windows
- anti-debug
- exception-handling
- seh
- handle-tracing
- closehandle
- reverse-engineering
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1309
  verified_at: '2026-12-15T21:15:47+08:00'
  notes: 已对照原文全文（无图片）核对：句柄跟踪机制描述、SEH 手工注册 + CloseHandle((HANDLE)0xBAAD)、ExceptionRoutine 比较 EXCEPTION_INVALID_HANDLE 即 exit(-1) 的代码与原文一致；原文未给绕过代码，卡片变体与关联中的绕过思路已标明为分析侧常用，如实。另修正 kb add 时 YAML 序列化把别名 0xC0000008 变成十进制 3221225480 的问题，已改回带引号的 0xC0000008。原文无受影响版本表述，未设 affected_versions；无 sources 字段，路径合法。dedup 仅自身 duplicate，其余候选 related/new 非同链。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-handle-tracing-closehandle-invalid-handle/
draft: false
kb_aliases:
- 句柄跟踪反调试
- CloseHandle 无效句柄检测
- EXCEPTION_INVALID_HANDLE
- STATUS_INVALID_HANDLE
- '0xC0000008'
- handle tracing 检测
- CloseHandle 0xBAAD
---

## 一句话结论

Windows 从 XP 起带有内核对象句柄跟踪（handle tracing）机制：进程处于被调试状态时，对无效句柄调用 `CloseHandle` 会抛出 `EXCEPTION_INVALID_HANDLE`（`STATUS_INVALID_HANDLE`，0xC0000008）异常，未被调试时则只是返回 `FALSE`；样本先装 SEH 再对 `0xBAAD` 之类的无效句柄调 `CloseHandle`，异常处理器收到该异常码即判定“被调试”并退出。

## 原理

- **句柄跟踪机制**：调试器存在时，系统跟踪进程对内核对象句柄的操作并记录到循环缓冲区；当程序对不存在的句柄调用 `CloseHandle`（底层 `NtClose`）时，被调试进程会触发 `EXCEPTION_INVALID_HANDLE`（0xC0000008）异常；而进程不是从调试器启动（未被调试）时，`CloseHandle` 仅返回 `FALSE`，不产生异常。
- **样本侧检测代码**（手工注册 SEH）：`push ExceptionRoutine; push dword ptr fs:[0]; mov dword ptr fs:[0], esp;` 装好 SEH 链后执行 `CloseHandle((HANDLE)0xBAAD);`，执行完恢复原 SEH（`mov eax,[esp]; mov dword ptr fs:[0],eax; add esp,8`）。
- **判定逻辑**：`ExceptionRoutine(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)` 中 `if (EXCEPTION_INVALID_HANDLE == ExceptionRecord->ExceptionCode) { std::cout << "Stop debugging program!"; exit(-1); }`，其余情况 `return ExceptionContinueExecution;`。
- **为什么成立**：是否被调试改变了同一 `CloseHandle` 调用的内核行为（抛异常 vs 返回 FALSE），样本不需要调用任何“调试检测 API”，只凭这一个行为差异即可判定。
- **绕过思路（原文未给，分析侧常用）**：在调试器中让该异常被传递/忽略并由 SEH 处理显然无济于事（SEH 仍会捕获并 exit）；可行做法是在 `CloseHandle` 调用处下断后直接把 EIP 跳过检查，或 hook `CloseHandle`/`NtClose` 对无效句柄直接返回 `FALSE`（模拟未调试），或静态 patch 掉异常处理里的 `exit` 分支。注意被调试时异常会先报给调试器，需调试器放行（continue with exception）才能走到样本 SEH。

## 触发条件

- 目标为 Windows XP 及以上系统的 PE 样本，使用 SEH + `CloseHandle(无效句柄)` 的句柄跟踪反调试。
- 分析者以调试器启动/附加该进程（进程处于被调试状态，句柄跟踪启用）。

## 利用步骤

1. 静态/动态识别：反汇编中看到装 SEH 后紧接着 `CloseHandle` 传入明显无效的句柄值（如 `0xBAAD`），异常处理器比较 `ExceptionCode == EXCEPTION_INVALID_HANDLE`。
2. 动态确认：调试器会观察到 `EXCEPTION_INVALID_HANDLE`(0xC0000008) 异常；若放行给程序，则进入样本 `ExceptionRoutine` 并打印 "Stop debugging program!" 退出。
3. 绕过：在调试器异常设置中不在该异常处停下（或直接跳过 `exit`）；更稳妥的是对 `CloseHandle`/`NtClose` 下断或 hook，对 0xBAAD 类无效句柄直接返回 `FALSE` 而不走内核，样本不会进入 SEH 判定分支而当作未调试继续。
4. 或静态 patch 异常代码比较分支 / NOP 掉 `exit` 调用。

## PoC

```c
EXCEPTION_DISPOSITION ExceptionRoutine(
    PEXCEPTION_RECORD ExceptionRecord, PVOID EstablisherFrame,
    PCONTEXT ContextRecord, PVOID DispatcherContext)
{
    if (EXCEPTION_INVALID_HANDLE == ExceptionRecord->ExceptionCode) {
        std::cout << "Stop debugging program!" << std::endl;
        exit(-1);
    }
    return ExceptionContinueExecution;
}

int main()
{
    __asm {
        push ExceptionRoutine
        push dword ptr fs : [0]
        mov  dword ptr fs : [0], esp
    }
    CloseHandle((HANDLE)0xBAAD);   // 被调试时抛 EXCEPTION_INVALID_HANDLE(0xC0000008)，否则返回 FALSE
    __asm {
        mov  eax, [esp]
        mov  dword ptr fs : [0], eax
        add  esp, 8
    }
    return 0;
}
```

## 变体与关联

- 基于调试器行为差异的其它异常类检测：`DBG_PRINTEXCEPTION_C/W`（RaiseException 调试打印异常被调试器吞掉）、VEH 自定义异常判断、`int 2D`、`CloseHandle` 句柄跟踪等，思路同属“被调试时内核/调试器处理路径不同”。
- 关联但不同于“无效句柄调用内核 API 返回值比对”的模拟器检测（用 `NtIsProcessInJob`/`NtCompressKey` 等看返回值是否被沙箱伪造）：那是环境模拟器识别，本卡是调试状态识别。

## 检测与防御

- 样本侧：可结合 `IsDebuggerPresent`/PEB/NtQueryInformationProcess 等多路检测交叉验证；该校验对调试器设置敏感（调试器若把 0xC0000008 先机会放行，SEH 仍能捕获）。
- 分析侧（绕过）：hook `CloseHandle`/`NtClose` 对无效句柄直接返回 `FALSE`；或 patch 异常处理器/`exit` 分支；也可用静态还原直接跳过检测逻辑。
- 系统监控型：检测进程大量 CloseHandle 无效句柄/异常频率异常可作为行为特征。
