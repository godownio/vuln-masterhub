---
id: code-analysis-reverse-anti-debug-ntdll-dbgbreakpoint-patch-exitprocess-virtualprotect
title: 反调试：VirtualProtect 把 ntdll!DbgBreakPoint 前 6 字节改为 push ExitProcess; ret（68 xx xx xx xx C3），调试器附加/断点时 DbgBreakPoint 直接跳 ExitProcess 令被调试进程自杀
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: ntdll-dbgbreakpoint-patch-exitprocess-virtualprotect
tags:
- windows
- anti-debug
- ntdll
- dbgbreakpoint
- virtualprotect
- exitprocess
- malware
- khalesi
- kpot
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1407
  verified_at: '2026-12-20T05:34:56+08:00'
  notes: '已对照原文与图01/02/13-16（单图逐一核对）修正并核对：图15为 VirtualProtect 改写过程（push PAGE_EXECUTE_READWRITE/6/esi、mov eax,ds:ExitProcess、mov [esi+1],eax、mov byte ptr [esi],68h、[esi+5],0C3h、push dword ptr [ebp-(PAGE_READWRITE)] 恢复），图16为改写后 ntdll_DbgBreakPoint: push offset kernel32_ExitProcess; retn; nop; nop；原文图号与之前 PoC 标反已修正，PAGES_* 拼写改为截图实际 PAGE_*；图01 KiUserExceptionDispatcher、图02 ntdll_NtRaiseException(12Fh/fs:0C0h/retn 0Ch)、图13/14 Main_Module 与 +1 字节 jmp 反反编译均一致；『样本不依赖常见检测 API』改为不调用 IsDebuggerPresent 等而直接改 ntdll 代码页；未实测。'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-ntdll-dbgbreakpoint-patch-exitprocess-virtualprotect/
draft: false
kb_aliases:
- ntdll DbgBreakPoint 补丁
- DbgBreakPoint 改 ExitProcess
- push ExitProcess ret 反调试
- VirtualProtect ntdll 代码页
- Khalesi 反调试
- 调试器附加即退出
- DbgUiRemoteBreakin ExitProcess
---

## 一句话结论

Khalesi 变种用 `VirtualProtect` 把 `ntdll!DbgBreakPoint` 的前 6 个字节改写为 `push offset kernel32_ExitProcess; retn`（字节序列 `68 <ExitProcess 地址> C3`）再恢复页保护（PAGE_READWRITE）——当调试器附加/断点经由 ntdll 调用 `DbgBreakPoint()` 时，执行流直接跳进 `ExitProcess`，被调试的恶意进程随即退出；该手法不调用 IsDebuggerPresent/CheckRemoteDebuggerPresent 等常规检测 API，而是直接改 ntdll 代码页字节。

## 原理

- **原文步骤（按截图反汇编整理）**：
  1. 遍历已加载模块链表，取得 `ntdll.dll` 内存基址与 `ntdll!DbgBreakPoint` 地址，保存 `kernel32!ExitProcess` 地址；
  2. `VirtualProtect(ntdll!DbgBreakPoint, 6, PAGE_EXECUTE_READWRITE, ...)` 把该处内存改为可读写执行；
  3. 写入新指令序列：`mov byte ptr [esi], 68h`（`push imm32` 操作码）、`mov [esi+1], eax`（imm32 = ExitProcess 地址）、`mov byte ptr [esi+5], 0C3h`（`retn`）——结果函数变成 `push offset kernel32_ExitProcess; retn; nop; nop`（图 15/16）；
  4. `VirtualProtect(..., 6, PAGE_READWRITE)` 改回原保护。
- **为什么成立**：调试器附加（attach）时，Windows 会在目标进程注入远程线程，经 `ntdll!DbgUiRemoteBreakin` 调 `ntdll!DbgBreakPoint`（原本触发断点异常交给调试器处理）；该函数被改成 `push ExitProcess; ret` 后，任何经 `DbgBreakPoint` 的调试器介入路径都会立即调用 `ExitProcess`，目标进程当场结束，调试器失去调试对象（原文：「如果调试器连接到恶意软件进程，则 ExitProcess 将强制退出恶意软件进程」）。由于补丁写在该进程私有页（copy-on-write），不影响系统其它进程，也不调用常规反调试 API，静态层面难以察觉。
- **同变种前置反调试（原文）**：VB6 变种（`finalvr.exe`）开头从 `ntdll` 调用 `KiUserExceptionDispatcher()` 测试是否在调试器中运行（图 01 为 `KiUserExceptionDispatcher` 反汇编：`cli; mov ecx,[esp+4]; ... call unk_776D695A; or al,al; jz ...; call ntdll_NtContinue; ... call ntdll_NtRaiseException`；图 02 为 `ntdll_NtRaiseException`：`mov eax, 12Fh; xor ecx,ecx; lea edx,[esp+arg_0]; call large dword ptr fs:0C0h; add esp,4; retn 0Ch`）。原文称调试器存在时异常处理导致进程终止，无调试器时该变种绕过异常继续，并在 `C:\ProgramData` 释放 `Kip1.exe`（原文对这段的描述较粗略，以反汇编截图为准）。
- **关联对抗**：同一变种还有反反编译（跳到指令 +1 字节处使反汇编器按另一组字节解释，IDA 图形视图失败，图 13/14）、遍历已加载模块查找 `api-monitor`/`CAPE sandbox` 等分析工具、检查 `VBoxGuest.sys`/`VBoxMouse.sys`/`VBoxVideo.sys` 驱动存在即崩溃（详见关联检测卡）。
- **边界**：补丁只影响本进程的 ntdll 映像；在补丁执行前附加、内核调试、硬件断点（不依赖 DbgBreakPoint）等路径不受影响；内存取证可通过比对 `DbgBreakPoint` 原始首字节（正常为 `CC`/`C3` 等断点桩，而非 `68`）发现。

## 触发条件

- 分析者以常规用户态调试器附加（attach）到已执行完补丁的进程（附加动作走 ntdll!DbgBreakPoint/DbgUiRemoteBreakin）。
- 恶意进程已完成对 ntdll!DbgBreakPoint 的 6 字节改写且未恢复。
- 绕过条件：在补丁执行前附加、内核态调试、硬件断点/单步不依赖 DbgBreakPoint、或先恢复内存原字节。

## 利用步骤

（样本行为；分析者可据此识别/绕过）

1. 定位 ntdll 基址与 `DbgBreakPoint`、`ExitProcess` 地址。
2. `VirtualProtect(DbgBreakPoint, 6, PAGE_EXECUTE_READWRITE)`。
3. 写入 `68 <ExitProcess> C3`（push ExitProcess; retn），后两字节保持/填 NOP。
4. `VirtualProtect` 恢复 `PAGE_READWRITE`。
5. 调试器附加 → `DbgBreakPoint` → `ExitProcess` → 进程退出。
6. 分析者绕过：补丁前附加；或附加后先在被调试进程里把 `DbgBreakPoint` 首字节恢复，再继续；或用不经过 DbgBreakPoint 的断点方式。

## PoC

原文图 15 的反汇编（改写过程）：

```asm
; esi = ntdll!DbgBreakPoint 地址；edi = VirtualProtect
lea     eax, [ebp+var_4]
push    eax                     ; lpflOldProtect
push    PAGE_EXECUTE_READWRITE
push    6                       ; dwSize
push    esi                     ; ntdll_DbgBreakPoint
call    edi                     ; VirtualProtect
mov     eax, ds:ExitProcess
mov     [esi+1], eax            ; push imm32 = ExitProcess
lea     eax, [ebp+var_4]
push    eax
mov     byte ptr [esi], 68h     ; 68
mov     byte ptr [esi+5], 0C3h  ; C3 (retn)
push    dword ptr [ebp-(PAGE_READWRITE)]  ; 恢复旧保护（原文截图写法，旧值存于 var_4）
push    6                       ; dwSize
push    esi
call    edi                     ; VirtualProtect 恢复
```

原文图 16（改写后的函数）：

```asm
ntdll_DbgBreakPoint proc near
push    offset kernel32_ExitProcess
retn
nop
nop
```

## 变体与关联

- 同变种其它反调试/对抗：检测卡 [[defense-detection-khalesi-infostealer-kpot-detection-ioc]]（含 KiUserExceptionDispatcher 探针、VBox 驱动检查、分析工具模块循环、+1 字节反反编译）。
- 其它滥用 `KiUserExceptionDispatcher` 的样本：[[code-analysis-reverse-anti-debug-veh-dr-check-ki-user-exception-dispatcher-hook]]、[[code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread]]、[[code-analysis-reverse-anti-debug-seh-dispatch-executehandler2-call-ecx-breakpoint]]。
- 指令错位/重叠式反反编译：[[code-analysis-reverse-obfuscation-x86-64-instruction-overlap-dual-stream]]、[[code-analysis-reverse-obfuscation-call5-pop-add-jmp-rax-eb-prefix-misaligned-jmp]]。
- 变体：把 `ExitProcess` 换成 `TerminateProcess`/`NtTerminateProcess` 或循环 `jmp $`；也有样本改 `DbgUiRemoteBreakin` 本身为直接返回（让调试器附加失败）。

## 检测与防御

- 检测：EDR 监控对 `ntdll` 代码页的 `VirtualProtect`（RWX）与紧随的写入；内存扫描特征——`ntdll!DbgBreakPoint` 首字节为 `68`（`push imm32`）且 next 为 `C3`，或出现 `push <ExitProcess>` 模式；对调试器附加后立刻退出的样本，dump/比对 ntdll 映像。
- 绕过/分析：先附加再让样本运行到补丁前，或内核调试/硬件断点；也可由调试脚本在 `DbgBreakPoint` 处恢复原字节。
- 防御：对可疑进程启用内核态 EDR 遥测，监控 RWX 改 ntdll；结合行为（schtasks 每分钟启动、ProgramData 复制、CAB 生成）综合判定。
