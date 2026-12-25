---
id: code-analysis-reverse-anti-debug-seh-dispatch-executehandler2-call-ecx-breakpoint
title: SEH 检查定位：在 ntdll!ExecuteHandler2 的 call ecx 下断，拦截每次 SEH 处理程序调用
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: seh-dispatch-executehandler2-call-ecx-breakpoint
tags:
- windows
- anti-debug
- seh
- exception-handling
- breakpoint
- windbg
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1309
  verified_at: '2026-12-15T21:15:57+08:00'
  notes: 已对照原文全文（无图片）核对：SEH 调用栈（KiUserExceptionDispatcher → ExecuteHandler → ExecuteHandler2+0x26 → ExceptionRoutine）、u ntdll!ExecuteHandler2+24 L3 的 call ecx / mov esp,fs:[0] 指令、bp 775100af 定位方法均与原文一致；卡片如实注明原文只给定位技巧未给完整绕过，并提示地址随系统版本用符号+偏移。原文无受影响版本表述，未设 affected_versions；无 sources 字段，路径合法。dedup 仅自身 duplicate，次候选 ollydbg-seh-chain-handler-locate 等为 related（OllyDbg SEH 链窗口定位）非同链；dup-scan.json 不涉及本篇。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-seh-dispatch-executehandler2-call-ecx-breakpoint/
draft: false
kb_aliases:
- ExecuteHandler2 断点
- SEH 处理程序拦截
- SEH 检查绕过
- call ecx 断点
- ntdll ExecuteHandler2 call ecx
- 拦截 SEH 处理函数
---

## 一句话结论

Windows 用户态 SEH 处理程序由 `ntdll!ExecuteHandler2` 内部的 `call ecx` 统一调用（调用栈为 `ntdll!KiUserExceptionDispatcher → ntdll!ExecuteHandler → ntdll!ExecuteHandler2 → ExceptionRoutine`）；在 `ntdll!ExecuteHandler2+0x24` 的 `call ecx` 处下断点即可拦截样本每一次 SEH 处理程序调用，逐个分析其 SEH 反调试检查逻辑。

## 原理

- **SEH 分发调用栈**（原文 windbg `kn`）：
  ```
  00 AntiDebug!ExceptionRoutine
  01 ntdll!ExecuteHandler2+0x26
  02 ntdll!ExecuteHandler+0x24
  03 ntdll!KiUserExceptionDispatcher+0xf
  04 AntiDebug!main+0xb5
  ```
  `ntdll!ExecuteHandler2` 是调用任何 SEH 处理程序的起点。
- **切入点指令**：`u ntdll!ExecuteHandler2+24 L3`
  ```
  ntdll!ExecuteHandler2+0x24:
  775100af ffd1            call    ecx
  775100b1 648b2500000000  mov     esp,dword ptr fs:[0]
  775100b8 648f0500000000  pop     dword ptr fs:[0]
  ```
  `call ecx` 中的 ecx 就是 SEH 处理程序入口（之后恢复 `fs:[0]` 链）。执行 `bp 775100af`（实际应按本机 `bp ntdll!ExecuteHandler2+0x24`）后，凡样本走 SEH 分发都会命中。
- **为什么有用**：SEH 类反调试往往在异常处理程序里比较异常码/上下文并改写 EIP 或判定调试器；很多样本通过异常驱动控制流，普通断点不易知道处理程序何时被调用。在分发入口下断可一次性捕获所有 SEH 处理程序调用，查看 ecx 指向的处理函数并分析/跳过。
- **限制（原文提示）**：一次异常可能多次调用 SEH 处理程序，命中多次时逐个分析较繁琐（“如果涉及到对 SEH 处理函数的多次调用，则很难进行下一步反调试工作了”）。

## 触发条件

- 目标为 Windows 样本，用 SEH 异常（自定义异常、访问违例等）做反调试或控制流。
- 分析者使用 WinDbg 用户态调试，能访问 ntdll 符号。

## 利用步骤

1. 异常发生后 `kn` 查看调用栈，确认 SEH 处理程序来自 `ntdll!ExecuteHandler2`。
2. `u ntdll!ExecuteHandler2+24 L3` 确认 `call ecx` 指令（地址随系统版本不同，用符号+偏移定位）。
3. `bp ntdll!ExecuteHandler2+0x24` 下断。
4. 继续运行，命中后查看 `ecx` 值（即 SEH 处理程序地址）与对应处理代码，分析其异常码比较/上下文修改逻辑，必要时修改上下文或跳过处理函数。

## PoC

```text
0:000> kn                          ; 调用栈见 ntdll!ExecuteHandler2+0x26 → ExceptionRoutine
0:000> u ntdll!ExecuteHandler2+24 L3
ntdll!ExecuteHandler2+0x24:
775100af ffd1            call    ecx
...
0:000> bp ntdll!ExecuteHandler2+0x24   ; 每次 SEH 处理程序调用都会断下，ecx = 处理程序地址
```

（原文给出的具体地址 775100af 为作者环境地址，换机器需以符号偏移 `+0x24` 为准；原文未给完整绕过，只给定位技巧。）

## 变体与关联

- 同类拦截点：`ntdll!KiUserExceptionDispatcher`（所有异常进入用户态分发处）、`ntdll!RtlDispatchException`、`ntdll!RtlpCallVectoredHandlers`（VEH 调用入口，见 VEH 相关卡）。
- 相关反调试机制：SEH 处理程序检查 `ContextRecord`/异常码（如 `DBG_PRINTEXCEPTION_*`、VEH + 硬件断点检查）——都可通过拦截处理程序调用来定位。

## 检测与防御

- 样本侧：对 ntdll 代码段做完整性校验/查 `0xCC` 可发现软件断点；分析侧可改用硬件断点或内核调试避开检测。
- 分析侧：在 ExecuteHandler2 入口下断属于典型的“入口拦截”，也可配合 `g`/条件断点仅关注特定处理程序地址。
