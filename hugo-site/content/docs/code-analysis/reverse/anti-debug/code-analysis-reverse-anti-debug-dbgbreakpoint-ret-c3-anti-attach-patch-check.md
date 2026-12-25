---
id: code-analysis-reverse-anti-debug-dbgbreakpoint-ret-c3-anti-attach-patch-check
title: ntdll!DbgBreakPoint 首字节改 0xC3(ret) 反附加：调试器 Attach 时 DbgUiRemoteBreakin 调 DbgBreakPoint 直接返回、断不下来；检查首字节是否 0xC3 做反补丁检测
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: dbgbreakpoint-ret-c3-anti-attach-patch-check
tags:
- windows
- anti-debug
- dbgbreakpoint
- ntdll
- anti-attach
- ret
- patch
cve: []
severity: low
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-dbgbreakpoint-ret-c3-anti-attach-patch-check/
draft: false
kb_aliases:
- DbgBreakPoint 改 ret
- 0xC3 反附加
- AD_PatchDbgBreakPoint
- AD_DetectDbgBreakPointPatched
- DbgBreakPoint 补丁检测
- 反 Attach DbgBreakPoint
---

## 一句话结论

`ntdll!DbgBreakPoint` 原本是两条指令 `CC C3`（`int 3` + `ret`）；外部调试器点 Attach 时，内核会在目标进程强起远程线程 `DbgUiRemoteBreakin` 调 `ntdll!DbgBreakPoint` 把进程断下来。把首字节改写为 `0xC3`（`ret`）后，远程线程直接返回、调试器附加断不下来（反附加，`AD_PatchDbgBreakPoint`）；反过来检查首字节是不是 `0xC3` 就能做反补丁检测（`AD_DetectDbgBreakPointPatched`）。

## 原理

- **Attach 的调用链**：调试器 Attach → 内核在目标进程强起远程线程 `DbgUiRemoteBreakin` → 调 `ntdll!DbgBreakPoint`（`CC C3`）触发断点异常，把进程交给调试器。
- **首字节 0xC3 补丁**：`DbgBreakPoint` 第一字节 `0xCC` 改成 `0xC3`（`ret`）后，`DbgUiRemoteBreakin` 调到这里立即返回，不会产生断点异常，调试器 Attach 后进程照常运行、断不下来。
- **反补丁检测**：再读 `DbgBreakPoint` 首字节，若为 `0xC3`（而不是原来的 `0xCC`）即说明有人做过反附加补丁，`AD_DetectDbgBreakPointPatched` 据此判定。
- **与 ExitProcess 变体的区别**：同是改 `DbgBreakPoint`，另一种变体把前 6 字节改成 `push ExitProcess; ret` 让被调试进程自杀；本卡是单字节 `0xC3` 让 Attach 直接返回，效果是"附加失败/断不下来"。
- **边界**：补丁只影响本进程的 ntdll 映像，且只拦经由 `DbgBreakPoint` 的 Attach 路径；内核调试、硬件断点、在补丁执行前附加等不受影响。

## 触发条件

- 目标为 Windows PE，能在运行时写 `ntdll!DbgBreakPoint` 所在代码页（`VirtualProtect` 改 `PAGE_EXECUTE_READWRITE`）。
- 分析者用"Attach to process"方式附加（走 `DbgUiRemoteBreakin` → `DbgBreakPoint` 路径）。
- 样本启动后、附加前完成补丁；检测方可在附加前读 `DbgBreakPoint` 首字节确认是否被改。

## 利用步骤

1. 定位 `ntdll!DbgBreakPoint` 地址（模块枚举/导出解析）并读首字节确认为 `0xCC`。
2. `VirtualProtect` 改为可写，把首字节写成 `0xC3`，恢复页保护。
3. 分析者 Attach 时 `DbgUiRemoteBreakin` 调 `DbgBreakPoint` 直接返回，断点不生效。
4. 反补丁检测：读首字节，若 `== 0xC3` 即认为被补丁过（`AD_DetectDbgBreakPointPatched`）。
5. 绕过反附加：在补丁执行前附加，或改用硬件断点/内核调试；绕过反补丁检测：附加后先把首字节恢复 `0xCC` 再下断。

## PoC

```c
// 反附加：把 ntdll!DbgBreakPoint 首字节改为 0xC3 (ret)
BYTE *p = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "DbgBreakPoint");
DWORD old;
VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &old);
*p = 0xC3;
VirtualProtect(p, 1, old, &old);

// 反补丁检测：首字节是否为 0xC3
if (*p == 0xC3) { /* 被补丁过 */ }
```

## 变体与关联

- **ExitProcess 变体**：`push ExitProcess; ret` 写前 6 字节，调试器附加即让进程自杀，见 [[code-analysis-reverse-anti-debug-ntdll-dbgbreakpoint-patch-exitprocess-virtualprotect]]。
- **Attach 绕过**：先裸跑再附加，或在内核/硬件断点层调试（不经过 `DbgBreakPoint`）。
- **关联卡**：[[code-analysis-reverse-anti-debug-ntdll-dbgbreakpoint-patch-exitprocess-virtualprotect]]、[[code-analysis-reverse-anti-debug-attach-process-startup-bypass]]。

## 检测与防御

- **检测特征**：读 `ntdll!DbgBreakPoint` 首字节；正常为 `0xCC`，被改成 `0xC3` 即反附加补丁；内存取证比对 ntdll 原始映像可发现。
- **分析侧绕过**：在补丁前附加；把首字节恢复 `0xCC`；用硬件断点/内核调试。
- **对抗升级**：样本可同时检查首字节是否 `0xC3` 并叠加 CRC 校验；检测方需一并处理。
