---
id: code-analysis-reverse-anti-debug-memory-breakpoint-executable-page-snapshot-page-guard
title: 内存断点检测：GetModuleInformation 取主模块基址/大小，初始化时快照所有可执行页基址，后续静态扫主模块 PAGE_GUARD/PAGE_NOACCESS 并对比快照看可执行页权限是否被剥夺
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: memory-breakpoint-executable-page-snapshot-page-guard
tags:
- windows
- anti-debug
- memory-breakpoint
- page-guard
- page-noaccess
- virtualquery
- memory-protection
cve: []
severity: low
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-memory-breakpoint-executable-page-snapshot-page-guard/
draft: false
kb_aliases:
- 内存断点检测
- PAGE_GUARD 反调试
- PAGE_NOACCESS 反调试
- AD_InitMemoryBreakpointSnapshot
- 可执行页快照对比
- 内存页权限快照
---

## 一句话结论

程序初始化时用 `GetModuleInformation` 拿主模块基址和映像大小，遍历主模块内所有带可执行权限的内存页并把页基址存成快照（`AD_InitMemoryBreakpointSnapshot`）；后续检测一方面静态扫主模块有没有 `PAGE_GUARD` 或 `PAGE_NOACCESS`（调试器内存断点的典型页属性），另一方面拿初始快照动态比对，看原本可执行的页权限有没有被人剥夺。

## 原理

- **调试器内存断点怎么实现**：调试器（如 x64dbg/OD）给代码页下内存断点，会把该页保护改成 `PAGE_GUARD`（访问即触发 `STATUS_GUARD_PAGE_VIOLATION`）或 `PAGE_NOACCESS`，或改成 `PAGE_EXECUTE_READ` 后配合 `PAGE_GUARD`；这会改变 `VirtualQuery` 看到的页保护。
- **初始化快照**：程序刚初始化时 `GetModuleInformation(GetCurrentProcess(), GetModuleHandle(NULL), &mi, sizeof(mi))` 得主模块 `lpBaseOfImage` 与 `SizeOfImage`；按页遍历 `VirtualQuery`，把所有 `Protect` 带可执行位（`PAGE_EXECUTE*`）的页基址记录下来（`AD_InitMemoryBreakpointSnapshot`）。
- **静态扫描**：遍历主模块地址区间，检查 `VirtualQuery` 返回的 `Protect` 是否出现 `PAGE_GUARD` 或 `PAGE_NOACCESS`。
- **动态比对**：拿初始快照逐项重新查询，如果原本可执行的页现在不再可执行/被加 guard/被改保护，说明权限被剥夺（内存断点或调试器改写）。
- **为什么有效**：内存断点必须改页保护；快照对比还能发现"初始正常、后来被改"的页；与硬件断点检测（查 Dr0–Dr3）互补。
- **局限**：只覆盖主模块可执行页；对延迟设置、恢复后再检测、或只用硬件断点的调试器无效。

## 触发条件

- 目标为 Windows PE，启动时初始化可执行页快照并在主逻辑中做静态/动态页保护检查。
- 分析者用内存断点（`PAGE_GUARD`/`PAGE_NOACCESS`）调试，或修改了可执行页保护。
- 样本未对快照/比较结果做整体 patch 防护，或可被绕过。

## 利用步骤

1. 在样本中搜 `GetModuleInformation`、`VirtualQuery`/`VirtualQueryEx`、`PAGE_GUARD`/`PAGE_NOACCESS` 常量及快照数组。
2. 在初始化快照与后续比较处下断，确认检查的地址范围与页属性。
3. 分析时绕过：改用硬件断点（不改页保护）；在比较前恢复页保护；或 patch 比较/返回值。
4. 若快照里含原始页保护值，改快照数组使比对恒等。

## PoC

原文未给出完整代码，以下为按原文描述的示意（未执行）：

```c
MODULEINFO mi;
GetModuleInformation(GetCurrentProcess(), GetModuleHandle(NULL), &mi, sizeof(mi));
// 初始化：遍历 [lpBaseOfImage, lpBaseOfImage + SizeOfImage)，VirtualQuery 收集可执行页基址
// 后续：对每个快照页重新 VirtualQuery，若 Protect 含 PAGE_GUARD/PAGE_NOACCESS 或不再可执行 -> 判调试
```

## 变体与关联

- **硬件断点检测**：`GetThreadContext(CONTEXT_DEBUG_REGISTERS)` 查 Dr0–Dr3，见 [[code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread]]。
- **软件断点检测**：`0xCC`/`CD 03`/`E9`/`FF 25` 入口字节扫描，见 [[code-analysis-reverse-anti-debug-entry-byte-scan-0xcc-cd03-e9-ff25-incremental-link]]。
- **PAGE_GUARD 异常变体**：`VirtualAlloc` 一页加 `PAGE_GUARD` 后主动读触发 `STATUS_GUARD_PAGE_VIOLATION`，看 VEH 是否收到，属 VEH 异常反调试家族（见 [[code-analysis-reverse-anti-debug-veh-custom-exception-debugger-detection-hijack]]）。
- **关联卡**：[[code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread]]、[[code-analysis-reverse-anti-debug-entry-byte-scan-0xcc-cd03-e9-ff25-incremental-link]]。

## 检测与防御

- **检测特征**：`GetModuleInformation` + `VirtualQuery` 遍历主模块 + 快照数组；检查 `PAGE_GUARD`/`PAGE_NOACCESS`；对比可执行页权限变化。
- **分析侧绕过**：用硬件断点代替内存断点；在检测前恢复页保护；patch 快照/比较分支。
- **误报注意**：正常程序的 `VirtualQuery` 可能看到 `PAGE_GUARD`（如栈增长页），只在主模块可执行页范围内检查可减少误报。
- **对抗升级**：样本可同时检测硬件断点、软件断点、内存断点，并交叉校验快照完整性。
