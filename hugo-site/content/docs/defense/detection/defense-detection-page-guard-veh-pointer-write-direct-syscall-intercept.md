---
id: defense-detection-page-guard-veh-pointer-write-direct-syscall-intercept
title: PAGE_GUARD + VEH 拦截绕过写 API 的指针直写：给新分配的可执行页挂 GUARD，memcpy 写入触发异常后 VEH 判特征清零并降为 PAGE_NOACCESS
type: scenario
domain: defense
path: defense/detection
technique: page-guard-veh-pointer-write-direct-syscall-intercept
tags:
- defense
- detection
- windows
- page-guard
- veh
- direct-syscall
- memory-write
- edr
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:19:16+08:00'
  notes: 已对照原文核对：机制、触发条件、步骤与实测输出一致；无 CVE；affected_versions 留空（文中系统/构建号仅为测试与分析对象版本）。
url: /docs/defense/detection/defense-detection-page-guard-veh-pointer-write-direct-syscall-intercept/
draft: false
kb_aliases:
- PAGE_GUARD 拦截指针直写
- VEH 拦截 memcpy 写 shellcode
- 直接系统调用三阶段检测
- 绕过写 API 的写入检测
- PAGE_GUARD 主动防御
- 无 API 写入触发 guard 异常
---

## 一句话结论

对进程内新分配的可执行内存提前挂上 `PAGE_GUARD`，并注册 VEH 捕获 `STATUS_GUARD_PAGE_VIOLATION (0x80000001)`：guard 页在第一次访问时必然触发异常（内核随后自动清除该页 GUARD 位），因此无论写入走 `WriteProcessMemory`/`NtWriteVirtualMemory` 等写 API，还是绕过写 API 用 `memcpy` 直接写指针，都能在写入发生时被截获。实测 `memcpy` 直写触发异常时指令地址落在 `vcruntime140d.dll!memcpy`，证明 guard 页确实卡在底层内存写入路径上；VEH 匹配到直接系统调用 stub 特征后 `SecureZeroMemory` 擦除载荷并把页保护降为 `PAGE_NOACCESS`。

## 原理

- **三阶段 Direct Syscall 检测背景**：阶段 1 用 `VirtualQuery` 遍历 `MEM_COMMIT && MEM_PRIVATE && 可执行` 页，先匹配 `4C 8B D1 B8 <SSN:4>`，再在其后 24 字节窗口内匹配 `0F 05`（`syscall`）或 `CD 2E`（`int 2Eh`）；阶段 2 在受控测试页挂 `PAGE_GUARD` 验证 VEH 能收到异常并联动 `StackWalk64` 回溯；阶段 3 对 `VirtualAlloc`、`VirtualAllocEx`、`WriteProcessMemory`、`NtAllocateVirtualMemory`、`NtWriteVirtualMemory` 装自监控 hook，记录新分配的可执行区间（基址+大小+保护）。
- **PAGE_GUARD 语义**：任何对 guard 页的读、写或取指访问都会在访问发生前触发 `STATUS_GUARD_PAGE_VIOLATION (0x80000001)`（`EXCEPTION_GUARD_PAGE`）；系统把该页 GUARD 位清掉并把控制权交给 VEH。因此它不依赖“写 API 调用”，能捕获 `memcpy`/`rep movsb`/循环赋值等绕过 API 的指针直写。
- **拦截逻辑**：VEH 从 `ExceptionRecord->ExceptionInformation` 取访问类型与触发地址，对照阶段 3 登记的可执行区间；若是写入且（可读时）载荷匹配直接系统调用 stub 特征，则 `SecureZeroMemory` 抹除已写入字节，并把该页 `VirtualProtect` 为 `PAGE_NOACCESS`。走写 API 的路径在 hook 中判断目标区间与载荷特征，命中直接返回 `FALSE + ERROR_ACCESS_DENIED`（`WriteProcessMemory`）或 `STATUS_ACCESS_DENIED (0xC0000022)`（`NtWriteVirtualMemory`）。
- **实测输出**：阶段 1 在 `0x0000018C9B170040` 扫到 `MEM_PRIVATE / PAGE_EXECUTE_READ (0x20)` 特征页（`SSN=0x26`）；阶段 2 在 `0x0000018C9C75000` 捕获 `PAGE_GUARD` 访问异常并回溯 10 帧；阶段 3 `WriteProcessMemory`、`NtWriteVirtualMemory`、`VirtualAlloc` 后 `memcpy` 指针直写三条路径全部命中阻断（直写时触发指令地址 `0x00007FF831BB0A3C` 落在 `vcruntime140d.dll` 的 `memcpy`）。
- **为什么有效**：API 级 hook 只能看到走 API 的写入，攻击者拿到已分配的可执行页后直接用 `memcpy`/赋值写入即可绕过；页保护是内核/MMU 粒度，不依赖 API 调用；guard 异常在写入完成前触发，VEH 有机会清零并降权。
- **边界与代价**：`PAGE_GUARD` 是一次性警报，触发后内核自动清除，需要重新挂；本进程自己执行该页也会触发取指 guard 异常，因此不能无差别对“马上要执行”的页长期挂 GUARD，需区分访问类型或写入后再挂；VEH 只能处理本进程用户态异常，内核写/驱动 DMA/共享映射写入不触发；多线程时序与性能开销需评估。

## 触发条件

- 目标为 Windows 进程，可调用 `VirtualAlloc`/`NtAllocateVirtualMemory` 分配可执行内存，并可用 `VirtualProtect` 设置 `PAGE_GUARD`（未启用 ACG 等阻止改页保护的缓解）。
- 检测方已通过 hook 分配/写 API 取得新可执行内存的区间，并在直写发生前完成 `VirtualProtect(..., protect | PAGE_GUARD)`。
- 攻击者用直接系统调用/手写 stub（`4C 8B D1 B8 .. 0F 05`/`CD 2E`）或绕过写 API 的指针直写把 shellcode 写入已分配可执行页。
- VEH 在写入前注册，异常码为 `0x80000001`。

## 利用步骤

1. 进程启动早期调用 `AddVectoredExceptionHandler(1, Handler)` 注册 VEH，处理 `EXCEPTION_GUARD_PAGE`（`0x80000001`）。
2. Hook `VirtualAlloc`、`VirtualAllocEx`、`WriteProcessMemory`、`NtAllocateVirtualMemory`、`NtWriteVirtualMemory`，记录新分配的可执行区间（基址、大小、`Protect`）到全局表。
3. 对登记的新可执行页 `VirtualProtect(base, size, protect | PAGE_GUARD, &old)`。
4. VEH 收到 `0x80000001` 时从 `ExceptionRecord->ExceptionInformation[1]` 取触发地址；不在登记区间直接 `EXCEPTION_CONTINUE_SEARCH`；命中则按访问类型与（可读时）载荷特征判断：匹配直接系统调用 stub 就 `SecureZeroMemory` 并把该页降为 `PAGE_NOACCESS`。
5. 走写 API 的路径在 hook 内命中目标区间+特征时直接返回 `FALSE + ERROR_ACCESS_DENIED` 或 `STATUS_ACCESS_DENIED (0xC0000022)`。
6. 用阶段 1 的周期扫描（私有可执行页 + stub 字节模式）兜底未被分配 API hook 捕获的页。

## PoC

示意代码（原文未给出完整源码，以下仅为按描述重构的最小骨架，未执行）：

```c
#include <windows.h>

static LONG CALLBACK GuardHandler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;      // 0x80000001
    ULONG_PTR where = (ULONG_PTR)ep->ExceptionRecord->ExceptionInformation[1];
    if (!in_tracked_exec_range(where))
        return EXCEPTION_CONTINUE_SEARCH;
    if (is_write_access(ep) && looks_like_direct_syscall_stub((const BYTE *)where)) {
        SecureZeroMemory((PVOID)where, tracked_len(where));
        DWORD old;
        VirtualProtect((PVOID)(where & ~(ULONG_PTR)0xFFF), 0x1000,
                       PAGE_NOACCESS, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// 分配 hook 记录到 tracked 表后：
DWORD old;
VirtualProtect(execBase, execSize, execProtect | PAGE_GUARD, &old);
```

## 变体与关联

- 变体：只对 `MEM_PRIVATE` 可执行页挂 GUARD，避免保护 DLL 代码页导致自身频繁异常；或按“写入后重挂 GUARD”而非长期挂。
- 变体：与单步（TF）重装结合，让 GUARD 持久生效；或只记录写入地址后由后台线程擦除（避免 VEH 内做重操作）。
- 关联：[[pentest-c2-page-guard-rwx-allocation-memory-scanner-evasion]]（攻方反向：给 Beacon 的 RWX 页挂 GUARD 防内存扫描）、[[pentest-c2-page-guard-tf-single-step-persistent-function-hook]]（GUARD + TF 重装持久 hook）、[[defense-detection-edr-fake-dll-guard-page-veh]]（EDR 用假 DLL 的 GUARD 页做检测）、[[defense-detection-callstack-direct-syscall-callsite-bytes]]（基于调用栈/字节的直调检测）、[[pentest-c2-page-guard-tf-single-step-persistent-function-hook]]（GUARD 持久化复用）。
- 边界：内核态写入、驱动 DMA、已有可执行页的复用写入不会触发本路径；VEH 自身需防递归（处理期间再次访问 guard 页）与并发。

## 检测与防御

- 本卡即防御手法：VEH + GUARD 页监控高风险进程的新可执行页写入，与分配 API hook、周期扫描组合。
- 对 `STATUS_GUARD_PAGE_VIOLATION` 高频出现、进程长时间维护 GUARD 页且 VEH 在拷写后降权，可作为防御方行为指纹；但正常软件也可能使用 GUARD 页，需结合载荷特征。
- 性能：只保护新分配的 `MEM_PRIVATE` 可执行页；处理完及时清理登记表；避免在 VEH 内调用复杂 API。
- 绕过与对抗：攻击者可用内核写/驱动、复用已存在可执行页、在保护建立前写入，或让载荷不匹配直调 stub 特征（例如先写加密数据再原地解密）；因此不能只靠单一特征，需结合调用栈、线程起始地址与行为链。
