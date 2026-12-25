---
id: binary-pwn-kernel-pool-overflow-typeindex-1-bad0b0b0-fake-object-type-lpe
title: Windows 7/8 内核池溢出覆写 OBJECT_HEADER.TypeIndex=1：ObTypeIndexTable[1] 伪条目 0xBAD0B0B0 零扩展为用户态地址，映射该页伪造 OBJECT_TYPE 劫持 CloseProcedure 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: pool-overflow-typeindex-1-bad0b0b0-fake-object-type-closeprocedure
tags:
- pwn
- kernel
- windows
- pool-overflow
- object-header
- object-type
- type-index
- obtypeindextable
- fake-object-type
- close-procedure
- pool-collision
- lpe
- privilege-escalation
- shellcode
cve: []
severity: high
confidence: medium
affected_versions: Windows 7, Windows 8
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1405
  verified_at: '2026-12-20T04:47:30+08:00'
  notes: 已对照原文全文与12张图核对：OBJECT_HEADER.TypeIndex +0x018、ObTypeIndexTable[0]/[1] 伪条目 0xbad0b0b0 零扩展、5步利用流程与 TypeInfo 偏移均与原文一致；已将原文未提及的『Win7/8 默认不启用 SMEP』推断修正为 Win7 无 SMEP、Win8 在支持 SMEP 的 CPU 上默认开启需先绕过；原文未附利用代码（无 PoC），未复现；dedup 仅命中本卡自身，与 HEVD 零页 TypeIndex=0 卡不同链。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-pool-overflow-typeindex-1-bad0b0b0-fake-object-type-lpe/
draft: false
kb_aliases:
- TypeIndex=1 伪条目利用
- ObTypeIndexTable[1] 0xBAD0B0B0
- 0xbad0b0b0 页伪造 OBJECT_TYPE
- 内核池溢出 TypeIndex 覆盖
- ObTypeIndexTable 伪条目提权
- pool overflow TypeIndex overwrite
- fake OBJECT_TYPE CloseProcedure
- 内核池碰撞 TypeIndex
---

## 一句话结论

Windows 7/8 上，驱动把用户可控数据不经长度校验拷入池分配造成的池溢出，可以覆盖相邻对象的 `OBJECT_HEADER` 并把 1 字节 `TypeIndex` 改为 1；对象管理器查 `nt!ObTypeIndexTable[1]` 得到的是伪条目常量 `0xbad0b0b0`，该 32 位值在 x64 上零扩展为用户态地址 `0x00000000bad0b0b0`，攻击者事先用 `VirtualAlloc`/`ZwAllocateVirtualMemory` 把该地址所在页映射出来并在 `0xbad0b0b0` 处伪造一个 `OBJECT_TYPE`（其 `TypeInfo` 方法表里的 `CloseProcedure` 等函数指针指向提权代码），随后对溢出对象做一次句柄关闭之类的操作即可让内核从伪对象类型取函数指针并以 Ring0 执行，完成本地提权。

## 原理

- **可利用面：池溢出 + 相邻对象头**。内核驱动把用户输入拷入内存池分配时不校验长度（pool overflow），攻击者可写入超出分配的长度，覆盖紧邻的下一个池块。Windows 对象管理器分配的每个对象在池头（`POOL_HEADER`，其后还可能有 Optional Headers）之后都有 `OBJECT_HEADER`，对象本体（Body）在其后；`OBJECT_HEADER` 内 +0x018 处是 1 字节的 `TypeIndex`（x64 `dt nt!_OBJECT_HEADER`：+0x000 PointerCount、+0x008 HandleCount/NextToFree、+0x010 Lock、+0x018 TypeIndex UChar、+0x019 TraceFlags、+0x01a InfoMask、+0x01b Flags、+0x020 ObjectCreateInfo/QuotaBlockCharged、+0x028 SecurityDescriptor、+0x030 Body）。
- **TypeIndex 决定对象类型方法表**：`nt!ObTypeIndexTable` 是 `OBJECT_TYPE` 结构数组，每种 Windows 对象类型（进程、事件、桌面等）一个条目；`OBJECT_TYPE` 向 Windows 提供对该对象做各种操作所需的信息，例如对象被打开、关闭、删除时应该调用哪些方法。x64 Win7 的 `dt nt!_OBJECT_TYPE TypeInfo.*` 显示 `TypeInfo` 在 `_OBJECT_TYPE+0x040`，其下 `DumpProcedure` +0x030、`OpenProcedure` +0x038、`CloseProcedure` +0x040、`DeleteProcedure` +0x048（均为函数指针）。
- **伪条目 0 与 1**：`nt!ObTypeIndexTable` 前两项并不指向真实 `OBJECT_TYPE`：`[0] = 0x0000000000000000`、`[1] = 0x00000000bad0b0b0`（`dps nt!ObTypeIndexTable` 前两行即可见）。在 x64 上这两个 32 位值被零扩展为普通用户态地址：`0x0000000000000000` 与 `0x00000000bad0b0b0`。x64 用户态地址空间远大于 4 GB，`0xbad0b0b0` 是合法可映射的用户地址；于是只要把 `TypeIndex` 改成 1，`ObTypeIndexTable[1]` 就“成为”一个指向用户页的 `OBJECT_TYPE*`，其内容完全由攻击者布置。
- **为什么改写 TypeIndex 能劫持控制流**：对象打开/关闭等操作走对象管理器，按 `OBJECT_HEADER.TypeIndex` 查 `ObTypeIndexTable` 取 `OBJECT_TYPE`，再调用其 `TypeInfo` 中对应的过程函数。若 `TypeIndex=1`，取到的是 `0xbad0b0b0` 处的伪造 `OBJECT_TYPE`，其中 `CloseProcedure` 等指针是攻击者写的用户态 shellcode 地址；内核以 Ring0 权限调用该指针（前提是目标未启用 SMEP：Win7 无 SMEP，Win8 在支持 SMEP 的 CPU 上默认开启、需先关闭或绕过），从而在“内核级权限”下运行攻击代码——例如窃取 System Token 完成 LPE。
- **为什么需要先做池碰撞/挖洞**：溢出只能覆盖紧邻的池块。先用内核碰撞（kernel pool collision）技术按已知类型和大小大量分配对象，预测池中分配的内容与布局；再释放一部分对象在池里挖出“空洞”，使漏洞分配正好落入空洞、其后紧邻攻击者知道类型的目标对象，溢出才稳定可控。
- **适用范围（文章明确给出）**：技术仅适用于 Windows 7 和 Windows 8。从 Windows 8.1 起 `nt!ObTypeIndexTable[1]` 不再指向 `0xbad0b0b0`，而是 `nt!MmBadPointer` 的值，解引用会冲突（失败）；Windows 10 的 `OBJECT_HEADER` 中 TypeIndex 值用安全 cookie 编码，未破解编码前该技术无效。
- **Win7 x86 的替代入口**：x86 用户态空间通常只有 2 GB，`0xbad0b0b0` 位于内核区间、无法从用户态映射；但文章提到 Windows 7 x86 也可以改为分配空页面（对应伪条目 `[0] = NULL`），新版本 Windows 上则无效。因此本手法在 x64 上对应 `TypeIndex=1`/`0xbad0b0b0`，x86 Win7 上常见对应 `TypeIndex=0`/零页。

## 触发条件

- 存在可从低权限用户触发的内核池溢出：驱动把用户可控长度数据拷入池分配（`ExAllocatePool*`）前不校验大小，溢出能覆盖相邻池块（ntoskrnl 或第三方驱动均可，典型场景是分配缓冲区小于拷贝长度）。
- 目标系统为 Windows 7 或 Windows 8（Win8.1+ / Win10 已消除该入口：`MmBadPointer`、TypeIndex 安全 cookie 编码）。
- 64 位系统：本手法的 `0xbad0b0b0` 入口依赖 x64 用户态空间覆盖该地址并可映射该页（Win7 x86 走零页入口，见变体）。
- 攻击进程能把 `0xbad00000` 起的 64 KB 区域（含 `0xbad0b0b0`）以固定用户态地址映射出来（低 64 KB 以下限制不涉及此地址）。
- 内核未阻止从用户页取函数指针/执行用户页代码（SMEP、HVCI/内核 CFG 未启用；Win7 无 SMEP，Win8 在支持 SMEP 的 CPU 上默认开启、需先关闭或绕过）。
- 可按已知对象类型/大小做池喷射与挖洞（池碰撞）来布置相邻目标对象（如句柄可被关闭的对象），且该对象存在一条会被触发的操作路径能在 `TypeInfo` 中取到过程函数（示例为 `CloseProcedure`）。

## 利用步骤

1. 映射 `0xbad0b0b0` 所在页并伪造 `OBJECT_TYPE`：按 64 KB 分配粒度向下对齐得到 `0xbad00000`，用 `VirtualAlloc`/`ZwAllocateVirtualMemory` 在固定地址占位后写入；在偏移 `0xb0b0`（即地址 `0xbad0b0b0`）构造 `_OBJECT_TYPE`，按目标版本把 `TypeInfo.CloseProcedure`（以及需要时的 `OpenProcedure`/`DeleteProcedure`/`DumpProcedure`）填成提权 shellcode 地址。
2. 池碰撞（spray）：按已知类型与大小大量分配池对象，铺满/预测非分页池布局，使目标对象与待溢出的漏洞分配处于可控的相对位置。
3. 挖洞：成组释放一部分对象，在池里留下空洞；理想情况下漏洞分配会复用这些空洞，其后紧邻一个仍然存活、类型已知的目标对象。
4. 触发漏洞：向驱动提交触发请求（通常经 `DeviceIoControl` 等），溢出写覆盖下一个对象的 `OBJECT_HEADER`，把其中 `TypeIndex` 改成 1（同时按该漏洞/目标对象需要保留或伪造 `POOL_HEADER` 等结构，避免后续释放时崩溃）。
5. 触发被改写对象：对它执行一个会走对象管理器方法表的操作（示例是关闭句柄 `CloseHandle`）。系统查 `ObTypeIndexTable[1]` 得到 `0xbad0b0b0`，从伪造的 `OBJECT_TYPE` 取到 `CloseProcedure` 并调用 → 用户态 shellcode 在 Ring0 运行 → 提权代码（如 token 窃取）→ 本地提权完成。

## PoC

无 PoC（该文未附利用代码，仅给出上述 5 步流程并演示既有 exploit 被缓解；以下为按流程整理的最小骨架，未在真实环境验证）。

```c
// 1) 映射 0xbad0b0b0 所在 64KB 区域，在 0xbad0b0b0 处伪造 OBJECT_TYPE
PVOID base = (PVOID)0xbad00000;
SIZE_T size = 0x10000;
VirtualAlloc(base, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
// fake_object_type = (POBJECT_TYPE)0xbad0b0b0;
// fake_object_type->TypeInfo.CloseProcedure = (PVOID)ShellCode;  // 偏移见原理

// 2) 池喷射：分配大量已知类型/大小的对象
// 3) 挖洞：成组释放其中一部分，为漏洞分配制造空洞

// 4) 触发驱动池溢出，覆盖相邻对象 OBJECT_HEADER，令 TypeIndex = 1
//    （按目标对象补全 POOL_HEADER 等字段，偏移依漏洞而定）
// 5) 对被覆盖对象执行操作（示例: CloseHandle(target)）→ CloseProcedure → ShellCode
```

说明：原文未给出具体漏洞驱动、对象类型、偏移与 shellcode；`0xbad0b0b0` 处 fake `OBJECT_TYPE` 的字段偏移与 `TypeInfo` 方法调用路径须按目标 Windows 7/8 构建确认（x64 示例：`TypeInfo` 位于 `_OBJECT_TYPE+0x40`，`CloseProcedure` 位于 `TypeInfo+0x040`）。

## 变体与关联

- **伪条目 0（零页）变体**：把 `TypeIndex` 改为 0 → `ObTypeIndexTable[0] = NULL`，在零页（Win7 x86 可用 `NtAllocateVirtualMemory` 映射，x64 禁止映射零页）伪造 `OBJECT_TYPE`，同样借 `CloseProcedure` 执行 shellcode。已有专门卡片：[[binary-pwn-kernel-hevd-pool-overflow-event-typeindex-nullpage-closeprocedure-lpe]]（HEVD 驱动 + Win7 x86 的具体推导与偏移）。
- **方法表选择**：除 `CloseProcedure` 外，亦可借 `OpenProcedure`、`DeleteProcedure`、`DumpProcedure` 等在对应操作时被调用的函数指针入口；也可利用 `OBJECT_TYPE` 中其它会被读到的字段。
- **对象与触发操作**：目标是任何位于溢出方向相邻池块、`OBJECT_HEADER` 可被覆盖且之后能被攻击者触发某个对象管理操作的 Windows 对象；池碰撞/挖洞手法可换成其他同尺寸对象喷射手段（见 [[binary-pwn-kernel-nonpaged-pool-spray-ntallocatereserveobject-holes]]、[[binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging]]）。
- **防守侧**：针对本手法的缓解是每进程预占并 VAD 加固 `0xbad0b0b0` 页，见 [[defense-hardening-windows-bad0b0b0-page-vad-protect-typeindex-mitigation]]；面向池溢出的通用缓解见 [[defense-hardening-windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift]]、[[defense-hardening-windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation]]。
- **同类真实漏洞**：非分页池溢出经对象覆盖做提权的真实 CVE 链参考 [[binary-pwn-kernel-cve-2021-31956-ntfs-ea-underflow-wnf-token-steal]]、[[binary-pwn-kernel-windows-cng-pool-overflow-pipe-data-queue-token-steal]]。
- **边界**：Windows 8.1+ `ObTypeIndexTable[1]` 改为 `nt!MmBadPointer`（解引用冲突）；Windows 10 对 `OBJECT_HEADER.TypeIndex` 做安全 cookie 编码；启用 SMEP/HVCI/内核 CFG 后用户页函数指针不可直接执行，需改为内核态伪造 `OBJECT_TYPE`。

## 检测与防御

- **检测**：监控进程在 `0xbad00000–0xbad0ffff`（尤其 `0xbad0b0b0`）出现固定地址用户态分配；`OBJECT_HEADER.TypeIndex` 出现异常值（如 1）或按 TypeIndex 查得的 `OBJECT_TYPE` 落在用户态地址区（`ObTypeIndexTable[i]` 低于用户态地址上限）；池溢出后常见 `BAD_POOL_HEADER`(0x19)/`BAD_POOL_CALLER`(0xC2) 或相邻池头被破坏的蓝屏转储；大量同尺寸对象分配后成组释放的池喷射特征。
- **防御**：修复驱动池溢出根因（拷贝前校验长度、`ProbeForWrite` + 安全函数）；升级到 Windows 8.1+ / Windows 10（`MmBadPointer`、TypeIndex cookie 编码）；启用 SMEP/SMAP、HVCI 与内核 CFG 限制用户页代码执行；用每进程预占并 VAD 加固 `0xbad0b0b0` 页的 SKREAM 式缓解（见关联防御卡）；类型隔离池与池配额提高池碰撞难度。
