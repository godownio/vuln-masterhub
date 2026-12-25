---
id: defense-hardening-windows-bad0b0b0-page-vad-protect-typeindex-mitigation
title: 内核提权缓解：每进程预占 0xbad0b0b0 用户区域并把 VAD 从 MMVAD_SHORT 换成加固的 MMVAD_LONG（NoChange/OneSecured/CommitCharge=MM_MAX_COMMIT），阻止 TypeIndex=1 伪条目伪造 OBJECT_TYPE 提权
type: scenario
domain: defense
path: defense/hardening
technique: windows-kernel-bad0b0b0-user-page-vad-protect-typeindex-mitigation
tags:
- windows
- kernel
- mitigation
- hardening
- defense
- vad
- mmvad
- vad-tree
- object-type
- type-index
- obtypeindextable
- pool-overflow
- user-page
- skream
- driver
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1405
  verified_at: '2026-12-20T04:47:32+08:00'
  notes: 已对照原文全文与12张图核对：ZwAllocateVirtualMemory 预占 0xbad00000 起 64KB（MEM_RESERVE/PAGE_NOACCESS）、BBFindVAD 取 MMVAD_SHORT、自建 MMVAD_LONG 拷入 vadShort、CommitCharge=MM_MAX_COMMIT/NoChange/OneSecured/LongVad、Secured StartVa/EndVa、VAD 树三步重链接、Win8 的 MMVAD 变体代码与 !vad 输出均与原文/图片一致；原文未附完整可运行驱动，未复现。
url: /docs/defense/hardening/defense-hardening-windows-bad0b0b0-page-vad-protect-typeindex-mitigation/
draft: false
kb_aliases:
- SKREAM 0xbad0b0b0 页保护
- 预分配 0xbad0b0b0 阻止 TypeIndex 覆盖
- MMVAD_SHORT 替换 MMVAD_LONG
- VAD 树重链接保护用户页
- 0xbad0b0b0 页 VAD 加固
- TypeIndex 覆盖缓解
- Secured VAD OneSecured 保护页
- user page VAD protection 0xbad0b0b0
---

## 一句话结论

针对「池溢出改 `OBJECT_HEADER.TypeIndex=1` → `ObTypeIndexTable[1]` 伪条目 `0xbad0b0b0` → 在用户页伪造 `OBJECT_TYPE` 劫持 `CloseProcedure` 提权」这条 Windows 7/8 利用链，缓解措施在每个进程里用 `ZwAllocateVirtualMemory`（`MEM_RESERVE`、`PAGE_NOACCESS`）预占包含 `0xbad0b0b0` 的 64 KB 区域（`0xbad00000` 起），再找到该区域的 `MMVAD_SHORT`、复制进自建的 `MMVAD_LONG` 并置 `CommitCharge=MM_MAX_COMMIT`、`NoChange`、`OneSecured`、`LongVad` 等保护标志后替换重链接进 VAD 树，使攻击者既无法分配该地址、也无法取消映射/释放/修改该页，从而无法在 `0xbad0b0b0` 放置伪造的 `OBJECT_TYPE`，利用失效。

## 原理

- **要防的利用**：x64 Windows 7/8 上 `nt!ObTypeIndexTable` 的前两个伪条目是 `NULL` 与常量 `0xbad0b0b0`，零扩展后成为用户态地址；攻击者池溢出覆盖相邻对象 `OBJECT_HEADER` 把 `TypeIndex` 改成 1，再触发对象关闭等操作，内核就会去用户页 `0xbad0b0b0` 取 `OBJECT_TYPE` 并调用其 `TypeInfo` 的 `CloseProcedure` 等函数指针以 Ring0 执行攻击代码（详见 [[binary-pwn-kernel-pool-overflow-typeindex-1-bad0b0b0-fake-object-type-lpe]]）。
- **第一步：把地址占掉**。缓解在每个进程（per-process）里预先分配包含 `0xbad0b0b0` 的内存：`baseAddress = ALIGN_DOWN_POINTER_BY(0xbad0b0b0, MM_ALLOCATION_GRANULARITY)`，`MM_ALLOCATION_GRANULARITY = 0x10000` → 基址 `0xbad00000`；`regionSize = 0x10000`；`ZwAllocateVirtualMemory(hProcess, &baseAddress, 0, &regionSize, MEM_RESERVE, PAGE_NOACCESS)`。地址已被占，攻击者的固定地址分配就会失败。`!vad` 显示该区域为 Start VPN `bad00`、End VPN `bad0f`（即 `0xbad00000–0xbad0ffff`）、`PrivateMemory NO_ACCESS`。
- **为什么还要保护**：只分配不够——攻击者可能取消映射、释放或以任何方式修改这个页面（如 `VirtualFree`、改保护后写入），所以必须像 Mandt 2011 年保护零页那样把它“锁住”，不允许用户态改动。
- **有机做法：让系统建 VAD，再改 VAD**。早期零页保护是驱动手工构造“合成”VAD 叶节点插入 VAD 树；这里反过来：任何虚拟内存分配最终都会变成 VAD 条目，所以先让 Windows 虚拟内存管理器自己创建该区域的 VAD，再把它找出来加固。
- **定位与结构问题**：用 Blackbone 库的 `BBFindVAD`（`BBFindVAD(processObject, OBJECT_TYPE_BAD0B0B0, &shortVad)`）按地址检索得到的是 `MMVAD_SHORT`，而感兴趣的字段在 `MMVAD_LONG` 中。解决：从非分页池分配一个自己的 `MMVAD_LONG`（`ExAllocatePoolWithTag(NonPagedPool, sizeof(*longVad), LONG_VAD_POOL_TAG)` 并清零），`MMVAD_LONG` 内嵌 `MMVAD_SHORT` 子结构，把检索到的 `MMVAD_SHORT` 整体拷进去（`longVad->vad.vadShort = *shortVad`）。
- **加固标志（Win7）**：
  - `CommitCharge = MM_MAX_COMMIT`：提交配额记到最大值（`!vad` 显示 `ffffffffffffffff (0n-1)`），使该 VAD 无法再被提交/改动；
  - `VadFlags.NoChange = TRUE`：标记 VAD 不可更改（`!vad` 的 `NoChange`）；
  - `VadFlags2.Onesecured = TRUE` 与 `Secured.Flink/Blink`：把区域登记为 secured（`!vad` 显示 `Secured.Flink bad0000`、`Blink bad0efff`、`OneSecured`）；`Secured.u1.StartVa = StartingVpn << PAGE_SHIFT`、`EndVa = ((EndingVpn + 1) << PAGE_SHIFT) - 1` 给出被保护区间（`0xbad00000`~`0xbad0ffff`）；
  - `VadFlags2.LongVad = TRUE`：标明该 VAD 节点是 `MMVAD_LONG` 形态（带 secured/event 扩展字段）。
- **替换重链接（3 步）**：把短 VAD 子节点的父指针指向新 `MMVAD_LONG`；把短 VAD 父节点相应（左或右）子指针指向新 `MMVAD_LONG`；释放不再被 VAD 树引用的短 VAD。完成后 `!vad` 显示加固后的 secured VAD（`NoChange`、`OneSecured`、`Commit Charge ffffffffffffffff`、`Secured.Flink bad0000 / Blink bad0efff`），攻击者无法取消映射/释放/修改该页，`0xbad0b0b0` 页伪造 `OBJECT_TYPE` 的路线被阻断。
- **Windows 8 的调整**：Win8 不再有 `MMVAD_LONG`，只有 `MMVAD_SHORT` 和 `MMVAD`；部分标志（`NoChange`、`StartVa`、`EndVa`）在 `MMVAD` 中位置变了，`OneSecured` 不存在。于是分配 `MMVAD`、`LongerVad->Core = *shortVad`，置 `Core.u.VadFlags.NoChange = TRUE`、`Core.u1.VadFlags1.CommitCharge = MM_MAX_COMMIT`，另用 `pVadEventBlock->SecureInfo` 填 `StartVa/EndVa` 并把 `LongerVad->Core.EventList = pVadEventBlock`。
- **适用范围与边界**：该缓解针对的就是 Windows 7/8 的这条利用；Windows 8.1 起 `ObTypeIndexTable[1]` 改为 `nt!MmBadPointer`（解引用冲突），Windows 10 对 `OBJECT_HEADER.TypeIndex` 用安全 cookie 编码，攻击入口本身已不存在，无需该缓解。缓解要按进程作用于目标进程，需要在进程创建等时机由内核驱动执行 VAD 操作（依赖未公开的 `MMVAD` 结构布局，须按系统版本/构建适配；x64 驱动需签名或测试签名）。它只堵 `0xbad0b0b0` 这条入口，不修复池溢出漏洞本身，也不覆盖 `TypeIndex=0`/零页等其他路径。

## 触发条件

- 防护对象：Windows 7 或 Windows 8（x64 上 `ObTypeIndexTable[1]=0xbad0b0b0` 零扩展为用户地址；Win8 采用调整版代码）。
- 以驱动形式实现，能在每个目标进程上下文中执行（如进程创建回调时 attach 到进程），并能在内核态调用 `ZwAllocateVirtualMemory` 操作目标进程地址空间。
- 能使用 `BBFindVAD` 类方法或自行遍历 VAD 树定位该地址的 VAD 节点，并能分配/写非分页池与改写 VAD 树（需按 OS 版本匹配 `MMVAD_SHORT` / `MMVAD_LONG`（Win7）/ `MMVAD`（Win8）布局与偏移）。
- 页面分配不能与现有映射冲突：`0xbad00000` 区域在该进程中尚未被占用（可在进程创建早期执行）。
- Windows 8.1+ / Windows 10 无需部署（入口已修复）；对 Win10 的 TypeIndex 安全编码无意义。

## 利用步骤

（缓解部署/实现顺序）

1. 计算 `baseAddress = ALIGN_DOWN_POINTER_BY(0xbad0b0b0, 0x10000)`（= `0xbad00000`）、`regionSize = 0x10000`；对目标进程调 `ZwAllocateVirtualMemory(hProcess, &baseAddress, 0, &regionSize, MEM_RESERVE, PAGE_NOACCESS)` 预占。
2. 用 `BBFindVAD(processObject, 0xbad0b0b0, &shortVad)` 取回刚创建区域的 `MMVAD_SHORT`。
3. 从 `NonPagedPool` 分配 `MMVAD_LONG`（tag `LONG_VAD_POOL_TAG`）并 `RtlZeroMemory`，把 `shortVad` 拷入内嵌的 `vad.vadShort`。
4. 置加固标志：`CommitCharge = MM_MAX_COMMIT`、`NoChange = TRUE`、`VadFlags2.Onesecured = TRUE`、`VadFlags2.LongVad = TRUE`，并设 `Secured.u1.StartVa = StartingVpn << PAGE_SHIFT`、`EndVa = ((EndingVpn + 1) << PAGE_SHIFT) - 1`。
5. 替换重链接：短 VAD 的子节点父指针 → 新 `MMVAD_LONG`；短 VAD 父节点的对应子指针 → 新 `MMVAD_LONG`；释放旧 `MMVAD_SHORT`。
6. 验证：`!vad <vad> 1` 应显示 `Start VPN bad00 / End VPN bad0f`、`Commit Charge ffffffffffffffff (0n-1)`、`Secured.Flink bad0000 / Blink bad0efff`、`ViewUnmap NoChange PrivateMemory NO_ACCESS`、`OneSecured`。
7. Windows 8：改用 `MMVAD`（`LongerVad->Core = *shortVad`、`NoChange`、`CommitCharge = MM_MAX_COMMIT`）+ `pVadEventBlock->SecureInfo` 的 `StartVa/EndVa` 与 `EventList` 挂接，不再使用 `MMVAD_LONG`/`OneSecured`。

## PoC

（缓解核心代码，Win7）

```c
ULONG MM_ALLOCATION_GRANULARITY = 0x10000;
ULONG_PTR OBJECT_TYPE_BAD0B0B0 = 0x00000000bad0b0b0;

baseAddress = ALIGN_DOWN_POINTER_BY(OBJECT_TYPE_BAD0B0B0, MM_ALLOCATION_GRANULARITY);
regionSize = MM_ALLOCATION_GRANULARITY;
ZwAllocateVirtualMemory(hProcess, &baseAddress, 0, &regionSize, MEM_RESERVE, PAGE_NOACCESS);

PMMVAD_SHORT shortVad = nullptr;
BBFINDVAD(processObject, OBJECT_TYPE_BAD0B0B0, &shortVad);

PMMVAD_LONG longVad = nullptr;
longVad = ExAllocatePoolWithTag(NonPagedPool, sizeof(*longVad), LONG_VAD_POOL_TAG);
RtlZeroMemory(longVad, sizeof(*longVad));
longVad->vad.vadShort = *shortVad;

LongVad->vad.vadShort.u.VadFlags.CommitCharge = MM_MAX_COMMIT;
LongVad->vad.vadShort.u.VadFlags.NoChange = TRUE;
LongVad->vad.u2.VadFlags2.Onesecured = TRUE;
LongVad->vad.u2.VadFlags2.LongVad = TRUE;
LongVad->u3.Secured.u1.StartVa = LongVad->vad.vadShort.StartingVpn << PAGE_SHIFT;
LongVad->u3.Secured.EndVa = ((LongVad->vad.vadShort.EndingVpn + 1) << PAGE_SHIFT) - 1;
// 之后替换重链接 VAD 树并释放旧 shortVad（三步：子节点父指针、父节点子指针、释放旧短 VAD）
```

（Win8 变体：`ExAllocatePoolWithTag(NonPagedPool, sizeof(MMVAD), LONG_VAD_POOL_TAG)`、`LongerVad->Core = *shortVad`、`Core.u.VadFlags.NoChange = TRUE`、`Core.u1.VadFlags1.CommitCharge = MM_MAX_COMMIT`、`pVadEventBlock->SecureInfo.u1.StartVa = LongerVad->Core.StartingVpn << PAGE_SHIFT`、`pVadEventBlock->SecureInfo.EndVa = ((LongerVad->Core.EndingVpn + 1) << PAGE_SHIFT) - 1`、`LongerVad->Core.EventList = pVadEventBlock`。）

## 变体与关联

- **被缓解的利用**：[[binary-pwn-kernel-pool-overflow-typeindex-1-bad0b0b0-fake-object-type-lpe]]；对应的零页/TypeIndex=0 变体见 [[binary-pwn-kernel-hevd-pool-overflow-event-typeindex-nullpage-closeprocedure-lpe]]（本缓解不覆盖该路径）。
- **同项目姊妹缓解**：PoolSlider（IAT Hook `ExAllocatePoolWithTag` 随机前移返回指针）见 [[defense-hardening-windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift]]；PoolBloater（随机膨胀分配大小）见 [[defense-hardening-windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation]]。
- **思想来源**：Mandt 2011 年的零页保护驱动（手工构造合成 VAD 叶节点插入 VAD 树）；本手法改为让系统自己创建 VAD 再检索替换，减少对 VAD 树构造细节的依赖。
- **绕过视角/边界**：保护按进程生效，只对“保护生效之后才映射”的攻击者有效；若攻击页面在保护前已映射需另行处理；如果攻击者不走 `0xbad0b0b0` 页（如 Win7 x86 零页、把 TypeIndex 指向其它可控内核地址、或用其他对象类型），该缓解无效；它不修池溢出根因，也不能阻止对其它地址的利用。

## 检测与防御

- **验证缓解生效**：对目标进程 `!vad` 查看 `0xbad00000–0xbad0ffff` 的 VAD 应为 secured 加固状态（`NoChange`、`OneSecured`、`Commit Charge ffffffffffffffff`、`Secured.Flink bad0000 / Blink bad0efff`）；攻击者在 `0xbad0b0b0` 的固定地址分配应失败，伪造 `OBJECT_TYPE` 的溢出利用应失败。
- **检测部署/异常**：进程 VAD 树在 `0xbad00000` 附近被替换、带 `OneSecured/LongVad` 的节点来自非系统驱动；驱动分配 `LONG_VAD_POOL_TAG` 池块并改写 VAD 树（内核完整性/驱动签名监控）。
- **正向防御**：根治仍是修复池溢出（长度校验）；升级到 Windows 8.1+ / Windows 10（`MmBadPointer`、TypeIndex cookie 编码）从入口上消除该利用；配合 SMEP/HVCI/内核 CFG、驱动签名与池分配隔离。
