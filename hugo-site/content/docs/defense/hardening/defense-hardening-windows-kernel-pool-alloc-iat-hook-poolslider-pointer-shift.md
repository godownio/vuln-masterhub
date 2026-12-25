---
id: defense-hardening-windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift
title: 内核池溢出缓解 PoolSlider：IAT Hook ExAllocatePoolWithTag 把返回指针随机前移进填充字节，并在 ExFreePoolWithTag 释放前按 0x10 重新对齐防 BAD_POOL_HEADER
type: scenario
domain: defense
path: defense/hardening
technique: windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift
tags:
- windows
- kernel
- pool-overflow
- mitigation
- hardening
- iat-hook
- exallocatepoolwithtag
- exfreepoolwithtag
- pool-header
- padding
- pointer-realign
- driver
- skream
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:36:03+08:00'
  notes: 已对照原文与图4/5/7/8/10核对：钩子代码、Padding 公式、r 随机前移、释放前 &~0xf 重对齐、HEVD 对照（rax 偏移5字节、Bad previous allocation size）与原文一致；缓解技术文章无 affected_versions 标记。
url: /docs/defense/hardening/defense-hardening-windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift/
draft: false
kb_aliases:
- PoolSlider
- 内存池隔离
- SKREAM PoolSlider
- 内核池分配返回指针随机化
- ExAllocatePoolWithTag 填充字节随机偏移
- 返回指针随机前移进 Padding
- ExFreePoolWithTag 释放前 0x10 重对齐
- 池溢出缓解 指针随机化
---

## 一句话结论

内核池溢出利用必须精确知道「从溢出缓冲区起点到目标字段」的字节距离；PoolSlider 在每个驱动 `ExAllocatePoolWithTag` 的 IAT 钩子里，把返回给调用者的指针在本次分配的填充字节内随机前移 `r ∈ [1, Padding]` 字节，使攻击者写死的溢出偏移整体错位（相邻池块 `_POOL_HEADER`/`OBJECT_HEADER.TypeIndex` 无法被精确覆写而转为池损坏崩溃），同时在 `ExFreePoolWithTag`（及 `ExFreePool`、`RtlFree*String` 等释放路径）钩子里把指针按 `& ~0xf` 重新对齐回 16 字节再释放，避免指针前移造成 `BAD_POOL_HEADER`（bugcheck 0x19）崩溃。

## 原理

- **池分配布局是确定的，这就是池溢出利用成立的前提**：x64 上池分配器把分配大小按 16 字节（`POOL_GRANULARITY`；x86 为 8 字节）向上取整，一个块 = `POOL_HEADER(0x10)` + 请求字节 + 尾部填充。原文实测（`bp nt!ExAllocatePoolWithTag ".if (@rdx % 0x10 == 0) { g; }"` 断下后 `rdx=0x68`，`!pool @rax` 显示该块 size=0x80 = 头 0x10 + 请求 0x68 + 填充 0x8）。要溢出打到下一块的字段（如 `OBJECT_HEADER` 的 `TypeIndex`@+0x0018，类型索引覆盖/伪造 OBJECT_TYPE 一类利用），攻击者必须把「缓冲区起点→目标字段」的距离以及要保留的池头字节全部算准；放错一个字节或位置都会让后续分配/释放出错，通常蓝屏、利用失败。
- **PoolSlider 的随机化点：返回指针在填充区里漂移**。钩子算出本次分配的填充量 `Padding = POOL_GRANULARITY - (NumberOfBytes % POOL_GRANULARITY)`，取 `r = rand(1, Padding)`，返回 `(CHAR *)P + r` 而不是 `P`。无隔离时调用者指针紧贴 Pool Header 后的 Body 起点；有隔离时指针被推进到块体之后一段 Padding 之后（原文示意图：右图 P 指向 Padding 之后）。调用者拿到的缓冲区起点相对块体随机偏移，请求字节之后只剩 `Padding - r` 字节尾部填充，块与下一块的有效距离不可预测。
- **为什么能防住各类溢出手法**：池溢出 payload 是把「固定偏移的数据」写进缓冲区（固定偏移放伪造的池头/对象头、另一偏移写 TypeIndex）；缓冲区起点被随机移动 r 字节后，写入整体错位 r 字节，原本要保留的下一个池块 `_POOL_HEADER` 被覆写破坏，原本要精确写入的字段也落不到目标位置。它不针对某一种利用手法，而是让「写入位置」本身不可预测。原文用 HEVD 池溢出验证：*Hack 块（size 0x210，对应请求 0x1F8 + 头 0x10 + 填充 0x8）的返回指针 `rax=ffffa8005751605`（块起点 `ffffa80057515f0`，块体起点应为 `…1600`，即 r=5 字节）；溢出后 `dt nt!_POOL_HEADER` 显示下一块头被 0x41 填满（Ulong1=0x41414141、PreviousSize/BlockSize/PoolType 全成 0x4141…，未保留原池头），`!pool` 报 `Bad previous allocation size`——溢出因偏移错位破坏池完整性而失败，最终崩溃。
- **为什么必须成对 Hook 释放路径**：`ExAllocatePoolWithTag` 返回的是块体指针，池管理器在 `P - sizeof(POOL_HEADER)` 处找池头；指针被前移 r 字节后不再 16 字节对齐，`ExFreePoolWithTag` 找不到池头就 `BAD_POOL_HEADER`（bugcheck 0x19）崩溃。因此要在 `ExFreePoolWithTag` 上再放一个 IAT 钩子，释放前 `P = (PVOID)((ULONG_PTR)P & 0xfffffffffffffff0)` 向下对齐回 16 字节边界（因 `0 < r < 16`，向下取整恰好还原原块体起点），再调用原函数。
- **无填充的对齐请求**：若 `NumberOfBytes % 16 == 0`，分配器不加填充，没有前移空间。原文修正：钩子里先 `if (NumberOfBytes % 16 == 0) NumberOfBytes += 1;`，强制分配器多给填充（15 字节）再随机前移；代价是少量池内存浪费。原文也把「无填充字节时无法前移」列为在修正前尚未解决的问题。
- **挂钩载体**：SKREAM 通过图像加载事件通知（`PsSetLoadImageNotifyRoutine` 一类机制）监听新加载的驱动，并在每个新驱动导入的 `ExAllocatePoolWithTag` 的 IAT 表项上挂钩，所以只对「挂钩之后加载的驱动」生效。
- **已知边界与缺陷（原文明确列出）**：
  - 仅能保护非 OS 驱动的一部分；仅保护在防护组件之后加载的驱动；仅保护故障驱动通过 `ExAllocatePool(WithTag)` 的直接分配——系统内部或第三方驱动代为进行的分配（如 IOCTL 的 SystemBuffer）无法保护；跨度大的分配由 `nt!ExpAllocateBigPool` 另行处理，不受保护；PatchGuard 限制了对 ntoskrnl 等核心映像的监控。
  - 混用路径：用 `ExAllocatePoolWithTag` 分配却用 `ExFreePool` 释放（或反之）的，要在 `ExAllocatePool`/`ExFreePool` 也加钩子做同样的随机化/重对齐；用 `ExAllocatePool(WithTag)` 分配字符串又交给 `RtlFreeAnsiString`/`RtlFreeUnicodeString` 释放的，要在这两个释放函数上加钩子重对齐（它们内部会把 String 的 Buffer 转给 `ExFreePool(WithTag)`）。
  - **跨驱动释放未解决**：一个驱动分配、另一个驱动（通常是 NTOS）释放时，释放方没有挂钩就无法在 `ExFreePool` 前重对齐，会因 bugcheck 0xC2（BAD_POOL_CALLER）崩溃。原文实测：Blbdrive 以 “Blbp” 标签分配的块被 NTOS 直接释放，`!pool` 显示 `*Blbp` 块地址未按 0x10 对齐，触发 bugcheck 0xC2。原文明确这是尚未解决的问题。
  - 防护组件本身以 IAT Hook 实现、未实现“不放钩子”的正常卸载路径，部署后直接卸载有崩溃风险；编译启用隔离时其服务不能随系统启动（boot 启动），只能自启，否则系统可能崩溃。

## 触发条件

- 防护目标：攻击者利用内核池溢出/池越界写，且利用代码依赖「缓冲区起点到下一池块/相邻对象字段」的固定字节偏移（如覆写相邻 `OBJECT_HEADER.TypeIndex` 构造伪造 OBJECT_TYPE、覆盖池头做池碰撞等）；
- 受保护驱动在防护组件安装之后加载，且其溢出分配是驱动自己直接调用 `ExAllocatePool(WithTag)`（不是系统或别的驱动代分配的 SystemBuffer 等）；
- 驱动不是 ntoskrnl 等受 PatchGuard 监控的核心映像（否则无法挂钩）；
- 该驱动的释放路径可被同一套钩子覆盖（自身未混用未钩的释放函数，且不存在「驱动 A 分配、NTOS/驱动 B 释放」的跨驱动释放，否则会触发 0xC2）；
- 请求大小不是 16 的整数倍，或已采用 `NumberOfBytes += 1` 的修正人为制造填充空间。

## 利用步骤

（部署/实现顺序）

1. 注册图像加载通知回调；对每个新加载的驱动定位导入表里 `ExAllocatePoolWithTag` 的 IAT 表项并替换为钩子。
2. 在 `ExAllocatePoolWithTag_Hook` 中：`if (NumberOfBytes % 16 == 0) NumberOfBytes += 1;` → 调原 `ExAllocatePoolWithTag` 得到 `P` → `Padding = POOL_GRANULARITY - (NumberOfBytes % POOL_GRANULARITY)` → `r = rand(1, Padding)` → `return (CHAR *)P + r;`。
3. 在 `ExFreePoolWithTag_Hook` 中：`P = (PVOID)((ULONG_PTR)P & 0xfffffffffffffff0);` 重新对齐到 0x10 再调原 `ExFreePoolWithTag`。
4. 补齐混用路径：对 `ExAllocatePool`/`ExFreePool` 加同类钩子；对 `RtlFreeAnsiString`/`RtlFreeUnicodeString` 加钩子并在转交前重对齐。
5. 验证：以已知池溢出（如 HEVD）做对照——`!pool @rax` 应看到返回指针相对块体随机偏移（原文实测偏移 5 字节，rax 末位不再是 0）；溢出后下一块 `_POOL_HEADER` 被 payload 的 0x41 覆盖、`!pool` 报 `Bad previous allocation size`，利用失败。
6. 部署注意：服务不要设为随系统启动（隔离模式下可能崩溃）；保留正常摘钩/卸载流程，避免直接卸载。

## PoC

```c
// PoolSlider（原文图 4 钩子 + 图 7 对齐请求修正）：ExAllocatePoolWithTag 钩子
PVOID ExAllocatePoolWithTag_Hook(POOL_TYPE PoolType, SIZE_T NumberOfBytes, ULONG Tag)
{
    if (NumberOfBytes % 16 == 0)
        NumberOfBytes += 1;                                   // 强制分配器给出 15 字节填充

    PVOID P = ExAllocatePoolWithTag(PoolType, NumberOfBytes, Tag);
    ULONG Padding = POOL_GRANULARITY - (NumberOfBytes % POOL_GRANULARITY);
    ULONG r = rand(1, Padding);
    return (CHAR *)P + r;                                     // 返回指针在填充区内随机前移
}

// 配对的释放钩子（原文图 5）：先对齐到 0x10 再调原函数，否则 BAD_POOL_HEADER (0x19)
void ExFreePoolWithTag_Hook(PVOID P, ULONG Tag)
{
    P = (PVOID)((ULONG_PTR)P & 0xfffffffffffffff0);           // align to 0x10
    ExFreePoolWithTag(P, Tag);
}
```

（PoC 为钩子核心逻辑，不含 IAT 安装/图像加载通知代码；`POOL_GRANULARITY` 为 16。原文图 4 的钩子原型写作 `void` 却 `return` 指针，图 7 修正版写作 `PVOID`，逻辑上应返回分配指针。）

## 变体与关联

- **姊妹技术**：PoolBloater（不改指针，随机膨胀请求大小，无需释放钩子）见 [[defense-hardening-windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation]]。
- **被缓解的利用面**：HEVD 非分页池溢出覆写相邻 Event 对象 `OBJECT_HEADER.TypeIndex` → 零页伪造 OBJECT_TYPE → 劫持 CloseProcedure 提权，见 [[binary-pwn-kernel-hevd-pool-overflow-event-typeindex-nullpage-closeprocedure-lpe]]；其他依赖相邻块精确偏移的池溢出/整型溢出写（如 [[binary-pwn-kernel-ms16-098-cve-2016-3309-bfill-integer-overflow-pool-fengshui-bitmap-arbitrary-rw]]、[[binary-pwn-kernel-cve-2021-31956-ntfs-ea-underflow-wnf-token-steal]]）都是其目标面。
- **同类内核加固**：[[defense-hardening-windows-kernel-process-protection-ob-callback]]、[[defense-hardening-windows-minifilter-acquire-section-block-image-load]]。
- **攻防双用 / 绕过视角**：图像加载通知 + 驱动 IAT Hook 也是内核监控/Rootkit/EDR 自保护的通用套路；攻击者在有内核读写能力时可恢复 IAT 原指针、直接解析并调用 `ExAllocatePoolWithTag` 的真实地址，或改用系统代分配（如 IOCTL SystemBuffer）等不受钩子覆盖的路径绕过。随机偏移量受 Padding 上限约束（最多 15 字节），只能破坏依赖精确偏移的一次性溢出。

## 检测与防御

- **被缓解后攻击的可见特征**：池溢出被错位后典型表现为 `BAD_POOL_HEADER`(0x19) / `BAD_POOL_CALLER`(0xC2) 蓝屏，或 `!pool` 报 `Bad previous allocation size`、下一块 `_POOL_HEADER` 字段成 0x41414141 之类规律填充——分析蓝屏转储可发现溢出尝试。
- **验证缓解是否生效**：对溢出块 `!pool @rax` 检查返回指针是否 16 字节对齐（PoolSlider 下应随机偏移）；`dt nt!_POOL_HEADER` 检查相邻块头是否被破坏。
- **残留风险（部署前评估）**：跨驱动/系统代分配释放会触发 0xC2；PatchGuard 保护的 ntoskrnl 无法挂钩；大分配走 `nt!ExpAllocateBigPool` 不受控；驱动卸载需先摘钩；隔离模式下服务不能 boot 启动。
- **正向防御**：根治仍是修复池溢出漏洞本身（边界校验、输入长度检查）；该缓解适合作为纵深防御或补丁窗口期的隔离手段，并配合驱动签名、HVCI 等。
