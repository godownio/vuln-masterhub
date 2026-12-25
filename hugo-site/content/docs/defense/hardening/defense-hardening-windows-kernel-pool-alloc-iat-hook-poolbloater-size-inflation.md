---
id: defense-hardening-windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation
title: 内核池溢出缓解 PoolBloater：IAT Hook ExAllocatePoolWithTag 把请求大小随机膨胀 r×POOL_GRANULARITY，破坏溢出偏移精度与相邻池块碰撞
type: scenario
domain: defense
path: defense/hardening
technique: windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation
tags:
- windows
- kernel
- pool-overflow
- mitigation
- hardening
- iat-hook
- exallocatepoolwithtag
- size-inflation
- pool-collision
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
  verified_at: '2026-12-20T02:36:06+08:00'
  notes: 已对照原文与图12/13/14核对：rand(1,5)、NumberOfBytes += r*POOL_GRANULARITY、不改返回指针无需释放钩子、内存开销权衡与原文一致；缓解技术文章无 affected_versions 标记。
url: /docs/defense/hardening/defense-hardening-windows-kernel-pool-alloc-iat-hook-poolbloater-size-inflation/
draft: false
kb_aliases:
- PoolBloater
- SKREAM PoolBloater
- 内核池分配大小随机膨胀
- 池分配 bloating 缓解
- ExAllocatePoolWithTag 随机增加分配大小
- 池溢出缓解 破坏池碰撞
- pool bloater random allocation size
---

## 一句话结论

PoolBloater 在驱动 `ExAllocatePoolWithTag` 的 IAT 钩子里给每次请求大小随机加上 `r × POOL_GRANULARITY`（原文 `r = rand(1, 5)`，即加 1–5 个 16 字节粒度块）再真正分配：返回指针保持原样不变，但相邻池块被推到随机距离之外，依赖「溢出缓冲区到目标对象」固定偏移的池溢出与池碰撞（相邻块覆写）利用全部失效，且不需要任何释放路径钩子。

## 原理

- **池溢出利用靠布局可预测**：攻击者把伪造数据/目标字段放在相对缓冲区的固定偏移上，并期望相邻块（下一个 `POOL_HEADER`、被喷出来的 Event/`OBJECT_HEADER` 等）恰好落在该偏移处；分配器按 16 字节粒度取整，使块间距完全确定。这是池溢出及池风水/池碰撞能成立的前提。
- **PoolBloater 不改变分配的基本地址，而是随机放大请求大小**：钩子里 `ULONG r = rand(1, 5); NumberOfBytes += (r * POOL_GRANULARITY); return ExAllocatePoolWithTag(PoolType, NumberOfBytes, Tag);`（原文注释 “Choosing 5 as a random amount, no actual reason for that”）。于是本次分配的 Body 之后多出 r 个粒度块的填充（原文示意图右图：Body 与 Padding 一起变大，下一块被推远），调用者可用缓冲区仍是原请求大小，但该块实际占用的池空间变大，下一个池块被推远 1–5 个 16 字节粒度。
- **为什么能防住溢出/碰撞**：溢出 payload 的偏移和长度按「相邻块紧贴缓冲区之后」计算；块被随机膨胀后，溢出写要么够不到下一个块头、要么落在随机空隙里；原本「喷池对象恰好位于溢出块正后方」的池风水/碰撞也因距离随机化而无法命中（原文称有效避免了内存碰撞：溢出的大小是随机的，会被分配到无法预料的位置）。
- **相对 PoolSlider 的优点**：只改分配大小、不改返回指针，因此不存在指针对齐问题，**不需要释放路径的任何钩子**（没有 `BAD_POOL_HEADER` 重对齐负担），实现简单得多。
- **缺点**：池内存占用会比平常高，取决于加的字节数；随机上限越高防护越好但资源占用越大、上限越低反之，需要在防御强度与资源开销之间设定上限（原文明确 `rand(1, 5)` 的上界没有特别理由）。
- **同样受挂钩载体与范围限制（原文 0x07 对两种手法共同列出）**：通过图像加载事件通知给新加载驱动的 `ExAllocatePoolWithTag` 放 IAT 钩子；只保护挂钩之后加载的非 OS 驱动、且是故障驱动直接 `ExAllocatePool(WithTag)` 发出的分配；系统代分配（如 IOCTL SystemBuffer）、`nt!ExpAllocateBigPool` 大分配、PatchGuard 保护的 ntoskrnl 均不受保护；SKREAM 未实现不放钩子的卸载，直接卸载有崩溃风险。原文承认由于 PatchGuard 等系统机制限制监视驱动的能力（尤其 ntoskrnl），目前只能防御池溢出利用的“冰山一角”。

## 触发条件

- 防护目标为依赖固定偏移的池溢出/池碰撞利用（溢出缓冲区后紧邻目标池块，或堆喷对象恰好占位）；
- 受保护驱动在防护组件之后加载，且溢出分配由该驱动直接调用 `ExAllocatePool(WithTag)` 发出；
- 该驱动不是受 PatchGuard 保护的核心映像（可挂钩）；
- 可接受随机膨胀带来的额外池内存开销，且所选上限（原文 1–5 个粒度块）与防护强度、内存成本相称。

## 利用步骤

（部署/实现顺序）

1. 通过图像加载事件通知监听新加载驱动，解析其导入表，把 `ExAllocatePoolWithTag` 的 IAT 表项替换为 `ExAllocatePoolWithTag_Hook`。
2. 在钩子里取 `r = rand(1, 5)`，把 `NumberOfBytes += r * POOL_GRANULARITY` 后调用原 `ExAllocatePoolWithTag` 并原样返回分配结果（不改指针，无需释放钩子）。
3. 需要时对 `ExAllocatePool` 同样加钩子（与 PoolSlider 相同的挂钩点）。
4. 验证（原文 `!pool @mem` 对照）：启用 PoolBloater 后池页中测试分配（`*Pwnd` 标签块）周围的块大小与间距呈随机膨胀（后续块不再以固定 0x80 紧邻），与未启用时的紧凑布局（原文示意图左图）形成对照。
5. 按业务容忍度调整随机上限（内存占用 vs 防护强度）。

## PoC

```c
// PoolBloater（原文代码）：随机膨胀 ExAllocatePoolWithTag 的请求大小
PVOID ExAllocatePoolWithTag_Hook(POOL_TYPE PoolType, SIZE_T NumberOfBytes, ULONG Tag)
{
    // Choosing 5 as a random amount, no actual reason for that
    ULONG r = rand(1, 5);

    // Add a random number of blocks for padding to the end of the allocation
    NumberOfBytes += (r * POOL_GRANULARITY);
    return ExAllocatePoolWithTag(PoolType, NumberOfBytes, Tag);
}
```

（原文图 12 的钩子原型写作 `void` 却 `return` 分配结果，逻辑上应返回 PVOID；PoC 为钩子核心片段，不含 IAT 安装代码。）

## 变体与关联

- **姊妹技术**：PoolSlider（随机前移返回指针 + 释放前重对齐）见 [[defense-hardening-windows-kernel-pool-alloc-iat-hook-poolslider-pointer-shift]]；PoolSlider 不增加分配大小但要处理释放路径，PoolBloater 实现简单、无需释放钩子但更耗内存。
- **被缓解的利用面**：[[binary-pwn-kernel-hevd-pool-overflow-event-typeindex-nullpage-closeprocedure-lpe]]（相邻块 `OBJECT_HEADER.TypeIndex` 覆写）；所有依赖块邻接精确距离的池风水/池碰撞利用。
- **同类内核加固**：[[defense-hardening-windows-kernel-process-protection-ob-callback]]、[[defense-hardening-windows-minifilter-acquire-section-block-image-load]]。
- **攻防双用 / 绕过视角**：攻击者若能泄露分配指针或实际块大小，可动态调整溢出距离；也可改用系统代分配的缓冲区（IOCTL SystemBuffer）等不受钩子覆盖的路径。图像加载通知 + IAT Hook 本身是内核 hook/监控类工具（Rootkit、EDR 自保护）的通用套路。

## 检测与防御

- **检测**：启用后池页中块尺寸随机膨胀、块间距不再规则（`!pool @mem` 可见），池内存占用上升是可观察的副作用；被扰乱的溢出尝试通常以池损坏/蓝屏告终。
- **边界**：只覆盖挂钩之后加载驱动直接 `ExAllocatePool(WithTag)` 的分配；大分配（`nt!ExpAllocateBigPool`）、系统代分配、ntoskrnl 均不受保护；SKREAM 直接卸载有崩溃风险；随机上限与内存开销需权衡。
- **正向防御**：根本修复仍是修掉池溢出漏洞本身（边界校验、输入长度检查）；PoolBloater 适合作为纵深防御或补丁窗口期手段，配合驱动签名、HVCI 等。
