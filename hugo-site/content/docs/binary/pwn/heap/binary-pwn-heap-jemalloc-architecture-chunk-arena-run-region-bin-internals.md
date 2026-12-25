---
id: binary-pwn-heap-jemalloc-architecture-chunk-arena-run-region-bin-internals
title: jemalloc（2012 版 / Firefox 用）结构：chunk（Firefox 1MB）→ run → region（small/medium/large/huge），arena（Firefox 仅 1 个）线程绑定，bin/runcur 与 run 位掩码元数据；同 run 内 region 之间无内联元数据，无 unlink/frontlink 概念
type: scenario
domain: binary
path: binary/pwn/heap
technique: jemalloc-chunk-arena-run-region-bin-internals
tags:
- pwn
- heap
- jemalloc
- allocator
- internals
- firefox
- arena
- chunk
- run
- region
- bin
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:02:05+08:00'
  notes: 已对照原文与图1-6核对：chunk/arena/run/region/bin 字段、Firefox 1MB chunk 与单 arena 表述均与原文一致；结构卡无代码，未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-jemalloc-architecture-chunk-arena-run-region-bin-internals/
draft: false
kb_aliases:
- jemalloc 结构
- jemalloc chunk run region
- jemalloc arena bin runcur
- jemalloc 2012
- Firefox jemalloc 堆结构
- arena_run_t regs_mask
- arena_bin_t runcur
- jemalloc 无 unlink
---

## 一句话结论

2012 年前后的 jemalloc（Mozilla Firefox 在 Windows/macOS/Linux 上使用的版本）把内存按 **arena → chunk → run → region** 组织：arena 绑定线程（Firefox 版本只有一个 arena）、chunk 固定大小（Firefox 里 1MB，FreeBSD libc 里 2MB，由 `arena_chunk_t` 描述、尾部是动态大小的 `arena_chunk_map_t map[]`）、chunk 再切成页对齐的 run（只服务一种大小类）、run 里是 malloc 返回的 region（small/medium、large、huge 三类）；空闲 region 由 bin 的树管理并带 `runcur` 当前 run，run 用位掩码 `regs_mask[]` 记空闲/已用。**同 run 内同大小类的 region 彼此紧挨、中间没有内联元数据**；jemalloc 也没有 glibc 那套 unlink/frontlink 概念——所以针对它的原语不是 write-4-anywhere，而是“迫使 malloc 返回一块指向已初始化内存的 region”。

## 原理

- **背景**：jemalloc 是用户态内存分配器，被 Firefox（Windows/Mac OS X/Linux）用作堆管理器，也是 FreeBSD/NetBSD 的默认系统分配器；它没有 unlink/frontlink 这类可被用来破坏其他分配器安全性的概念（原文）。
- **线程与 arena**：第一次调用 malloc 的线程会与某个 arena 关联。三种算法：① TLS 可用时对线程 ID 简单散列；② 定义了 `MALLOC_BALANCE` 且无 TLS 时用内置线性同余伪随机数；③ 传统的轮转法。后两种情况下 thread↔arena 关系在 thread 生命周期内不固定。
- **Chunks**：jemalloc 把可用内存分成的、等大小的大块虚拟内存区域；不同 jemalloc 版本 chunk 大小不同——**Firefox 的 jemalloc chunk 为 1MB，FreeBSD libc 为 2MB**。由 `arena_chunk_t` 描述（原文图 2：`arena_t *arena; rb_node(arena_chunk_t) link_dirty; ... size_t ndirty; arena_chunk_map_t map[1];` 动态大小）。
- **Arenas**：管理 chunks 与页的结构（可跨多 chunk、多页），用于降低线程间锁争用；某 thread 的分配/释放总在同一 arena。数量取决于变体：**Firefox 的 jemalloc 只有 1 个 arena**；单 CPU 也 1 个；SMP 下为 2×核数（FreeBSD 8.2）或 4×核数（独立变量）；至少 1 个。`arena_t` 字段（原文图 3）：`lock`（malloc_spinlock_t 或 pthread_mutex_t）、`stats`、`chunks_dirty`（arena_chunk_tree_t）、`spare`、`ndirty`、`runs_avail`、`bins[1]`（动态大小）。
- **Runs**：chunk 内进一步划分的单位，只适用于 small/large 分配（不适用 huge）；一个 run 是一个或多个连续页（不能小于一页），按页大小倍数对齐；run 之间可能不连续但树搜索启发式让它们尽量靠近。run 的职责是追踪 region 的空闲/使用状态：`arena_run_t` 字段（原文图 4）`bin`（所属 arena_bin_t）、`regs_minelm`（可能含空闲 region 的首元素下标）、`nfree`、`regs_mask[1]`（0=已用，1=空闲的位掩码，动态大小）。
- **Regions**：malloc(3) 返回给用户的最终内存，按大小分三类——**small/medium**（小于一页）、**large**（小于 huge 且大于页）、**huge**（大于 chunk 大小减部分头部，如 4MB chunk 时 >4078KB）。huge 有自己的 metadata，由分配器红黑树全局管理、只用自己的连续 chunk；large 各有专属 run，metadata 在对应 arena chunk 头；small/medium 按大小放到不同的 run，每个 run 用位掩码数组标空闲。
- **Bins**：存空闲 regions（按 run 组织，保留大小类、regions 总数等 metadata）；一个 bin 可关联多个 run，但一个 run 只属一个 bin。`runcur` 是 bin 里最近在用的 run；另有“未满 run 的树”（`runs`），当前 run 满了就在其中找。`arena_bin_t` 字段（原文图 5）：`runcur`、`runs`（arena_run_tree_t）、`reg_size`、`run_size`、`nregs`、`regs_mask_nelms`、`reg0_offset`。原文图 6 给出整体关系：arena_t → arena_chunk_t 列表 + bins[] → arena_bin_t → runcur(arena_run_t) → 页里排布的 region。
- **对利用的含义**：同大小类的 region 在同一 bin、若在同一 run 则**彼此紧挨且没有内联 metadata**（可用于相邻 region 溢出）；反之，jemalloc 的元数据在 chunk 头/run 头/arena/bin 结构里（如 `run->bin->reg0_offset` 在释放路径中会被用到），攻击面是“改元数据让 malloc 返回别处的 region”。

## 触发条件

- 目标进程使用这一时期的 jemalloc（Firefox 的 Windows/macOS/Linux 版本；或 FreeBSD/NetBSD 默认分配器）。
- 已有堆溢出 / UAF / 可控大小的分配释放序列等原始原语，需要据此安排堆布局（见关联卡）。

## 利用步骤

1. 识别分配器与版本（是否 jemalloc、chunk 大小、arena 数量；原文用 GDB 脚本 unmask_jemalloc 查看 `jechunks`/`jearenas`/`jeruns` 等，见 Firefox 堆喷卡）。
2. 按结构定位：目标大小类属于哪个 bin/run（同大小类的 region 连续、无内联 metadata）。
3. 选择原语：相邻 region 覆盖（heap feng shui）、run 头损坏或 chunk 头损坏（分别见关联卡）。

## PoC

无 PoC（本卡为结构/前置知识卡，原文为白皮书式文字与结构截图，无利用代码）。

## 变体与关联

- [[binary-pwn-heap-jemalloc-adjacent-region-overwrite-heap-feng-shui]]：相邻 region 覆盖 + 堆风水（本卡结构直接支撑）。
- [[binary-pwn-heap-jemalloc-run-header-corruption-malloc-previous-run]]：run 头损坏原语。
- [[binary-pwn-heap-jemalloc-chunk-header-corruption-new-arena-overlap]]：chunk 头损坏原语。
- [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]：从 JavaScript 操作 Firefox jemalloc 堆的堆喷与 unmask_jemalloc 工具。
- [[binary-pwn-heap-android-jemalloc-new-allocator-internals]]：jemalloc 5（Android 'new'）的 arena/extent/slab/tcache 结构，与本卡（chunk/run/bin 时代）布局不同，可对照。
- [[binary-pwn-browser-firefox-mozjemalloc-formdata-heap-grooming]]：较新 Firefox mozjemalloc 上用 FormData 做堆布局的现代案例。
- [[binary-pwn-heap-jemalloc-free-anywhere-in-chunk-whole-chunk-free-overlap]]：jemalloc 无 chunk 头、free 块内任意地址释放整块的 CTF 案例。

## 检测与防御

- 该卡是结构说明；利用面与缓解见各原语卡。现代 jemalloc/Firefox 已演进（mozjemalloc 的 size class/run recycling、随机 padding、堆喷缓解等），按版本对照。
