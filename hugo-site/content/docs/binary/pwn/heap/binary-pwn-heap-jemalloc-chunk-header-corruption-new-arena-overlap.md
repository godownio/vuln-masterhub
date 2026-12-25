---
id: binary-pwn-heap-jemalloc-chunk-header-corruption-new-arena-overlap
title: jemalloc chunk 头损坏：控制堆分配逼出新的 arena → 溢出前一 arena 最后一个 region（物理紧邻新 arena）改写 arena_chunk_t 头 → 在新 arena 的 region 上 free 后堆管理信息被改 → 下次 malloc 返回指向前一 arena 已分配空间的 region
type: scenario
domain: binary
path: binary/pwn/heap
technique: jemalloc-chunk-header-corruption-new-arena-overlap
tags:
- pwn
- heap
- jemalloc
- chunk-header
- arena
- metadata-corruption
- overflow
- malloc-primitive
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:02:33+08:00'
  notes: 已对照原文 Chunk Header Corruption 节核对：逼出新 arena→溢出前一 arena 最后 region 破坏 chunk 头→新 arena free 改堆管理信息→下次 malloc 指向前一 arena 的四步场景与原文一致；原文未给代码，未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-jemalloc-chunk-header-corruption-new-arena-overlap/
draft: false
kb_aliases:
- jemalloc chunk 头损坏
- arena_chunk_t 覆盖
- 逼出新 arena
- 溢出相邻 arena 边界
- chunk header corruption
- jemalloc arena 重叠
---

## 一句话结论

若攻击者能通过控制堆分配**强制目标应用分配一个新的 arena**，就可以在前一个 arena 的最后一个 region（物理上与新 arena 接壤的那个 region）触发溢出，破坏 chunk 头（`arena_chunk_t`）的 metadata；当应用在新 arena 的任何 region 上调用 `free()` 时，jemalloc 的堆管理信息会被改变；下一次 `malloc()` 会返回一个指向（刚好）**前一个 arena 已分配空间**的 region。

## 原理

- **原文的定位**：直接影响附近 arena 的概率很低，但内存泄漏、或通过连续的 bin 大小分配间接控制堆布局，可能使本节技术成为攻击者手里的有用工具。
- **场景四步**（原文）：
  1. 攻击者通过控制其堆分配，强制目标应用分配新的 arena；
  2. 在前一个 arena 的最后一个 region（物理上与新 arena 接壤的 region）中触发溢出，破坏 chunk 头的 metadata；
  3. 当应用在新分配 arena 的任何 region 上调用 `free()` 时，jemalloc 的堆管理信息会被更改；
  4. 在下一次 `malloc()` 时，分配器返回一个指向（刚好）前一个 arena 已分配空间的 region。
- **结构背景**：chunk 由 `arena_chunk_t` 描述（`arena_t *arena`、`rb_node link_dirty`、`ndirty`、动态大小的 `arena_chunk_map_t map[]` 等，见结构卡）；arena 通过 `chunks_dirty` 树等管理 chunk。arena 数量：单 CPU 1 个、SMP 下 2×/4× 核数（随变体），Firefox 版只有 1 个 arena（原文）；“逼出新 arena”需要目标处在多 arena 的配置或能触发新建 arena 的条件。
- **与另两个原语的区别**：相邻 region 覆盖打的是同 run 内的 victim region；run 头损坏打的是下一个 run 的 `arena_run_t`；本卡打的是紧邻 arena 边界的 chunk 头（`arena_chunk_t`），再借“在新 arena free”让堆管理信息改变。

## 触发条件

- 目标使用 jemalloc 且 arena 数 > 1（SMP 下多 arena），或存在内存泄漏/受控分配序列能逼分配器新建 arena。
- 能从“前一个 arena 的最后一个 region”越界写出去（溢出写穿到紧邻的 chunk 头）。
- 之后能在新 arena 的 region 上触发 free，并再次 malloc。

## 利用步骤

1. 控制分配序列，逼目标分配新的 arena。
2. 定位前一 arena 的最后一个 region（紧邻新 arena 的位置），在此触发溢出覆盖 chunk 头 metadata。
3. 在新 arena 的任一 region 上调用 free()（堆管理信息被改）。
4. 下一次 malloc() → 返回指向前一 arena 已分配空间的 region。
5. 依目标程序用这个错位 region 做后续读写（原文未给具体 payload）。

## PoC

无 PoC（原文 Primitive 节为文字描述，未给代码）。

## 变体与关联

- [[binary-pwn-heap-jemalloc-architecture-chunk-arena-run-region-bin-internals]]：chunk/arena 结构（前置；含 arena 数量说明）。
- [[binary-pwn-heap-jemalloc-adjacent-region-overwrite-heap-feng-shui]]：同 run 相邻 region 覆盖 + 堆风水。
- [[binary-pwn-heap-jemalloc-run-header-corruption-malloc-previous-run]]：run 头损坏原语。
- [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]：Firefox 的堆喷与 unmask_jemalloc。
- 变体：原文的“连续 bin 大小分配间接控制堆布局”“内存泄漏”都是让该原语可用的前置手段。

## 检测与防御

- 前提较苛刻（多 arena / 逼出新 arena / 溢出跨 arena 边界），原文亦承认直接命中的概率低。
- 缓解同其他 jemalloc 原语（随机化、ASLR/DEP 下需泄漏）；调试可用 unmask_jemalloc 的 jechunks/jearenas 观察 chunk 头与 arena 边界。
