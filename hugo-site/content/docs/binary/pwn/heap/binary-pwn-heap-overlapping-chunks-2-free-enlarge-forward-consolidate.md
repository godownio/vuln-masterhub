---
id: binary-pwn-heap-overlapping-chunks-2-free-enlarge-forward-consolidate
title: Overlapping Chunks 2：free 前把 size 改大让 nextchunk 落到已释放邻居，free 时向后合并出覆盖中间在用 chunk 的大空闲块
type: scenario
domain: binary
path: binary/pwn/heap
technique: overlapping-chunks-free-enlarge-forward-consolidate
tags:
- pwn
- heap
- glibc
- unsorted-bin
- chunk-overlap
- size-overwrite
- consolidate
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1428
  verified_at: '2026-12-20T14:26:21+08:00'
  notes: 已对照原文 0x10 overlapping_chunks_2 节核对：free(p4) 后溢出把 p2 size 改为 0x7e1、free(p2) 按假 size 命中已释放 p4 向后合并出 0xbd0、p5.prev_size 变 0xbd0、malloc(2000) 切回 p6 与 p3 重叠，均与原文调试输出一致。未实机运行 PoC。
url: /docs/binary/pwn/heap/binary-pwn-heap-overlapping-chunks-2-free-enlarge-forward-consolidate/
draft: false
kb_aliases:
- Overlapping Chunks 2
- overlapping_chunks_2
- free 前改 size 向后合并
- 改大 size 吞并中间 chunk 合并
- prev_size 被 free 错误改写
- forward consolidation 重叠
---

## 一句话结论

先 `free(p4)` 留一个已释放邻居；再用堆溢出把 `p2` 的 `size` 改大为 `p2+p3` 的跨度（`0x3f1→0x7e1`），使分配器眼中 `next_chunk(p2)` 直接落到已释放的 `p4` 上。`free(p2)` 因此对 `p4` 做向后合并（unlink），拼出 `0xbd0` 的大 unsorted 块——把仍在使用中的 `p3` 一并吞进去；随后 `malloc(2000)` 从大块前段切回 `p2+p3` 区域，新块 `p6` 与 `p3` 重叠。

## 原理

- **布局**：连续申请 5 个 0x3e8 请求（chunk 0x3f0）的块 `p1..p5`，`p5` 为 barrier，防止 `p4` 释放后与 top 合并。
- **先 free 邻居**：`free(p4)` → p4（0x3f0）进 unsorted bin（fd/bk 指向 main_arena 或同 bin 的合法结点），`p5.prev_size` 被写成 0x3f0、PREV_INUSE 清掉。
- **改大 p2 的 size**：用 `p1` 的堆溢出写 `p2` 的 size 字段：`*(p1 + usable) = usable(p2) + usable(p3) + 0x10 + 1 = 0x7e1`，其中 `usable=0x3e8` 各两块，`0x10` 是两块 chunk 头（size_t*2），`1` 是 PREV_INUSE。0x7e0 的跨度恰好等于 `p2+p3` 两个 0x3f0 chunk，因此分配器认为 `next_chunk(p2) = p2 + 0x7e0 = p4`。
- **free(p2) 向后合并**：`_int_free` 读 `p2->size=0x7e0`，算出 nextchunk 为 p4；`inuse_bit_at_offset(p4, 0x3f0)` 看的是 p4 之后的 p5（在用，PREV_INUSE=1）→ nextinuse 为假 → `unlink(p4)` 通过（p4 是 unsorted 里的合法块，`chunksize(p4)=0x3f0 == prev_size(next_chunk(p4)=p5)=0x3f0`），合并 size = 0x7e0 + 0x3f0 = 0xbd0。新的大空闲块从 p2 起点一直覆盖到 p4 末尾，中间的 `p3` 仍在被引用却已被划进空闲块。free 结束后 `p5.prev_size` 从 0x3f0 变成 0xbd0（原文调试输出即此现象）。
- **大块切回重叠块**：`p6 = malloc(2000)`（0x7d0 请求 → nb 0x7e0）从 0xbd0 大块切走前 0x7e0（正好是 p2+p3 的区域）返回，剩余 0x3f0（p4 段）留在 unsorted。`p6` 的用户区与 `p3` 完全重叠。
- **为什么成立**：`free` 完全信任 chunk 头里的 `size` 来定位物理后继；把 size 改大到"下一个 chunk 恰好是已释放邻居"，就把本应独立的 p2 与 p4 强行合并，而位于跨度中间的 p3 没有参与任何检查，被一并吞并。合并时 unlink(p4) 的检查能通过，是因为 p4 是真正 free 过、链指针合法的块，且 p5 的 prev_size 仍是 free(p4) 写下的 0x3f0。
- **与普通 Chunk Extend 的差别**：Chunk Extend 改大 size 后 free，假大块直接进 unsorted（nextchunk 是在用块）；本卡改大后 nextchunk 命中已释放邻居，多走一步 forward consolidation（unlink 邻居 + 合并），合并出来的块比"chunk 自身 + 被吞块"还多一个 p4 的大小。

## 触发条件

- 堆溢出可改写相邻 chunk 的 `size` 字段（写到 8 字节 size 字段即可，原文用 4 字节写）。
- 能在改 size 之前先 `free` 下游邻居 chunk（p4），且 p4 的"下一个块"（p5）处于在用状态以阻止继续向前合并/入 top。
- 目标 glibc 版本无 tcache 截留（或对应 tcache bin 已满）：演示为无 tcache 的 2.23 风格堆；2.26+ 的 tcache 会直接收走 0x3f0 的 free 块而不合并，需先把该尺寸的 tcache 填满。
- 请求大小可控，能从合并出的大块里切出覆盖中间 chunk 的块（nb 不超过合并 size）。

## 利用步骤

1. 申请 5 个 0x3e8 请求的 chunk `p1..p5`，`p5` 作 barrier。
2. `free(p4)`：p4 进 unsorted（0x3f0），p5.prev_size=0x3f0。
3. 从 `p1` 溢出到 `p2` 的 size：写入 `0x7e1`（= 0x3e8+0x3e8+0x10+1，即 p2+p3 的 chunk 跨度 | PREV_INUSE）。
4. `free(p2)`：按假 size 找到 nextchunk=p4，unlink(p4) 后合并出 0xbd0 的 unsorted 大块，吞掉 `p3`；`p5.prev_size` 被改写为 0xbd0。
5. `p6 = malloc(2000)`（nb 0x7e0）：从 0xbd0 大块切走 p2+p3 段，`p6` 与 `p3` 重叠；剩余 0x3f0（p4 段）留在 unsorted。
6. 后续：通过 p6 改写 p3 的 size 做二次重叠/泄露，或借 p3 的引用读写 p6。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

int main(void) {
    size_t sz = 0x3e8;                    // 每块 chunk 0x3f0
    char *p1 = malloc(sz);
    char *p2 = malloc(sz);
    char *p3 = malloc(sz);
    char *p4 = malloc(sz);
    char *p5 = malloc(sz);                // barrier，防 p4 合并进 top

    free(p4);                             // p4 进 unsorted

    size_t r1 = malloc_usable_size(p1);   // 0x3e8
    size_t r2 = malloc_usable_size(p2);   // 0x3e8
    size_t r3 = malloc_usable_size(p3);   // 0x3e8
    // 溢出改 p2 size：p2+p3 跨度 0x7e0 | PREV_INUSE = 0x7e1
    *(size_t *)(p1 + r1) = r2 + r3 + 0x10 + 1;

    free(p2);                             // nextchunk 落到 freed p4，向后合并 -> 0xbd0（吞 p3）

    char *p6 = malloc(2000);              // nb 0x7e0，切回 p2+p3 段，与 p3 重叠
    memset(p6, '6', 0x7e0 - 0x10);
    (void)p3; (void)p5;
    return 0;
}
```

说明：原文各块请求为 0x3e8（chunk 0x3f0），写 size 的表达式为 `real_size_p2 + real_size_p3 + prev_in_use + sizeof(size_t)*2`，实测 `0x7e1`；`free(p2)` 后 `p5.prev_size` 由 0x3f0 变 0xbd0，`malloc(2000)` 后 unsorted 只剩 `0x603bd0`（size 0x3f1）的 p4 段。

## 变体与关联

- 与 [[binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook]]（Chunk Extend：改大 size 后 free 直接入 unsorted，不遇空闲邻居）相比多了一步 unlink 空闲邻居的向后合并；与 [[binary-pwn-heap-overlapping-chunks-free-then-enlarge-size]]（free 后再改 size）是同一族的另一种触发顺序。
- 相关：[[binary-pwn-heap-glibc228-offby-null-prev-size-unlink-overlap]]、[[binary-pwn-heap-malloc-consolidate-unlink-overlapping-via-malloc]]（借 unlink 合并造重叠的其它路线）。
- 边界：p4 的 nextchunk（p5）必须 PREV_INUSE=1 且未释放；p4 的 fd/bk 要合法通过 unlink 检查（所以必须由真实 free 产生）；假 size 必须正好让 nextchunk 落在 p4 起点。

## 检测与防御

- 审计：堆溢出写越界到相邻 chunk 头部 size 字段的编辑接口。
- 版本/加固：glibc 2.29+ 强化了 unlink / consolidate 一致性检查，2.26+ tcache 会截走小尺寸 free 块；使用 hardened allocator 或 FULL RELRO、ASLR。
- 运行时：free 后 unsorted 大块的跨度大于其内部所有 chunk 之和、`prev_size` 与物理前驱 size 不一致（2.29+ 会 `corrupted size vs. prev_size` 报错）；对连续 free 与溢出编辑序列做堆快照比对。
