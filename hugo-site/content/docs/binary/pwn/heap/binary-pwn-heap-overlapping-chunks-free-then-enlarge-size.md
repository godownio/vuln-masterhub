---
id: binary-pwn-heap-overlapping-chunks-free-then-enlarge-size
title: Overlapping Chunks：free 进 unsorted 后再改大 chunk 的 size，按假 size 请求一次取回覆盖相邻在用 chunk 的重叠块
type: scenario
domain: binary
path: binary/pwn/heap
technique: overlapping-chunks-free-then-enlarge-size
tags:
- pwn
- heap
- glibc
- unsorted-bin
- chunk-overlap
- size-overwrite
- arbitrary-rw
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1428
  verified_at: '2026-12-20T14:26:17+08:00'
  notes: 已对照原文 0x09 overlapping_chunks 节核对：free(p2) 入 unsorted 后改 size 0x101->0x181、malloc(0x180-8) 精确匹配 nb=0x180 整块返回并覆盖 p3、p3 指针落入 p4 覆盖范围等调试 dump 与原文一致。未实机运行 PoC。
url: /docs/binary/pwn/heap/binary-pwn-heap-overlapping-chunks-free-then-enlarge-size/
draft: false
kb_aliases:
- Overlapping Chunks
- overlapping_chunks
- 已释放块改 size 造重叠
- unsorted 中改 chunk size
- 改大 freed chunk size 重叠下一块
- free 后改 size 重叠
---

## 一句话结论

`free(p2)` 让 0x100 chunk 进 unsorted bin 后，再用堆溢出去改它头部的 `size`（`0x101→0x181`）；随后按假 size 申请（`malloc(0x180-8)`，nb 正好 0x180），`_int_malloc` 从 unsorted 链取块时只信 chunk 头里的 `size`，且 `size == nb` 不分直接整块返回——于是新块 `p4` 覆盖了后面仍在用的 `p3`，`p4` 与 `p3` 两个指针指向同一段内存，形成双向任意读写。

## 原理

- **free 只按原始 size 入链**：`free(p2)` 时 p2 的 size 还是 0x101（0x100 chunk），进 unsorted bin，`fd/bk` 指向 main_arena。
- **入链后再改 size**：`*(p2-1) = 0x181` 把 size 字段改成 0x180（低 3 位标志保持：PREV_INUSE=1）。unsorted 链表的指针在 p2 用户区头部，不受影响；链表中没有任何机制回头核对 size 是否与入链时一致。
- **按假 size 取块**：`p4 = malloc(0x180-8)`，`request2size` 得 nb=0x180。`_int_malloc` 遍历 unsorted，读 `victim->size` 得 0x180，恰好 `size == nb`，走整块返回分支（`set_inuse_bit_at_offset(victim, size)` 后直接返回），不切割、不检查 `victim+size` 之外是否还在 p2 真实范围内。
- **跨到相邻块**：p2 真实只占 `[p2, p2+0x100)`，其后紧跟的 `p3`（0x80 chunk，含 p3 头与其用户区）全部落在 `p4` 的 0x180 用户区之内。`p4` 写入即改写 `p3` 的 chunk 头与内容（原文 `memset(p4,'4',0x178)` 后 `p3` 打印全为 '4'，`0x603280` 处 top 的 prev_size 也被写成 0x3434...）；反向 `memset(p3,'3',80)` 也同样改到 `p4` 的内容。
- **为什么成立**：unsorted bin 取块只信任 chunk 头里的 `size` 字段；`size==nb` 路径不做切割、不做范围校验，也不检查物理后继的 `prev_size` 是否一致。free 之后的 size 改写让分配器对 "p2 的跨度" 的认知从 0x100 放大到 0x180，把仍在使用的 p3 划进了 p2 的空闲区。
- **前提**：需要一个能在 free 之后改写 p2 头 size 的原语（如溢出前一 chunk 的 edit 不限长、或 UAF 编辑）；若 size 改大后落入 fastbin/tcache 区间或改回 fastbin 类别会触发对应检查。

## 触发条件

- 存在堆溢出/UAF 编辑原语，能在 `free` 之后改写已释放 chunk 的 size 字段。
- glibc 下该尺寸的 free 进入 unsorted bin（glibc 2.26+ 需目标尺寸 tcache 已满或不在 tcache 范围，否则被 tcache 截走；演示为无 tcache 的 2.23 风格堆）。
- 申请大小可控，能凑出与假 size 恰好相等的 nb（`size == nb` 才会整块返回；稍小的请求会走切割，稍大的请求取不到）。
- 相邻的在用 chunk（演示中的 p3）仍需被程序引用（用于后续利用），且其后的块（top 或 barrier）允许 `set_inuse_bit_at_offset` 写标志位。

## 利用步骤

1. 连续申请 `p1=malloc(0x100-8)`、`p2=malloc(0x100-8)`、`p3=malloc(0x80-8)`（chunk 0x100/0x100/0x80）。
2. `free(p2)`：p2 进 unsorted bin（fd/bk = main_arena+88）。
3. 改写 p2 的 size：`*(p2-1) = 0x181`（0x101 → 0x181，吞并 p3 的 0x80 跨度后仍落在 top 之前）。
4. `p4 = malloc(0x180-8)`：nb=0x180 与假 size 精确匹配，整块返回，`p4` 覆盖 p2+p3。
5. 对 `p4` 写即覆盖 `p3` 头与内容（可伪造 p3 的 size/数据）；对 `p3` 写也落在 p4 内，两个指针共享同一段内存。
6. 后续：借重叠改写 p3 的 size 做二次重叠、通过 p3 的 show 泄 unsorted 残留指针、或投毒 fd 打 hook。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

int main(void) {
    intptr_t *p1 = malloc(0x100 - 8);   // chunk 0x100
    intptr_t *p2 = malloc(0x100 - 8);   // chunk 0x100
    intptr_t *p3 = malloc(0x80 - 8);    // chunk 0x80

    free(p2);                           // p2 进 unsorted（此时 size 仍是 0x101）

    *(p2 - 1) = 0x181;                  // 改大已释放块 size：0x101 -> 0x181

    char *p4 = malloc(0x180 - 8);       // nb=0x180 == 假 size，整块返回（覆盖 p3）
    memset(p4, '4', 0x180 - 8);         // 覆写 p3 的 chunk 头与内容
    memset(p3, '3', 80);                // 反向也能通过 p3 改 p4（重叠双向）
    (void)p1;
    return 0;
}
```

说明：原文调试输出中 `free(p2)` 后 unsorted 的 victim 在 `0x603100`（size 0x101），改成 0x181 后 `p4=malloc(0x178)` 返回 `0x603110`，`p3` 指针 `0x603210` 落入 p4 覆盖范围。

## 变体与关联

- **与 Chunk Extend 的区别**：[[binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook]] 是 free 之前就改大 size、由 free 把假大块直接入 bin；本卡是 free（按原 size 入 unsorted）之后再改 size，利用取块时对 `victim->size` 的信任。[[binary-pwn-heap-chunk-extend-freed-order-overlap-format-string-fini-restart-onegadget]] 中"先 free 再改已释放块 size、malloc 大块取回重叠"的片段与本卡是同一原语。
- 关联：[[binary-pwn-heap-size-field-overlap-freehook-after-free-reuse]]（改 size 后 free）、[[binary-pwn-heap-glibc223-offbyone-size-extend-overlap-metadata-ptr-freehook]]（off-by-one 改 size）。
- 边界：假 size 太小取不回、太大越过 top 头部可能被 `malloc(): corrupted top size` 或后续异常拦下；2.26+ 需处理 tcache。

## 检测与防御

- 审计：edit/read 不限长、可写已释放 chunk 的堆溢出与 UAF 写；free 后指针未置空。
- 版本/加固：glibc 2.26+ 的 tcache（先截走 freed chunk）与 2.29+ 的 top/size 检查、2.32+ safe-linking；开启 FULL RELRO。
- 运行时：监控 unsorted chunk 的 size 与物理后继 `prev_size` 不一致、`malloc(): memory corruption` 类报错；对 free/edit 混合操作做堆快照 diff。
