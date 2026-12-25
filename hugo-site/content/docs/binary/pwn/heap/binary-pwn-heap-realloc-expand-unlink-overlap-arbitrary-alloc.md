---
id: binary-pwn-heap-realloc-expand-unlink-overlap-arbitrary-alloc
title: realloc 放大进入相邻空闲 chunk：_int_realloc 直接 unlink_chunk 造 overlapping，再分割实现任意地址申请
type: scenario
domain: binary
path: binary/pwn/heap
technique: realloc-expand-unlink-overlapping
tags:
- pwn
- heap
- glibc
- realloc
- unlink
- overlapping
- arbitrary-alloc
- glibc-2.29
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1037
  verified_at: '2026-12-10T10:30:09+08:00'
  notes: 已核对原文全文及关键图 34-40（其余为 realloc 基础语义 GDB 截图，正文已文字覆盖，受图片预算限制抽读）：_int_realloc 放大分支 unlink_chunk、fake chunk size 0x71/fd=bk 双向链检查、split remainder 覆盖后续 fd/bk 均与原文及图一致。修正步骤 2：fake chunk 位于相邻空闲块 q（chunk2）内而非 p 数据区，并明确需清除 chunk3 的 PREV_INUSE 位使 fake chunk 被视为空闲。无来源泄漏；原文为 glibc-2.29 源码分析，未标记受影响版本区间
url: /docs/binary/pwn/heap/binary-pwn-heap-realloc-expand-unlink-overlap-arbitrary-alloc/
draft: false
kb_aliases:
- _int_realloc unlink
- realloc 触发 unlink
- realloc overlapping
- 扩展进 unsorted chunk
- fake chunk unlink realloc
- realloc 任意地址申请
---

## 一句话结论

`_int_realloc` 在处理「放大请求且高地址相邻 chunk 处于空闲」时，会在 `next != top && !inuse(next) && oldsize+nextsize >= nb` 分支里**直接调用 `unlink_chunk(av, next)`**（unlink 前不再做额外的 size/prev_size 检查，文章称直到 glibc-2.40 仍如此）；只要借助 off-by-one/重叠写改写该空闲 chunk 的 size，并在其中伪造满足 `chunksize(p)==next->prev_size` 与 `fd->bk==p && bk->fd==p` 的 fake chunk，unlink 即可通过，随后 split 出的 remainder 会覆盖更后面 chunk 的 fd/bk 字段，形成 overlapping，最终实现任意地址申请 chunk / 改写 next 指针。

## 原理

- **realloc 放大路径**（glibc-2.29 `_int_realloc`）：
  ```c
  else if (next != av->top && !inuse (next) &&
           (unsigned long) (newsize = oldsize + nextsize) >= (unsigned long) (nb))
    {
      newp = oldp;
      unlink_chunk (av, next);   // 与 free 的合并路径相近，但此处直接 unlink
    }
  ```
  条件：待调整 chunk 的高地址相邻 chunk 必须是空闲块（如已 free 进 unsorted/tcache 的块），且 `oldsize + nextsize` 足够容纳 `nb`。
- **检查差异**：`_int_free` 合并前会先对 next 的大小/prev 字段做一致性检查，而 `_int_realloc` 走该分支时不做（文章核对到 glibc-2.40 仍无）；但 `unlink_chunk` 内部仍有两条硬检查：
  1. `chunksize(p) != prev_size(next)` → `malloc_printerr("corrupted size vs. prev_size")`；
  2. `fd->bk != p || bk->fd != p` → `corrupted double-linked list`（smallbin 范围还有 `fd->nextsize` 判定）。
  因此攻击者必须让被 unlink 的块（或其伪造替代块）满足这两条，才能让 realloc 自带 unlink 变成任意解链。
- **单指针题的现实约束**：正常 realloc 题目往往只有一个全局指针控制块，无法直接把已释放块的 fd/bk 写成合法双向链（tcache 中 fd/bk 通常不满足 unlink 检查）。文章的构造是在可编辑的 chunk2 内**伪造 fake chunk**（size 0x71，fd=bk=可控地址 0x4052d0），并修改 chunk1 的 size（0x81）使 `next = chunk1 + size` 正好落在 fake chunk 上；同时伪造 chunk3 的 prev_size/size 与 prev_inuse 位。free 后 realloc 放大 chunk1，`unlink_chunk` 解链的是 fake chunk，检查针对 fake chunk 全部通过。
- **overlapping 与任意地址申请**：unlink 成功后 `newsizes = oldsize+nextsize` 进入 split 流程，`remainder` 落在 fake chunk 之后并与下一块重叠；此后申请的 remainder 数据区可覆盖后续 chunk 的 fd/bk（next 字段），改写后再申请即把目标地址链入 tcache/fastbin，实现任意地址分配与写入。
- **为什么成立**：realloc 把「合并空闲 chunk」委托给 unlink_chunk，而 unlink 的校验基于被 unlink 块自身及其 next 的 prev_size——这些字段都在攻击者可控/可伪造的堆内存里；realloc 路径没有像 free 那样先做额外一致性检查，给了把「合并」变成「攻击者控制的解链」的空间。

## 触发条件

- 程序存在 `realloc(ptr, size)` 且 size 用户可控，可对某 chunk 发起放大请求；
- 该 chunk 高地址相邻块已释放且未被 tcache 收走/或处于 unsorted bin（`!inuse(next)`）；
- 攻击者能通过 off-by-one、重叠写或编辑已释放块，修改相邻空闲 chunk 的 size/prev_size/fd/bk，并在可控块内伪造 fake chunk；
- 目标 glibc 该路径的 unlink 校验未被补丁加强（文章称至 glibc-2.40 仍未在 unlink 前增加检查；后续版本以实际源码为准）；
- 若不是以 tcache/fastbin 收尾，还需要后续可申请的分配次数把重叠块转成任意地址写。

## 利用步骤

1. 构造三块布局：`p = malloc(0x50)`（待放大）、`q = malloc(0x88)`（free 进 unsorted bin 作为空闲相邻块）、`tmp = malloc(0x70)`（与 top 隔开）。
2. 修改 chunk1（p）的 size（0x61 → 0x81），并在相邻空闲块 q（chunk2）区域内伪造 fake chunk：fake chunk 头位于 chunk1 头 + 0x80（其数据区即 p + 0x80），size 0x71、fd=bk=可控地址（原文 0x4052d0），使 `chunk_at_offset(chunk1, 0x80)` 恰好指向该 fake chunk；同时伪造其 next（chunk3）的 prev_size=0x70、size 置 0x80（清除 PREV_INUSE 位，使 fake chunk 被视为空闲）。
3. `free(q)` 让相邻块进入 unsorted bin；`realloc(p, 0x80)` 触发 `_int_realloc` 放大分支 → `unlink_chunk(fake_chunk)` → 检查通过后 split。
4. 此时 remainder 与后续 chunk 重叠，用后续分配覆盖目标 chunk 的 fd/bk（next 指针），再把该地址链入 bin，申请得到任意地址的 chunk。
5. 按目标程序收尾：改写 __free_hook/__malloc_hook、IO 结构或返回地址（取决于版本与可写目标）。

## PoC

原文调试用触发代码（glibc-2.29）：

```c
p = malloc(0x50);      // 待调整 chunk1
q = malloc(0x88);      // 释放进入 unsorted bin
tmp = malloc(0x70);    // 与 top 隔开
long *ptr;
ptr = p - 0x8;  *ptr = 0x81;              // 改 chunk1 size
ptr = p + 0x60 + 0x20;
*(ptr-1) = 0x71;                          // fake chunk size
*(ptr)   = 0x4052d0;  *(ptr+1) = 0x4052d0; // fake chunk fd/bk
free(q);
ptr = tmp;
*(ptr-1) = 0x80;   // chunk3 size，chunk2 被释放可 unlink
*(ptr-2) = 0x70;   // chunk3 prev_size
q = realloc(p, 0x80); // 触发 unlink + split → overlapping
```

调试要点（原文截图 36-40）：断在 `_int_realloc` 调用 `unlink_chunk` 处，确认 `(newsize=oldsize+nextsize) >= nb`；`unlink_chunk` 的 `chunksize(p)==prev_size(next)` 与 `fd/bk` 双向链检查全部针对伪造块通过；split 后 remainder 覆盖后续 chunk 的 fd/bk，可将其改写为任意地址再申请。

## 变体与关联

- 变体：用 off-by-null 置相邻块 size/prev_inuse、配合 prev_size 伪造，代替 off-by-one/重叠写；用 fastbin dup 或 tcache poisoning 把重叠块转为任意分配。
- 关联：`binary-pwn-heap-malloc-consolidate-unlink-overlapping-via-malloc`（free/malloc 合并路径的 unlink overlapping，机制相近但触发函数与检查不同）；`binary-pwn-heap-tcache-stashing-unlink-largebin-fake-chunk-arbitrary-write` 等 stashing unlink 卡（largebin/smallbin 解链）；`binary-pwn-heap-calloc-tcache-overlap-realloc-hook-onegadget`（realloc_hook 收尾）。
- 边界：tcache 中的块被视作 inuse，若目标块在 tcache 则 realloc 不会走该 unlink 分支（本文例题因此先用 unsorted bin）；补丁版本/加固（safe-linking、unlink 校验加强）会使伪造检查失败。

## 检测与防御

- 程序侧：realloc 前校验 size 上限与关系、禁止 `read/write` 超过分配大小（off-by-one 是伪造入口）；指针使用后清空并加长度校验。
- 分配器侧：跟进 glibc 对 `_int_realloc` 合并路径的校验增强、unlink_chunk 校验与 safe-linking；必要时使用 hardened allocator（Scudo/jemalloc hardened/MTE）。
- 检测：堆调试日志/异常中出现 `corrupted size vs. prev_size`、`corrupted double-linked list` 前后伴随 realloc 调用；二进制中 `realloc` + 用户可控 size + 单指针全局 heap 变量的组合属高危审计模式。
