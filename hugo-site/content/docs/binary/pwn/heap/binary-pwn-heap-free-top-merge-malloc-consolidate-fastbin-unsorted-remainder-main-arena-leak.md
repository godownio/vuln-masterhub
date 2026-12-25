---
id: binary-pwn-heap-free-top-merge-malloc-consolidate-fastbin-unsorted-remainder-main-arena-leak
title: 只能读 0x60 ghost 块时不靠 fastbin 泄漏：free 0xb0 块与 top 合并、size 超 FASTBIN_CONSOLIDATION_THRESHOLD(0x10000) 触发 malloc_consolidate 把 ghost 归并进 unsorted bin，切割后 0x60 余块 fd/bk=main_arena，add_ghost 填 fd 后 printf 读出 libc
type: scenario
domain: binary
path: binary/pwn/heap
technique: free-top-merge-malloc-consolidate-fastbin-unsorted-main-arena-leak
tags:
- pwn
- glibc
- heap
- fastbin
- malloc-consolidate
- unsorted-bin
- main-arena
- libc-leak
- printf
- ghost
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1490
  verified_at: '2026-12-21T23:15:02+08:00'
  notes: 已对照原文全文与 gdb 截图核对：free 0xb0 块与 top 合并超 FASTBIN_CONSOLIDATION_THRESHOLD 触发 malloc_consolidate、切割后 0x60 余块 fd/bk=main_arena+88、add_ghost 覆写 fd 后 printf 泄 libc 的步骤与原文一致。
url: /docs/binary/pwn/heap/binary-pwn-heap-free-top-merge-malloc-consolidate-fastbin-unsorted-remainder-main-arena-leak/
draft: false
kb_aliases:
- fastbin 块泄不出 libc 改走 malloc_consolidate
- free 与 top 合并触发 malloc_consolidate
- FASTBIN_CONSOLIDATION_THRESHOLD 泄 libc
- unsorted 余块 main_arena 泄露
- ghost printf 泄 main_arena
- 0x60 unsorted 余块 fd/bk
---

## 一句话结论

能读的只有 0x60 的 ghost 块、free 它只进 fastbin（作为 fastbin 首块 `fd` 被置 0，`printf` 遇 0 立即截断，直接读不出东西）时，要泄 libc 需先让 fastbin 里的 ghost 归并进 unsorted bin：free 一个 0xb0 的 heap 块使它和 top chunk 合并，合并后 size 超过 `FASTBIN_CONSOLIDATION_THRESHOLD`（0x10000），`_int_free` 会调用 `malloc_consolidate` 清空 fastbin 并合并进 unsorted bin；再用 `new_heap` 从这块大 unsorted bin 切走一块，余下的 0x60 unsorted 余块 `fd`/`bk` 都是 `main_arena+88`，把 `add_ghost` 分配到余块上写入非零内容顶掉 `fd`，`watch_ghost` 的 printf 就会把 `bk`（main_arena 指针）打出来。

## 原理

- **直接 free ghost 为什么泄不出**：0x60 落在 fastbin 范围（idx=4, size=0x50 等）。free 进 fastbin 时 `_int_free` 会写 `p->fd = *fb`（该 fastbin 表头旧值，本 bin 为空时为 0），`fd` 字段被清零；ghost 的读原语是 printf("%s") 且无长度限制，遇 `\0` 立刻停 → 泄不出来（原文 gdb：fastbin idx=4 的 chunk，`0x...10: 0x0`、`0x...18: 0x737373...`）。
- **如何触发 malloc_consolidate**：glibc `_int_free` 在把块与 top chunk 合并后判断 `if ((unsigned long)(size) >= FASTBIN_CONSOLIDATION_THRESHOLD) { if (have_fastchunks(av)) malloc_consolidate(av); }`，其中 `FASTBIN_CONSOLIDATION_THRESHOLD = 0x10000`。free 一个紧邻 top chunk 的大 chunk（原文是 0xb0 的 heap_2，与 top 合并后 size 远大于 0x10000）就会走这一步：`malloc_consolidate` 把 fastbin 里的块逐个取下、与相邻空闲块合并、放进 unsorted bin。
- **合并后的状态**：ghost 原在 fastbin，free heap_0 / heap_2 后 consolidate 把 ghost 与相邻已 free 的 heap_0 等合并成一块大 unsorted bin（原文称「ghost + heap 0 合并」）。
- **切割余块的 main_arena 指针**：`new_heap("b")`（malloc 0xa8 → 0xb0）会从大 unsorted bin 前段切一块，剩下的 0x60 余块作为 unsorted bin 留在链表里，其 `fd` 和 `bk` 都指向 unsorted bin 头 `main_arena+88`（即 `main_arena+0x58`；原文 gdb 看到 `0x7ffff7dd1b78 <main_arena+88>`）。
- **读出**：再 `add_ghost(12345, "ssssssss")` 把 ghost 分配到这块 0x60 余块上；ghost 用户区前 8 字节（原 fd 所在）被写入非零字符串「填满 fd 的 8 个字节」，用户区后 8 字节保留原本的 `bk` = `main_arena+88` → `watch_ghost` 的 printf 从用户区开始打印，越过写入串后把 `bk` 打出来，得到 libc 基址。
- **为什么必须两个 heap**：第一次 `new_heap` 只切掉 0xb0，大块剩余的 0x60 才是含 main_arena 指针的 unsorted 余块；ghost 的 0x60 请求正好从这里分配。

## 触发条件

- 存在只能读 0x60（fastbin 范围）块的读原语（如 ghost + printf），且该块 free 后只进 fastbin。
- 能 free 到与 top chunk 相邻的堆块并使合并后 size ≥ `FASTBIN_CONSOLIDATION_THRESHOLD`（0x10000）；或能通过其它方式触发 `malloc_consolidate`。
- glibc 版本上 fastbin 与 unsorted bin 的既有行为（2.23 等）。
- 有一次 malloc 0xb0 切割大 unsorted bin 留下 0x60 余块的机会，且随后还能把 ghost 分到该余块上。

## 利用步骤

1. 初始化：`add_ghost(12345, "ssssssss")`，接着 `new_heap("b")`×3 得到 heap 0/1/2。
2. `remove_ghost()`：ghost 进 fastbin（此时 fd 被置 0，直接读不出）。
3. `del_heap(0)`；`del_heap(2)`：free 的 heap_2 与 top 合并，size > 0x10000 触发 `malloc_consolidate`，fastbin 清空、ghost 等归并进 unsorted bin。
4. `new_heap("b")`：从大 unsorted bin 切 0xb0，余下 0x60 unsorted 余块（fd=bk=main_arena+88）。
5. `add_ghost(12345, "ssssssss")`：分到余块，写入非零数据覆盖 fd 字段。
6. `watch_ghost()`：printf 打印出 bk = main_arena+88 → 算 libc 基址。

## PoC

```python
add_ghost(12345, b"ssssssss")
new_heap(b"b")        # heap 0
new_heap(b"b")        # heap 1
new_heap(b"b")        # heap 2
remove_ghost()        # ghost -> fastbin: fd 被置 0，printf 读不出
del_heap(0)
del_heap(2)           # heap2 与 top 合并，size >= 0x10000 -> malloc_consolidate -> 清空 fastbin 进 unsorted
new_heap(b"b")        # 切走 0xb0，余下 0x60 unsorted 余块（fd/bk = main_arena+88）
add_ghost(12345, b"ssssssss")   # 分到余块并写入非零内容顶掉 fd
watch_ghost()         # printf 打印 bk -> main_arena+88
```

- 原文 gdb 验证：ghost 用户区内存为 `0x7373737373737373`（"ssssssss"）紧跟 `0x00007ffff7dd1b78`（main_arena+88）；相邻 `x 0x7ffff7dd1b78` 显示 `0x5555557571c0`（堆上 chunk，顺带也能推 heap）。

## 变体与关联

- 关联：[[binary-pwn-heap-topchunk-exhaustion-malloc-consolidate-fastbin-unsorted-libc-leak]]（另一条触发 `malloc_consolidate` 的路径：把 top chunk 耗尽至不够分配，迫使 `use_top` 分支因 `have_fastchunks` 调 consolidate，再 UAF 读 main_arena）。
- 关联：[[binary-pwn-heap-uaf-unsorted-bin-libc-leak]]（常规 free 进 unsorted bin 的泄露）。
- 关联：[[binary-pwn-heap-two-unsorted-bin-double-link-bk-heap-leak]]（同篇下一步：构造两个 unsorted bin 泄 heap）。
- 变体：若 fastbin 非空时首块 fd 为 0，可换用非首块（fd 指向另一 fastbin 块 → 只能泄 heap）；要泄 libc 仍需 unsorted、largebin 等链到 main_arena 的 bin。

## 检测与防御

- 防御：对输出原语做长度限制（不让 printf("%s") 读越界/读残留指针）；不向未清零的堆块读数据。
- 防御：现代 glibc（2.32+）tcache 优先、fastbin 首块 fd 写入 `PROTECT_PTR` 等会改变细节，需按版本核对。
- 检测：fastbin 释放后紧接大块与 top 合并触发 `malloc_consolidate` 的调用序列；unsorted bin 余块立即被用户分配并打印出非零指针。
