---
id: binary-pwn-heap-two-unsorted-bin-double-link-bk-heap-leak
title: 构造两个 unsorted bin 互链泄 heap：在 |unsorted bin 0xb0|heap 1|unsorted bin 0x60|heap 2|top| 布局里后 free 的 0xb0 块让 0x60 块的 bk 指向上方堆上 unsorted 块，add_ghost 分到该 0x60 块写非零数据顶掉 fd 后 printf 读出堆地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: two-unsorted-bin-double-link-bk-heap-leak
tags:
- pwn
- glibc
- heap
- unsorted-bin
- heap-leak
- fd-bk
- ghost
- printf
- malloc-consolidate
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1490
  verified_at: '2026-12-21T23:15:05+08:00'
  notes: 已对照原文全文与堆布局图核对：两个 unsorted bin 互链使 0x60 块 bk 指向 0xb0 块、add_ghost 覆写 fd 后 printf 泄 heap 的步骤与原文一致。
url: /docs/binary/pwn/heap/binary-pwn-heap-two-unsorted-bin-double-link-bk-heap-leak/
draft: false
kb_aliases:
- 两个 unsorted bin 互链泄 heap
- unsorted bin 双向链表泄堆地址
- 单 unsorted bin 泄 libc 双 unsorted bin 泄 heap
- 0x60 unsorted 余块 bk 指向另一 unsorted chunk
- ghost 块 printf 泄 heap
- unsorted bin bk heap leak
---

## 一句话结论

当只能读 0x60 的 ghost 块、且单 unsorted bin 的 fd/bk 只给 main_arena（libc）时，要泄 heap 得让同一个 bin 里放两个 chunk：先造出 `|unsorted bin 0xb0|heap 1|unsorted bin 0x60|heap 2|top|` 的状态，两个 unsorted chunk 通过双向链表互链——后插入的 0xb0 块使 0x60 块的 `bk` 指向堆上那个 0xb0 unsorted 块；再 `add_ghost` 从 0x60 块分配出 ghost，写下非零数据顶掉 `fd`，`watch_ghost` 的 printf 就把 `bk`（堆地址）打出来。

## 原理

- **「bin 里只有一个 chunk」与「有多个 chunk」的区别**：glibc 2.23 的 unsorted bin 是双向循环链表，头是 `main_arena+88`。单个 chunk 时 `fd`/`bk` 都指 `main_arena`（只能泄 libc，见关联卡）；一个 bin 里有两个 chunk 时链表指针会指到同一 bin 的另一个 chunk（堆地址）。
- **插入顺序决定指向**：`_int_free` 把新释放的块插在 unsorted 链表头之后（`p->fd = bck->fd`(原首块)；`p->bk = bck`(链表头 main_arena)；`bck->fd = p`；原首块 `bk = p`）。所以先把 0x60 的块留在 unsorted 链表里、再把 0xb0 块 free 进 unsorted，0x60 块的 `bk` 就被写成 0xb0 块的堆地址（原文：「下面那个 unsorted bin 的 bk 指向上面那个 unsorted bin」）。
- **布局构造（原文 exp 片段）**：
  ```
  new_heap("b")   # heap 2
  remove_ghost()
  del_heap(0)
  del_heap(2)     # malloc consolidate：清理 fastbin -> unsorted，ghost + heap 0 合并
  new_heap("b")   # heap 0
  new_heap("b")   # heap 2
  # 此时：|unsorted bin 0xb0|heap 1|unsorted bin 0x60|heap 2|top chunk|
  del_heap(1)
  new_heap("b")   # heap 1
  del_heap(0)
  ```
- **拿到并读出**：`add_ghost`（0x60 请求）会拿到下面那个 0x60 的 unsorted 块——`_int_malloc` 找到尺寸相符的 unsorted 块后摘链返回，不清理用户区，原 `bk`（指向 0xb0 unsorted 块的堆地址）留在用户区第 2 个 qword；add_ghost 的 8 字节非零内容只盖住第 1 个 qword（fd），printf 打满第一段后越过它把 `bk` 打出 → 泄 heap。
- 原文补充了 malloc 的 bin 选择流程：先 fastbin/smallbin，不行就遍历 unsorted（能归入 smallbin/largebin 的归入，遇到尺寸精确匹配直接返回），再 smallbin/largebin best-fit；所以若不加 `del_heap(0)`，少量 unsorted chunk 会被先归入 smallbin（原文图示出现 small bin 0x50），而多一个 unsorted bin 时就会走进「双链互指」的形态。

## 触发条件

- 能读 0x60 ghost 块（无长度 printf），且此时已能拿到 libc 基址（前一步）。
- 能把两个 chunk 同时留在同一 unsorted bin 链表里（典型：unsorted bin 0xb0 + unsorted bin 0x60）。
- `add_ghost` 的 0x60 请求正好能从该 unsorted 块分配出来，且写入只覆盖 fd 不覆盖 bk。
- glibc 2.29 之前（unsorted bin 仍是双链，且摘链时不额外校验）。

## 利用步骤

1. `new_heap("b")`（heap 2）；`remove_ghost(); del_heap(0); del_heap(2)`（free heap2 与 top 合并触发 malloc_consolidate，fastbin 清空，ghost+heap0 入 unsorted）。
2. `new_heap("b")`（heap 0）；`new_heap("b")`（heap 2）→ `|unsorted bin 0xb0|heap 1|unsorted bin 0x60|heap 2|top|`。
3. `del_heap(1)`；`new_heap("b")`（heap 1）；`del_heap(0)` → 两个 unsorted bin 互链，0x60 块的 bk 指向 0xb0 块。
4. `add_ghost(...)` 从 0x60 的 unsorted 块分配，写入非零数据；`watch_ghost()` 打印 bk（堆地址）。

## PoC

```python
new_heap(b"b")   # heap 2
remove_ghost(); del_heap(0); del_heap(2)   # malloc_consolidate -> ghost+heap0 进 unsorted
new_heap(b"b")   # heap 0
new_heap(b"b")   # heap 2   # |unsorted bin 0xb0|heap 1|unsorted bin 0x60|heap 2|top|
del_heap(1)
new_heap(b"b")   # heap 1
del_heap(0)      # 0x60 unsorted 块的 bk 指向 0xb0 unsorted 块（堆地址）
add_ghost(12345, b"ssssssss")   # 从 0x60 unsorted 块分配并覆盖 fd
watch_ghost()    # printf 打出 bk -> heap 地址
```

- 原文称这步在 exp 里还有一个额外小处理（正文未展开）；`add_ghost` 用 8 字节非零内容避免 printf 提前截断。

## 变体与关联

- 关联：[[binary-pwn-heap-free-top-merge-malloc-consolidate-fastbin-unsorted-remainder-main-arena-leak]]（同篇上一步：单 unsorted 余块泄 libc）。
- 关联：[[binary-pwn-heap-no-uaf-heap-leak-tcache-fastbin-stale-fd]]（fastbin 链上拿 stale fd 泄 heap）。
- 变体：构造 3 个以上 unsorted chunk、或 smallbin/largebin 双链同样带堆指针；tcache 的 next 指针也是堆地址（2.32+ 需解 safe-linking）。
- 变体：也可用 free 顺序调换或小/大尺寸组合，让「被 add_ghost 拿到的那块」的 fd 或 bk 指向另一块；关键是利用双链在两个堆 chunk 之间的互指。

## 检测与防御

- 防御：对输出原语限长（不让 printf("%s") 读空终止之外的残留）；malloc 返回前不保证清零，信息泄露面靠「只输出用户写过的长度」来收敛。
- 防御：glibc 2.29+ 对 unsorted bin 摘链加 `bck->fd == victim` 校验，2.32+ tcache 指针保护会改变双链形态（但仍能用其它 bin 链表泄堆，需按版本看）。
- 检测：同一 bin 中出现两个以上 unsorted chunk 的异常布局、ghost 块用户区读出非本块写入的指针值。
