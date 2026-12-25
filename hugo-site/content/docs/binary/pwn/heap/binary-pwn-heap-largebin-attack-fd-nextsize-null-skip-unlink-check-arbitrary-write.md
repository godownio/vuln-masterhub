---
id: binary-pwn-heap-largebin-attack-fd-nextsize-null-skip-unlink-check-arbitrary-write
title: glibc 2.23 largebin attack：置 fd_nextsize=NULL 跳过 unlink 的 corrupted double-linked list (not small) 检查，借 bk_nextsize 把 victim 堆地址写入任意地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: largebin-attack-fd-nextsize-null-unlink-check-bypass-arbitrary-write
tags:
- pwn
- heap
- glibc
- largebin
- large-bin-attack
- arbitrary-write
- bk-nextsize
- unlink
- check-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1329
  verified_at: '2026-12-16T18:33:59+08:00'
  notes: 已对照原文全文核对（无图片）：malloc_chunk 头偏移（fd_nextsize +0x20/bk_nextsize +0x28，p-16+32/p-16+40）、两版 C 代码（失败版与 fd_nextsize=NULL 绕过版）、malloc(0x500)/malloc(0x510) 尺寸与 free/malloc 顺序、&x-4 指针算术（&x-0x20）、unlink 宏 corrupted double-linked list (not small) 检查及 fd_nextsize!=NULL 守卫、pwndbg 调试数值（1297/1313 等）、运行输出 x:0→20276528 均与原文一致；原文仅提实验环境 glibc-2.23 与 2.26+ 需先绕 tcache，未给出受影响版本，未设置；dedup top 候选为自身，其余 largebin 卡为不同版本分支场景非重复。
url: /docs/binary/pwn/heap/binary-pwn-heap-largebin-attack-fd-nextsize-null-skip-unlink-check-arbitrary-write/
draft: false
kb_aliases:
- large bin attack fd_nextsize NULL
- corrupted double-linked list (not small) 绕过
- largebin attack 2.23
- bk_nextsize 任意地址写
- largebin 把堆地址写到栈变量
- fd_nextsize 置空绕过 unlink
---

## 一句话结论

glibc 2.23 的 largebin attack 可以把一个 victim 堆 chunk 的地址写到任意地址（通过篡改已在 largebin 中 chunk 的 `bk_nextsize`，在下次插入时执行 `victim->bk_nextsize->fd_nextsize = victim`）；直接改 `bk_nextsize` 虽能写成功，但随后 `malloc(0)` 等小请求会在 binmap 扫描中对该 largebin chunk 调 `unlink`，触发 `corrupted double-linked list (not small)` 完整性检查（`P->fd_nextsize->bk_nextsize != P || P->bk_nextsize->fd_nextsize != P`）；由于该检查被 `P->fd_nextsize != NULL` 守卫，把该 chunk 的 `fd_nextsize` 置 NULL 即可整体跳过 nextsize 检查，使此次任意写正常完成。

## 原理

- **malloc_chunk 与 largebin 的 nextsize 链**：chunk 空闲时除 `fd`/`bk` 双向链表外，large chunk 还使用 `fd_nextsize`/`bk_nextsize` 把不同大小的空闲块按大小顺序串起来（一般 `fd` 遍历方向由大到小），查找合适块时沿 `fd_nextsize` 跳跃而无需逐个遍历；`fd_nextsize`/`bk_nextsize` 位于 chunk 头偏移 +0x20/+0x28（用户指针 `p` 的 `p-16+32` / `p-16+40`）。
- **写点来源**：unsorted bin 中的大块在下一次 `malloc` 被遍历时按大小插入 largebin。插入时若 largebin 非空且待插入块（victim，此处为 q）与已有块（fwd，此处为 p）大小不等，走分支
  `victim->fd_nextsize = fwd; victim->bk_nextsize = fwd->bk_nextsize; fwd->bk_nextsize = victim; victim->bk_nextsize->fd_nextsize = victim;`
  最后一行以 `bk_nextsize` 指向处 +0x20 为落点写入 victim 地址。攻击者把 largebin 块的 `bk_nextsize` 改成 `target - 0x20`，即可把 victim 堆地址写到任意地址 `target`（示例中 `*(void **)(p - 16 + 40) = &x - 4`，`&x - 4` 是 `long long*` 指针算术，即字节地址 `&x - 0x20`，+0x20 后正好落在 `x`）。
- **为什么被完整性检查拦住**：`malloc(0)` 是极小请求，unsorted bin 里的 q 被塞进 largebin 后，`_int_malloc` 继续按 binmap 向后扫描到该 largebin，从中取块并调用 `unlink` 宏。对非 small 且 `P->fd_nextsize != NULL` 的 largebin chunk，宏里追加检查：
  `if (P->fd_nextsize->bk_nextsize != P || P->bk_nextsize->fd_nextsize != P) malloc_printerr("corrupted double-linked list (not small)");`
  此时 p 的 `fd_nextsize` 指向自身（该 bin 只有一个不同大小的块）、`bk_nextsize` 已变成 victim q（或攻击者目标），两个回指条件不可能同时成立，于是 glibc 报 `corrupted double-linked list (not small)` 终止；虽然 `x` 在检查前已被写入，但进程崩溃无法继续利用。
- **NULL 绕过**：检查整体写在 `if (!in_smallbin_range(chunksize_nomask(P)) && P->fd_nextsize != NULL) { ... }` 之内，`P->fd_nextsize == NULL` 时块代码根本不执行。把同一 largebin 块的 `fd_nextsize` 置 NULL（`*(void **)(p - 16 + 32) = NULL`）并保留 `bk_nextsize = target - 0x20`，插入时 `victim->bk_nextsize` 仍取到被篡改的 `bk_nextsize` 完成 `target` 写入，而 `unlink` 阶段因 `fd_nextsize == NULL` 跳过整个 nextsize 校验，`malloc` 正常返回，`x` 保持为 victim 堆地址（示例输出 `x : 20276528`）。
- **版本注意**：文章实验环境为 glibc-2.23；glibc 2.26+ 引入 tcache，需先绕过/填满 tcache 才会让 chunk 真正进入 unsorted/largebin（原文引用的同类检查代码见 glibc-2.27 malloc.c:1414，同样带 `fd_nextsize != NULL` 守卫）。

## 触发条件

- glibc 堆环境（文章实测 glibc-2.23；2.26+ 需先绕过 tcache 机制）。
- 具备改写已释放 large chunk 头字段（`fd_nextsize`、`bk_nextsize`）的原语，如 UAF 写、堆溢出、重叠 chunk edit 等。
- 能构造至少一个已在 largebin 的 chunk（p）与一个随后从 unsorted bin 插入同一 largebin 的更大 chunk（q），并保证二者位于同一 largebin 索引范围。
- 有一个可写的 8 字节目标地址 `target`（如栈上变量、全局变量、函数指针/长度字段等），`target - 0x20` 可由 `bk_nextsize` 表达；写入值为 victim 的堆地址（不能写任意常量）。
- 能触发一次 `malloc`（原文为 `malloc(0)` 小请求）使 unsorted 块被插入并走到 unlink 检查。

## 利用步骤

1. 分配并隔离：`p = malloc(0x500)`（chunk 0x510）、guard `malloc(0)`、`q = malloc(0x510)`（chunk 0x520）、guard `malloc(0)`，防止 free 时与 top/相邻块合并。
2. `free(p); free(q);` 两个大块进入 unsorted bin（顺序不可反：largebin 的插入/遍历顺序相关）。
3. `r = malloc(0x510)`：unsorted 从尾部（p）开始扫描，p（0x510）不足请求大小被归入 largebin，q（0x520）正好命中并返回给 r。
4. `free(r)`：q 重新进入 unsorted bin，等待下次分配时插入 largebin。
5. 改写 largebin 中的 p chunk 头部（`p - 16` 为 chunk 头）：
   - `put(p-16+32, NULL)` → `p->fd_nextsize = NULL`（绕过 nextsize 完整性检查）；
   - `put(p-16+40, target - 0x20)` → `p->bk_nextsize = target - 0x20`（原文 `&x - 4`）。
6. 触发 `malloc(0)`（任意小于 p size 的请求）：q 被插入 largebin 时执行 `victim->bk_nextsize->fd_nextsize = victim`，`*(target) = q 的堆地址`；随后 unlink 检查因 `fd_nextsize == NULL` 被跳过，程序不崩溃。
7. 读取目标验证：原文 `x` 从 0 变为 `20276528`（victim 堆 chunk 地址）；后续可把该“写堆地址”原语用于改 `global_max_fast`、`_IO_list_all`、`mp_.tcache_bins` 等目标。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>

int main()
{
    long long x = 0;
    char *p, *q, *r, *s;

    p = malloc(0x500);      // chunk size 0x510
    malloc(0);              // 防止合并
    q = malloc(0x510);      // chunk size 0x520
    malloc(0);              // 防止合并

    free(p);                // p -> unsorted
    free(q);                // q -> unsorted（large bin 遍历顺序，不能反）

    r = malloc(0x510);      // p 被归入 largebin，q 被返回给 r
    free(r);                // q 回到 unsorted bin

    fprintf(stderr, "x : %lld\n", x);   // 0

    *(void **)(p - 16 + 32) = NULL;     // p->fd_nextsize = NULL：跳过 nextsize 检查
    *(void **)(p - 16 + 40) = &x - 4;   // p->bk_nextsize = &x - 0x20（long long* 减法）

    s = malloc(0);          // 触发 q 插入 largebin：*(&x) = q 的堆地址

    fprintf(stderr, "x : %lld\n", x);   // 示例输出 20276528（victim 堆地址）
    return 0;
}
```

```text
# 关键偏移（64 位 malloc_chunk 头，p 为用户指针）
p - 16 + 0x00  prev_size
p - 16 + 0x08  size
p - 16 + 0x10  fd
p - 16 + 0x18  bk
p - 16 + 0x20  fd_nextsize   <- 置 NULL 跳过检查
p - 16 + 0x28  bk_nextsize   <- 设为 target - 0x20
写入：*(void **)(bk_nextsize + 0x20) = victim  即  *(target) = victim 堆地址
```

## 变体与关联

- **同族 largebin attack 版本/分支差异**：2.31 前 sorting insert 双写与 2.31+ 小者插入分支单写见 [[binary-pwn-heap-largebin-attack-version-diff-smaller-insert-bypass]]；2.31+ 中间插入分支新增的 `fwd->bk_nextsize->fd_nextsize == fwd` 与 `bck->fd == fwd` 检查见 [[binary-pwn-heap-largebin-attack-glibc231-middle-insert-checks]]。本卡聚焦的是 glibc 2.23 unlink 宏的 `corrupted double-linked list (not small)` 检查及其 `fd_nextsize != NULL` 守卫绕过，是该原语在旧版下被 unlink 校验打断时的专门绕法。
- **写入值受限**：写的是 victim 堆地址而非任意值；若目标需要写 `main_arena` 地址则用 unsorted bin attack（见 [[binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write]]）。
- **后续利用组合**：largebin attack 通常作为前置写原语，常见目标为 `global_max_fast`、`mp_.tcache_bins`、`_IO_list_all`，再配合 fastbin dup / tcache poisoning / House of Orange、House of Storm、House of Apple 等 FSOP 链（见 [[binary-pwn-heap-house-of-storm-unsorted-largebin-fake-chunk]]、[[binary-pwn-heap-house-of-orange-unsortedbin-io-list-all-fsop-system]]、[[binary-pwn-heap-largebin-io-list-all-wide-file-setcontext-orw]]）。
- **变体思路**：只要有办法让 `fd_nextsize` 为 NULL（或使 `in_smallbin_range(size)` 成立），即可跳过该 nextsize 回指校验；也可避免让 `malloc` 走到该 largebin 的 unlink 阶段（例如请求太大直接走别的 bin）来规避检查，按题目分配/请求尺寸选择路径。

## 检测与防御

- **检测**：堆调试日志/`malloc_printerr` 出现 `corrupted double-linked list (not small)`、`corrupted double-linked list`；largebin 中 chunk 的 `fd_nextsize == NULL` 但 `bk_nextsize` 指向栈/`.bss` 等非堆地址，或 `bk_nextsize`/`fd_nextsize` 回指不一致；已释放 large chunk 的 size 被改成与其他块不同的大小。
- **防御**：修复堆溢出/UAF/释放后可写等根因；升级 glibc（2.31+ 对 largebin 插入增加更多双向检查，2.32+ 启用 safe-linking 保护 tcache/fastbin 指针）；开启 `MALLOC_CHECK_`/ASan 等分配器完整性检查；CTF 中按版本适配 payload 并注意 `malloc` 请求大小会影响是否触发 unlink 检查。
