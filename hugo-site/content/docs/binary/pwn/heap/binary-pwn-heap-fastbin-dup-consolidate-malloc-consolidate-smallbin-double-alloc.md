---
id: binary-pwn-heap-fastbin-dup-consolidate-malloc-consolidate-smallbin-double-alloc
title: fastbin_dup_consolidate 双重分配：free 后 malloc(0x400) 触发 malloc_consolidate 把 fastbin 块归入 small bin，再次 free 同一块通过 fasttop 检查，同一 chunk 同时挂在 fastbin 与 smallbin，两次 malloc 返回同一地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: fastbin-dup-consolidate-malloc-consolidate-smallbin-double-alloc
tags:
- pwn
- heap
- glibc
- fastbin
- double-free
- malloc-consolidate
- smallbin
- arbitrary-alloc
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1443
  verified_at: '2026-12-20T22:39:14+08:00'
  notes: 已对照原文 0x04 fastbin_dup_consolidate 节与图07核对：p1/p2 malloc(0x40)、free(p1)、malloc(0x400) 触发 malloc_consolidate 后 fastbins 0x50 清空而 smallbins 0x50 出现 0x602000、再次 free(p1) 通过 fasttop 检查后 fastbin 与 smallbin 同挂、运行输出两次 malloc 同址 0x220a010；p2 prev_size=0x50/size=0x50 细节一致。原文未给 CVE/受影响版本（示例在 glibc_2.25 环境运行），卡片未写 affected_versions；无来源/作者名。
url: /docs/binary/pwn/heap/binary-pwn-heap-fastbin-dup-consolidate-malloc-consolidate-smallbin-double-alloc/
draft: false
kb_aliases:
- fastbin_dup_consolidate
- fastbin dup consolidate
- malloc_consolidate 绕过 double free
- fasttop 检查绕过
- smallbin 与 fastbin 双挂
- 同一 chunk 两次 malloc
---

## 一句话结论

对同一个 fastbin chunk 连续两次 `free` 会被 fasttop 检查拦下，但若先 `free(p1)`，再用 `malloc(0x400)` 这类大于 fastbin 范围的请求触发 `malloc_consolidate()` 把 p1 从 fastbin 取空整理进 unsorted bin（随后按大小归入 small bin），此时 fastbin 链首已空，再 `free(p1)` 就能通过检查；p1 同时挂在 fastbin 和 small bin，两次 `malloc(0x40)` 返回同一地址，得到两个指向同一内存块的指针（double allocation）。

## 原理

- **fastbin double-free 检查**：glibc `_int_free` 对 fastbin 的检查只比较「待释放块是否等于当前 fastbin 链表头」（`old == p` 时报 `double free or corruption (fasttop)`）。连续 `free(p1); free(p1);` 会被拦下。
- **malloc_consolidate**：请求大于 fastbin 范围的 chunk（示例 `malloc(0x400)`）时，`_int_malloc` 先调 `malloc_consolidate(av)`：遍历每条 fastbin 链并用 `atomic_exchange` 把链首取空，对取出的块做相邻合并后链入 unsorted bin。随后这次大请求在扫描 unsorted bin 时按大小把 p1 摘出归入 small bin（0x50 的 p1 落入 smallbins 0x50）。
- **第二次 free 通过检查**：consolidate 后 fastbin 0x50 链首已是 NULL，`free(p1)` 的 fasttop 比较不再命中，p1 被再次挂入 fastbin（`p1->fd = NULL`，fastbin 链首 = p1）；而 small bin 链表中 p1 仍在（p1 的 fd/bk 此时都还被 smallbin 链表引用）。同一块同时存在于两个 bin。
- **两次 malloc 返回同址**：先 `malloc(0x40)` 走 fastbin 路径直接返回 p1；再 `malloc(0x40)` 时 fastbin 已空，转走 small bin 路径，`victim = last(bin)` 取到仍挂在 smallbin 的 p1，检查 `bck->fd == victim` 成立后把 p1 摘下返回——同一地址被分配两次。
- **为什么能绕过**：fasttop 检查只保证「不是连续两次 free 同一块」，不保证块没有同时留在其它 bin 中；consolidate 清空 fastbin 链首使检查失效，而 smallbin 的链表指针未被第二次 free 覆盖（smallbin 用同一组 fd/bk 字段但 p1->bk 仍指向 bin 头）。
- **版本/前提**：这是无 tcache 的 glibc（如 2.25）下的经典示例；glibc ≥2.26 默认启用 tcache 时 `free(p1)` 先进 tcache，需要先填满/绕过 tcache 才轮到 fastbin 路径。p1 后面的相邻块必须处于已分配状态，否则 consolidate 会把 p1 向后合并成大块。

## 触发条件

- 目标 glibc 无 tcache（< 2.26）或对应 tcache bin 已满；存在 fastbin 范围的小块（示例 0x40 请求 → 0x50 块）。
- 程序允许对同一指针再次 `free`（UAF、free 后不置空、可重复触发 free 的接口），且 fastbin 检查是旧版 fasttop 检查。
- 能发起大于 fastbin 范围的 `malloc`（示例 0x400）触发 `malloc_consolidate`。
- p1 相邻的下一块 p2 在使用中，保证 p1 单独进 unsorted/small bin 而不是被合并。

## 利用步骤

1. `p1 = malloc(0x40); p2 = malloc(0x40);` 让 p1 后面有已分配的 p2。
2. `free(p1)` → p1 进入 0x50 fastbin（此时再 free(p1) 会被 `double free or corruption (fasttop)` 拦截）。
3. `p3 = malloc(0x400)` → 触发 `malloc_consolidate()`：p1 被从 fastbin 取空整理进 unsorted bin，随后归入 small bin 0x50；fastbin 0x50 链为空。
4. 再次 `free(p1)` → fastbin 链首为空，通过检查；p1 同时挂在 fastbin 0x50 与 smallbin 0x50。
5. 连续两次 `malloc(0x40)`：第一次从 fastbin 返回 p1，第二次从 smallbin 返回 p1，得到两个同址指针。
6. 用两个指针做重叠写/类型混淆，接后续利用（伪造 fd、改 chunk 头等）。

## PoC

```c
// fastbin_dup_consolidate 核心
void* p1 = malloc(0x40);
void* p2 = malloc(0x40);
free(p1);                  // p1 -> fastbin 0x50
void* p3 = malloc(0x400);  // 大请求触发 malloc_consolidate，p1 被移入 unsorted → small bin
free(p1);                  // fastbin 0x50 链首已空，通过 fasttop 检查，p1 双挂
printf("%p %p\n", malloc(0x40), malloc(0x40));  // 两次返回同一地址
```

调试观察（原文示例）：
- `malloc(0x400)` 后：`fastbins 0x50: 0x0`；`smallbins 0x50: 0x602000 ◂— 0x0`；p1 头 `0x602000 size=0x51 fd=bk=main_arena+152`，p2 的 `prev_size=0x50`、`size=0x50`（PREV_INUSE 被清）。
- 第二次 `free(p1)` 后：`fastbins 0x50: 0x602000` 与 `smallbins 0x50: 0x602000` 同时存在。
- 运行输出：`So we'will get it twice: 0x220a010 0x220a010`。

## 变体与关联

- 同族 double-free 绕过：[[binary-pwn-heap-fastbin-dup-bss-chunk-arbitrary-alloc]]（A→B→A 交替 free 绕过 fasttop 后把 fd 改到 .bss 假块做任意分配）；[[binary-pwn-heap-house-of-botcake-tcache-poison]]（填满 tcache + unsorted 合并绕过高版本 double free 检查）。
- 相关 consolidate 原语：[[binary-pwn-heap-malloc-consolidate-unlink-overlapping-via-malloc]]（malloc_consolidate 路径触发 unlink 造重叠）；[[binary-pwn-heap-topchunk-exhaustion-malloc-consolidate-fastbin-unsorted-libc-leak]]（耗尽 top 触发 consolidate 把 fastbin 块推进 unsorted bin 泄 libc）。
- 变体：触发 consolidate 的大请求大小可换（任何大于 fastbin 范围的请求均可）；glibc ≥2.26 需先处理 tcache；若持有多块可把 p1/p2 都推进 small bin 做多指针别名。
- 边界：新版本 glibc 增加 tcache key 检查、safe-linking（2.32+）等，本 trick 不直接成立；拿到 double allocation 后的升级（任意写/任意分配）取决于程序读写能力，需要搭配 fd 伪造或重叠块构造。

## 检测与防御

- 检测：同一 chunk 同时出现在 fastbins 与 smallbins；对同一指针的重复 free；程序日志/崩溃信息中的 double free 相关报错。
- 防御：free 后把指针置 NULL 并在使用前判空；升级 glibc 并启用 tcache 的 double-free key 检查、safe-linking（2.32+）；避免把同一指针暴露给可重复 free 的路径。
- 边界说明：该原语本身只给出双重分配，不直接等于任意写，需按目标程序的读写接口与 libc 版本继续构造。
