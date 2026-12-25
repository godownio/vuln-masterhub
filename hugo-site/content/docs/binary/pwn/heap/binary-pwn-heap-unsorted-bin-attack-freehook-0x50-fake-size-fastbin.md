---
id: binary-pwn-heap-unsorted-bin-attack-freehook-0x50-fake-size-fastbin
title: unsorted bin attack 把 main_arena 指针写进 __free_hook-0x50 造出 p64(0x7f) 假 fastbin size：先劫 fastbin fd 再触发 unsorted 写入，最后 fastbin attack 改 __free_hook（避开会被清零的 _IO_stdfile_*_lock 区）
type: scenario
domain: binary
path: binary/pwn/heap
technique: unsorted-bin-attack-freehook-0x50-fake-size-fastbin-attack
tags:
- pwn
- heap
- glibc
- unsorted-bin
- unsorted-bin-attack
- fastbin-attack
- free-hook
- fake-size
- glibc-2.23
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1464
  verified_at: '2026-12-21T09:05:21+08:00'
  notes: 已对照原文「利用 unsorted bin attack 往 __free_hook 构造 size」节核对：*(bk+0x10)=main_arena unsorted 头、bk 设 __free_hook-0x50 使 0x7f 指针落到 __free_hook-0x40、__free_hook-0x30 起 0x30 字节 _IO_stdfile_*_lock 会被经常清零所以往上面一点、unsorted bin attack 后只能 fastbin/smallbin 分配因此顺序须为先劫 fastbin fd → 再触发 unsorted 写入 → 最后 fastbin attack 改 __free_hook，均与原文一致；fastbin_index(0x7f)=5 的推算正确。原文只给思路无完整 exp，卡片 PoC 已标注为伪代码。dedup 唯一 duplicate 为卡片自身，related 为其它 unsorted 应用/假 size 卡，非同链。未在本机复现。
url: /docs/binary/pwn/heap/binary-pwn-heap-unsorted-bin-attack-freehook-0x50-fake-size-fastbin/
draft: false
kb_aliases:
- free_hook 前构造 0x7f
- unsorted bin attack 构造 fastbin size
- _IO_stdfile_*_lock 清零区
- free_hook-0x50
- 无 libc 现有 0x7f 时用 unsorted 造 size
---

## 一句话结论

当 libc 里找不到现成能当 fastbin size 的 `0x7f` 值时，可用 unsorted bin attack 自己造：改 unsorted 块的 `bk = __free_hook - 0x50`，`_int_malloc` 拆链时执行 `bck->fd = unsorted_chunks(av)`，即把 `main_arena` 的地址（0x7f…）写进 `__free_hook - 0x40`，从而在 `__free_hook` 前面得到一个可作 fastbin size 的 `p64(0x7f)`，再用 fastbin attack 分配到 `__free_hook` 覆盖为 system/one_gadget。要点：(1) 不能写到 `__free_hook-0x30..__free_hook` 的 `_IO_stdfile_*_lock` 区（会被 stdio 锁操作经常清零），要往上一点（如 `__free_hook-0x50`）；(2) unsorted bin attack 后 unsorted 链被破坏、之后只能靠 fastbin/smallbin 分配——所以必须先劫持 fastbin fd 到目标，再触发 unsorted 写入，最后 fastbin attack。

## 原理

- unsorted bin 拆链代码（glibc 2.29 前无 `bck->fd == victim` 校验）：
  ```c
  bck = victim->bk;
  ...
  unsorted_chunks(av)->bk = bck;
  bck->fd = unsorted_chunks(av);     // *(bk + 0x10) = main_arena 的 unsorted bin 头地址
  ```
  即把 libc 地址（0x7f 开头）写到 `bk + 0x10`。
- fastbin attack 需要一个可写地址 `target`，使 `target + 8` 处的 qword 其 `fastbin_index(size)` 恰好等于请求的 fastbin 档位（如 0x70 档即 index 5，size 0x7f → index 5），再令某 fastbin 块的 fd = target，malloc 两次即可拿到 target 附近。
- 把 `bk` 设为 `__free_hook - 0x50`，写入点变成 `(__free_hook - 0x50) + 0x10 = __free_hook - 0x40` → 该处出现 0x7f… 指针，可作为 size 字段（对齐后 chunk 基址选在 `__free_hook - 0x48` 附近，size 字段落在 `__free_hook-0x40`），用户区覆盖到 `__free_hook`。
- **坑**：`__free_hook - 0x30` 开始的 0x30 字节是 `_IO_stdfile_*_lock`（stdio 文件结构锁），该内存会被 stdio 的锁操作频繁清零——如果把假 size 放在那里会被抹掉；所以原文明说'应该往上面一点'，如 `libc.symbols['__free_hook'] - 0x50`。
- **时序**：unsorted bin attack 执行后 unsorted 链表即被破坏（`unsorted_chunks->bk` 指向错位、下次走 unsorted 会崩），后续只能走 fastbin/smallbin 分配。因此顺序必须是：先劫持 fastbin 块的 fd 指向目标位置 → 再触发 unsorted bin attack 写入 0x7f → 最后 fastbin attack 分配出目标并改 `__free_hook`。

## 触发条件

- glibc 2.29 之前（unsorted bin attack 未加校验；且留有大块 unsorted 可被触发）。
- 有 UAF/堆写可修改 unsorted 块的 bk；也可控制 fam 块的 fd（fastbin 写原语）。
- 能发起对应 fastbin 档（如 0x70 → malloc(0x60)）的分配 ≥2 次。
- 已知 libc 基址与 `__free_hook` 偏移；目标 libc 里无更省事的现成 0x7f fastbin size 位置，或 `__malloc_hook-0x23` 附近不可用。

## 利用步骤

1. 先准备 fastbin 链：free 一个 0x70 档小块，用 UAF/写原语改其 `fd = target`（target 使 size 字段落在 `__free_hook-0x40` 附近）。
2. 准备一个 unsorted 块（大小 > fastbin，比如 0x90 或更大），把它的 `bk = __free_hook - 0x50`。
3. 触发一次会遍历 unsorted bin 的 malloc —— `bck->fd = unsorted_chunks(av)` 把 main_arena 地址写入 `__free_hook - 0x40`（0x7f…，可冒充 size）。
4. 执行 fastbin attack：连续 malloc(0x60) 两次，第一次弹原块并把 fastbin 头指向 fd（target），第二次返回 target 附近（用户指针 ≈ `__free_hook - 0x4x` 起）。
5. 在该分配上写 `__free_hook = system`（或 one_gadget），随后 free 内容为 `/bin/sh` 的块触发。

## PoC

```python
# 伪代码（原文给的是思路，无完整 exp）
# 1) 备用 unsorted 块 bk 指向 free_hook-0x50
unsorted_chunk.bk = libc_base + libc.symbols['__free_hook'] - 0x50

# 2) 先改好某 0x70 fastbin 块的 fd，指向可让 size 字段落在 __free_hook-0x40 的位置
#    （该地址在 __free_hook-0x40 处的 qword 此刻还没写入 0x7f，等 step3 之后再分配）
fastbin_0x70_chunk.fd = target_fake_chunk

# 3) 触发 unsorted bin 拆链：*(bk+0x10) = unsorted_chunks(av) -> __free_hook-0x40 出现 0x7f 指针
malloc_that_scans_unsorted()

# 4) fastbin attack：malloc(0x60) x2 -> 拿到 __free_hook 附近
p1 = malloc(0x60)
p2 = malloc(0x60)    # p2 指向 __free_hook 附近

# 5) write __free_hook
edit(p2, padding + p64(system))   # or one_gadget
free(chunk_with_binsh)
```

```text
# 原文注意事项
- __free_hook-0x30 起的 0x30 字节是 _IO_stdfile_*_lock 区，会被 stdio 锁操作常清零 -> 别放那里
- unsorted bin attack 之后 unsorted 链被破坏，之后只能 fastbin/smallbin 分配
  -> 顺序：先劫 fastbin fd -> 再 unsorted bin attack 写 size -> 最后 fastbin attack 改 __free_hook
- 原文例：bk 指向 libc.symbols['__free_hook'] - 0x50
```

## 变体与关联

- 另一条'自己构造 size'的路：fastbin 往 main_arena 构造 size（fd 改到 fastbinsY 相邻空项形成 0x5x 的假 size）→ 见 [[binary-pwn-heap-mainarena-fake-fastbin-topchunk-malloc-hook]]。
- 利用 libc 现成 0x7f（`__malloc_hook-0x23+8`）的经典 fastbin attack：见 [[binary-pwn-heap-fastbin-dup-malloc-hook-double-free-printerr-onegadget]] 等卡。
- 放大 global_max_fast 之后接 fake fastbin 打 free_hook 的变体：[[binary-pwn-heap-unsorted-bin-global-max-fast-bss-fake-fastbin-free-hook]]。
- 基础：[[binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write]]。

## 检测与防御

- 检测：unsorted 块的 `bk` 不在 main_arena 或堆内（指向 libc 其他位置，如 `__free_hook-0x50`）；`__free_hook` 邻近区域出现非正常 qword（0x7f… 指针）；fastbin 链的 `fd` 指向 libc 数据段；触发 `malloc(): memory corruption (fast)` / `free(): invalid pointer` 日志。
- 防御：升级 glibc（2.29+ 给 unsorted bin attack 加 `bck->fd == victim` 校验，2.34 移除 hooks）；减少 UAF/任意写；`full RELRO`、ASLR；对 hooks 所在段做只读/移除。
