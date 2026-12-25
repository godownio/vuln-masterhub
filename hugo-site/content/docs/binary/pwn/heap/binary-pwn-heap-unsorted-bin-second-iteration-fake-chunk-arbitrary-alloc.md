---
id: binary-pwn-heap-unsorted-bin-second-iteration-fake-chunk-arbitrary-alloc
title: unsorted bin attack 二段遍历取伪块：bk 指向目标-0x10 且目标-8 放假 size，一次 malloc 同时写 main_arena 并返回目标地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: unsorted-bin-second-iteration-fake-victim-arbitrary-alloc
tags:
- pwn
- heap
- glibc
- unsorted-bin
- arbitrary-write
- malloc-hook
- one-gadget
- fastbin
- overlapping-chunk
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1212
  verified_at: '2026-12-14T04:24:02+08:00'
  notes: 已对照原文与全部4张图片核对：unsorted bin 取出循环第二轮取 bk 指向的伪块、目标-8 假 size 0xa1 精确匹配、目标+8 放可写 bss 地址，一次 malloc 既写 main_arena+88 又返回 __malloc_hook，与原文预期解一致；glibc 2.23 为演示环境版本，未填 affected_versions；one_gadget 最终触发未在原文展示，confidence medium 合理。
url: /docs/binary/pwn/heap/binary-pwn-heap-unsorted-bin-second-iteration-fake-chunk-arbitrary-alloc/
draft: false
kb_aliases:
- unsorted bin 二段遍历
- 伪造 unsorted victim 返回任意地址
- 无 edit 直取 __malloc_hook
- unsorted bin 返回伪块
- malloc 返回 __malloc_hook
---

## 一句话结论

glibc 2.23 的 unsorted bin 取出是一个循环：第一轮对真实 victim 执行 `bck->fd = unsorted_chunks(av)` 并把 bin 的 bk 改成 `bck`；若把 `victim->bk` 设为 `目标-0x10`，并在 `目标-8` 布置与请求 `nb` 精确匹配的假 size、在 `目标+8` 放一个可写地址，则第二轮循环会把该伪块当作 victim，`size == nb` 成立直接返回 `chunk2mem(伪块) = 目标`——一次 `malloc` 既完成 unsorted bin attack 的 main_arena 指针写入，又把目标地址（如 `__malloc_hook`）作为用户指针返回，无需 edit 功能即可对 hook 做部分覆写。

## 原理

- **unsorted bin 取出循环**：`while ((victim = unsorted_chunks(av)->bk) != unsorted_chunks(av))` 每轮先 `bck = victim->bk`，检查 `victim->size`，然后执行解链 `unsorted_chunks(av)->bk = bck; bck->fd = unsorted_chunks(av);`（这一步即 unsorted bin attack 的写入点），随后按 size 判断：精确匹配则返回，否则链入 small/large bin 并继续循环（`victim` 变为新的 `unsorted_chunks(av)->bk`，即上一轮的 `bck`）。
- **第一轮**：真实 victim（如 0x90 的块）size 与请求 `nb=0xa0` 不匹配，但解链写入已经发生；由于 `victim->bk` 被改成 `目标-0x10`，`bck->fd` 的写入落在 `(目标-0x10)+0x10 = 目标`，把 `unsorted_chunks(av)`（main_arena 指针）写入目标；同时 bin 的 bk 被置为 `目标-0x10`。
- **第二轮**：循环重新取 `victim = unsorted_chunks(av)->bk = 目标-0x10`，读取其 size 字段（位于 `目标-8`）。若该处被布置为 `nb|1`（如请求 0xa0 时放 0xa1），`chunksize == nb` 精确匹配，`set_inuse_bit_at_offset` 后返回 `chunk2mem(victim) = 目标`。第二轮同样执行 `bck = victim->bk`（即 `目标+8` 处内容）并 `bck->fd = unsorted_chunks(av)`，所以 `目标+8` 必须指向一个可写地址（如 .bss），让这次写落到无害处。
- **为什么有价值**：经典 unsorted bin attack 只写一个不可控的 main_arena 指针；本技巧利用同一循环的下一轮，把「写」和「任意地址分配」合并到一次 malloc 中，在程序没有 edit 功能、无法先分配再修改的场景下直接取得目标地址的写权限（典型目标 `__malloc_hook`，随后部分覆写为 one_gadget）。
- **版本边界**：glibc 2.29 起 unsorted bin 取出路径加入 `bck->fd == victim` 等校验，bk 被篡改会直接报错；本技巧适用于 2.29 之前（文中环境为 2.23）。

## 触发条件

- glibc < 2.29（无 unsorted bin 解链完整性校验）。
- 能修改一个已进入 unsorted bin 的 chunk 的 `bk`（UAF/堆溢出/overlapping chunk 均可）。
- 目标地址 `目标-8` 可布置假 size 且值等于本次请求的 `nb|1`；`目标+8` 可写（放置可写地址）。
- 目标地址本身是希望取得写权限的位置（如 `__malloc_hook`），且其后的 0x10 偏移语义可接受（第二轮会向 `目标+8` 指向处写 main_arena 指针）。
- 能触发一次请求大小与假 size 匹配的 malloc。

## 利用步骤

1. 准备一个进入 unsorted bin 的 victim（free 一个非 fastbin 大小、不与 top 相邻的块），并保持可改写其 bk 的原语（如 overlapping chunk 或 UAF）。
2. 通过前置的 fastbin attack/overlapping 分配取得目标附近的写能力：在 `目标-8` 写假 size（如 `p64(0xa1)`）、在 `目标+8` 写可写地址（如 .bss），并把 `victim->bk` 改为 `目标-0x10`。
3. 触发 `malloc(0xa0)`：第一轮对真实 victim 解链，把 main_arena 指针写入 `目标`（如 `__malloc_hook` 被写成 main_arena 地址）；循环继续，第二轮把伪块当作 victim，size 0xa0 精确匹配，返回 `目标` 作为用户指针。
4. 对返回的 `目标` 做部分覆写（如把 `__malloc_hook` 的低 2–3 字节改成 one_gadget/system）。
5. 触发下一次 malloc 调用 hook 拿 shell（原文止于取得 hook 并部分覆写，最终触发为常规步骤）。

## PoC

```python
# 目标：一次 malloc(0xa0) 让 __malloc_hook 被写 main_arena 并被返回
# 前置：已通过 fastbin/overlapping 在 __malloc_hook-8 写入 0xa1、在 __malloc_hook+8 写入可写 bss 地址
#       （原文通过 fastbin dup 先分配到 __malloc_hook-0x23，从其用户区偏移写入上述字段）
edit(ub_idx, b"\x00"*0x10 + p64(0) + p64(0x91) + p64(0) + p64(malloc_hook - 0x10))

malloc(0xa0)            # 第一轮写 main_arena -> __malloc_hook；第二轮返回 __malloc_hook
write(malloc_hook, p16(one_gadget & 0xffff))   # 部分覆写
malloc(0x10)            # 触发 __malloc_hook -> one_gadget
```

说明：原文环境为 glibc 2.23，程序仅 add/delete/show，无 edit；通过 fastbin attack 把 0x30 chunk 的 size 改为 0x141 造 overlapping，借重叠改 unsorted victim 的 size/bk，并在 fastbin 分配到的 `__malloc_hook-0x23` 块中布置假 size 与可写地址。偏移与 one_gadget 按目标 libc 核对。

## 变体与关联

- **基础原语**：只写 main_arena 指针、不返回伪块的用法见 [[binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write]]；本卡是其「第二轮遍历返回伪块」的扩展。
- **House of Roman 对比**：House of Roman 用 fastbin 把链引到 `__malloc_hook-0x23` 取得 hook 写权限（见 [[binary-pwn-heap-house-of-roman-fastbin-unsortedbin-malloc-hook-bruteforce]]）；本卡在无 edit、无法反复分配 hook 块时，用 unsorted 循环第二轮直接把 hook 返回。
- **变体**：假 size 可以匹配任意请求，目标不限于 `__malloc_hook`（如 `_IO_list_all`、函数指针、栈上地址，只要目标-8 可控、目标+8 可写）。
- **边界**：2.29+ 校验使 bk 篡改失败；目标+8 不可写或假 size 与请求不匹配时第二轮会继续按 size 分链，不会返回目标。

## 检测与防御

- 检测：unsorted bin 出现 `[corrupted]`、bin 的 bk 指向 libc/非堆地址；`__malloc_hook` 等敏感地址在 malloc 后被写入 main_arena 指针；随后被部分覆写为 one_gadget 特征字节。
- 防御：升级 glibc 2.29+（解链校验）、2.34+（移除 hooks）；修复堆溢出/UAF；对敏感全局指针做完整性检查。
