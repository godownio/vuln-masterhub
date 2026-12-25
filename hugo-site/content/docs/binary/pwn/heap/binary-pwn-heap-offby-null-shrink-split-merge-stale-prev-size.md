---
id: binary-pwn-heap-offby-null-shrink-split-merge-stale-prev-size
title: 不可控 prev_size 的 off-by-null（glibc < 2.29）：清零缩小已释放大 chunk 的 size 并切割分配，借残留 prev_size 合并出覆盖内部已分配块的大 unsorted chunk
type: scenario
domain: binary
path: binary/pwn/heap
technique: offby-null-shrink-split-merge-stale-prev-size
tags:
- pwn
- heap
- glibc-2.23
- off-by-null
- unsorted-bin
- prev-size
- shrink
- overlap
- uaf
cve: []
severity: high
confidence: medium
affected_versions: glibc < 2.29（原文：自 glibc-2.29 起 consolidate backward 加入 chunksize(p)!=prevsize 检查，本方法失效）
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T11:00:59+08:00'
  notes: 已对照原文方法二段落与图 05-09 核对：free(1) 后 chunk2 遗留 prev_size=0x410/PREV_INUSE=0、edit(0) 把 chunk1 size 0x411→0x400、按 0x200/0x20/0x1c0/0x20 合计 0x400 切割、free(4) 提供 fd/bk、free(2) 按残留 prev_size 合并 0x710、free(6) 内部 0x1c0 块再入 unsorted 的双重归属均与代码/截图一致（图 09 的 unsorted 链 0x...3240→0x...3020→main_arena 为实证）；0x10 会计空洞分析成立；affected_versions 按原文 glibc<2.29 口径正确；已将版本 tag 按原文 2.23 环境修正。原文“free掉chunk0”为笔误，卡内已注明
url: /docs/binary/pwn/heap/binary-pwn-heap-offby-null-shrink-split-merge-stale-prev-size/
draft: false
kb_aliases:
- 不可控 prev_size off-by-null
- shrink-split-merge 堆利用
- 低版本 off-by-null 方法二
- 残留 prev_size 合并
- 内部 chunk 双重归属
- off-by-null 缩小 chunk
---

## 一句话结论

当 off-by-null 只能清掉下一个 chunk 的 size 低字节、**无法控制 prev_size** 时，可以先把一个已释放的大 chunk 的 size 从 `0x411` 缩小成 `0x400`，再把缩小后的区域整段切割成若干已分配块；由于缩小前 `free` 已在物理后继 chunk 上写好残留的 `prev_size=0x410`、清掉其 PREV_INUSE，之后 `free` 这个后继 chunk 会按残留 `prev_size` 回退合并出 `0x710` 的大 unsorted chunk——而切割出的若干块仍“分配中”并落在该大块内部，形成重叠/UAF。

## 原理

- **写入点**：`free(chunk1)` 后，用前一个 chunk 的 1 字节溢出写（`edit(0, b'a'*0x18 + p8(0))`）把 chunk1 的 size 从 `0x411` 改成 `0x400`——只清低字节，`prev_size` 不参与、因此不需要控制它。
- **free 时已留下的现场**：`free(chunk1)` 时 `_int_free` 会在物理后继 chunk2 上写 `chunk2->prev_size = 0x410` 并清除 `chunk2` 的 PREV_INUSE。**这个现场在后续把 chunk1 的 size 改小后依然保留**（改 size 只是烧掉了本 chunk 的 size 字段，不影响 chunk2 上的 prev_size/foot）。
- **切割**：把逻辑大小变成 `0x400` 的空闲 chunk 依次分配走：`add(4,0x1f0)`、`add(5,0x10)`、`add(6,0x1b0)`、`add(7,0x10)`（chunk 大小 0x200/0x20/0x1c0/0x20，合计正好 0x400）。其中 5、7 是 0x20 的“隔离块”，防止自由块与相邻块合并。
- **合并时的不一致**：真实 chunk1 跨度为 `0x410`，但分配器只认 `0x400`——最后一块（7）止于 `chunk1_start+0x400`，与真实 chunk2（位于 `chunk1_start+0x410`）之间留下 0x10 字节的“会计空洞”；而 chunk2 上的 `prev_size=0x410` 指向的仍是旧起点，两侧对“前驱块大小”的认知不一致。
- **触发合并**：`free(4)` 把切割出的第一块（0x200）放进 unsorted（其 fd/bk 指向 unsorted 链）；`free(2)` 时 chunk2 的 PREV_INUSE 仍为 0、`prev_size=0x410`，consolidate backward 回退到 `chunk1_start`，把“大小”算成 `0x300+0x410=0x710`，并 `unlink_chunk(chunk1_start)`——借的正是刚 free 的块 4 的合法 fd/bk 通过 unlink 检查。合并结果是一块从 `chunk1_start` 起、覆盖 `0x710` 的 unsorted chunk。
- **双重归属**：这块 `0x710` 的“内部”仍包含分配中的 5（0x20）、6（0x1c0）、7（0x20）。随后 `free(6)` 时，chunk6 前后都是已分配的隔离块、不会与邻居合并，正常进入 unsorted——于是同一段内存既在大 unsorted 块内、又作为独立 0x1c0 块挂在 unsorted，形成稳定的 UAF/overlap 原语（截图中 unsorted 链上出现大块与内部 0x1c0 块并存）。
- **为什么低版本才成立**：glibc ≥ 2.29 的 consolidate backward 增加了 `if (chunksize(p) != prevsize) malloc_printerr("corrupted size vs. prev_size")`。此处 `chunksize(chunk1_start)` 因切割已不是空闲块头（或被覆盖），`prev_size=0x410` 也与实际前驱不符，会直接报错退出。

## 触发条件

- 存在 off-by-null（或单字节写 0）能改到下一个 chunk 的 size 低字节，且**无法控制 prev_size**（常见于 `read` 后补 `\0` 的 add/edit）。
- glibc < 2.29（consolidate backward 无 `chunksize(p) != prevsize` 检查）。
- 目标 chunk 已释放（进 unsorted）后再被改 size；后续能按缩小后的大小整段申请走并保留至少一个“内部块”处于分配状态。
- 后继 chunk 的 prev_size/PREV_INUSE 是 `free` 自动写入的残留值，未被中间任何操作（如对 chunk2 的 edit）改写。
- 需最后的 `free(chunk1_start)` 处有可用的 fd/bk——本例先 `free` 切割出的第一块进 unsorted 提供合法链指针。

## 利用步骤

1. 布局：`add(0,0x18)`（溢出源）、`add(1,0x408)`（被改 size 的大块）、`add(2,0x2f0)`（合并的目标后继）、`add(3,0x20)`（隔 top）。
2. `free(1)` 让 chunk2 获得 `prev_size=0x410`、PREV_INUSE=0；随后用 chunk0 的 1 字节溢出把 chunk1 的 size 清成 `0x400`。
3. 把 `0x400` 整段切成多块：`add(4,0x1f0)`、`add(5,0x10)`、`add(6,0x1b0)`、`add(7,0x10)`（5/7 为隔离块）。
4. `free(4)`（提供 unlink 用的 fd/bk）→ `free(2)`（按残留 prev_size 合并成 0x710 大块），此时 5/6/7 仍分配且被大块覆盖。
5. `free(6)`（内部隔离的 0x1c0 块）进 unsorted，得到“大块内嵌独立块”的双重归属；此后可从大 unsorted 块切出与 5/6/7 重叠的块，做任意写/泄露。
6. 后续按常规 unsorted/tcache 路线推进（overlap 写 tcache fd、泄 libc 后打 hook 等）。

## PoC

```python
add(0, 0x18)
add(1, 0x408)
add(2, 0x2f0)
add(3, 0x20)          # 隔 top

free(1)               # chunk2 得到 prev_size=0x410 且 PREV_INUSE=0
edit(0, b'a'*0x18 + p8(0))   # off-by-null：chunk1 size 0x411 -> 0x400

add(4, 0x1f0)         # 0x200
add(5, 0x10)          # 0x20  隔离
add(6, 0x1f0 - 0x40)  # 0x1c0
add(7, 0x10)          # 0x20  隔离（合计 0x400）

free(4)               # 进 unsorted，提供 fd/bk
free(2)               # 按残留 prev_size=0x410 回退合并 -> 0x710 大块（覆盖 5/6/7）
free(6)               # 内部 0x1c0 块再入 unsorted：双重归属/overlap
```

说明：原文标注“free 掉 chunk0”为笔误，代码与截图显示实际是 `free(1)`、由 chunk0 做 1 字节溢出；图 07 属另一轮尺寸测试截图。本卡未本机复跑，偏移随 libc 版本不同。

## 变体与关联

- **方法一族**：[[binary-pwn-heap-glibc228-offby-null-prev-size-unlink-overlap]] 是“可伪造 prev_size 指向更早的自由块”的路线（直接 unlink 合并）；本卡是“prev_size 不可控时”的路线（shrink-split-merge），两者都以 ≤2.28 缺少 `chunksize(p)!=prevsize` 检查为前提，但利用构造完全不同。
- **高版本变体**：glibc ≥ 2.29 需要泄露堆地址后改用 unlink/House of Einherjar 伪造 fd/bk 的思路；2.31+ 还需处理 tcache 检查。
- **触发形态变体**：单字节写 0 不限于 add 的 `\0` 补齐，任何能清 size 低字节的越界写都可替换；切割用的 0x20 隔离块只是为防止 consolidition 连带 top，大小可调。
- 边界：若程序的 edit 能改写 chunk2 的 prev_size（可控 prev_size 场景），直接用方法一更短；若 size 被清后低字节变化不止一位（如 0x411→0x400 之外的形态），切割总长与残留 prev_size 的差值需重新配平。

## 检测与防御

- **检测（审计）**：`read`/`memcpy` 后 `buf[len]=0` 的写入点、请求 size 与 chunk 容量恰好差 1 的分配模式；free 大块后紧接着 edit 前一块的调用序列。
- **检测（运行时）**：heap 中出现“unsorted 大块内部还挂着已分配/已释放小块”的链表结构；`prev_size` 与物理前驱实际大小不一致（glibc 2.29+ 会直接 abort 并打印 corrupted size vs. prev_size）。
- **修复**：add/edit 严格按容量截断（`read(fd, buf, size-1)` 并确保 `size` 为含终止符的真实长度），禁止越界 1 字节；升级到 glibc ≥ 2.29 以启用 chunksize/prev_size 一致性检查。
- **加固**：tcache/unsorted 完整性检查、堆隔离（如 Scudo）或开启 `MALLOC_CHECK_`；对频繁 free/edit 混合模式做 fuzz 监测。
