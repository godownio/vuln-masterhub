---
id: binary-pwn-heap-jemalloc-run-header-corruption-malloc-previous-run
title: jemalloc run 头损坏：溢出 run 最后一个 region 改写下一个 run 的 arena_run_t 头 → 之后 malloc 该大小类返回指向前一个 run 的 region
type: scenario
domain: binary
path: binary/pwn/heap
technique: jemalloc-run-header-corruption-malloc-returns-previous-run-region
tags:
- pwn
- heap
- jemalloc
- run-header
- metadata-corruption
- overflow
- malloc-primitive
- firefox
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:02:28+08:00'
  notes: 已对照原文 Run Header Corruption 节核对：溢出 run 最后 region 改下一 run 的 arena_run_t 头→malloc 返回前 run region；run->bin 仅在 dealloc 解引用且只用 reg0_offset 的论述与原文一致；无 PoC 未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-jemalloc-run-header-corruption-malloc-previous-run/
draft: false
kb_aliases:
- jemalloc run 头损坏
- arena_run_t 覆盖
- 溢出最后 region 打下一个 run
- jemalloc malloc 返回前一个 run
- run header corruption
- jemalloc run 元数据覆盖
---

## 一句话结论

当堆溢出发生在某个 run 的**最后一个 region**（后面不再跟其它 region）时，溢出的数据会落到下一个 run 的头部（按页对齐的 `arena_run_t`）：原文的攻击是溢出 run #1 的最后一项并覆盖下一个 run（run #2）的标头，随后一次大小等于 run #2 所服务大小类的 `malloc()` 会返回**指向前一个 run（run #1）内存区域**的指针。

## 原理

- **为什么会打到下一个 run 头**：run 是页的整数倍、按页对齐；堆溢出越过一个 run 的最后 region 后，下一个页对齐地址要么是当前 run 的普通页，要么是下一个 run 的 metadata 头（它服务不同大小的 regions，比当前大小类更大或更小都不影响）。
- **覆盖 run 头之后的效果**：原文：“攻击者溢出 run 的最后一项（例如 run #1）并覆盖下一个 run（例如 run #2）标头。然后，在下一个大小等于 run #2 服务的大小的 malloc() 时，用户将得到一个指向前一个 run 的内存区域的指针（在我们的例子中 run #1）”。
- **原文前提**：为了使攻击起作用，溢出 run 应该服务于属于任何可用 bins 的 regions。
- **为什么不直接把 `run->bin` 指向假 bin**：① 攻击者需要进一步控制目标进程，在内存某处构建伪 bin 头；② 更重要的是，指向 region 的 run 的 `bin` 指针**只在解除分配期间**被解引用，且源码里实际只用到 `run->bin->reg0_offset`（在 `arena_run_reg_dalloc()` 中）——所以改 bin 指针并不那么有用，改 `reg0_offset` 反而可能导致崩溃、中断利用。
- **run 头字段（背景）**：`arena_run_t` 含 `bin`、`regs_minelm`、`nfree`、`regs_mask[]`（0=已用，1=空闲的位掩码，动态大小）；jemalloc 没有 unlink/frontlink 概念。

## 触发条件

- 有堆溢出（或等价的可控越界写），且能把它安排在某个 run 的最后一个 region 之后（溢出范围跨过 run 边界）。
- 溢出后可再次触发一次 `malloc`，大小落在被覆盖 run（run #2）所服务的大小类。
- 该 run 服务的 regions 属于某个可用 bin（原文前提）。

## 利用步骤

1. 确认目标使用 jemalloc（这一时期 Firefox 等）；了解 run 按页对齐、region 连续无内联 metadata（见结构卡）。
2. 制造“溢出点在 run 最后一个 region 末尾”的布局（用堆风水/分配量控制）。
3. 溢出覆盖下一个 run 的 `arena_run_t` 头。
4. 触发一次该大小类的 `malloc()` → 拿到指向前一个 run（run #1）的 region 指针。
5. 利用该错误指针（指向已初始化/已用内存）继续破坏前 run 的数据（原文未展开 Firefox 的具体 payload）。

## PoC

无 PoC（原文 Primitive 节为文字描述，未给代码；案例研究的 JavaScript 堆喷见 [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]）。

## 变体与关联

- [[binary-pwn-heap-jemalloc-architecture-chunk-arena-run-region-bin-internals]]：run/region/bin 结构（前置）。
- [[binary-pwn-heap-jemalloc-adjacent-region-overwrite-heap-feng-shui]]：同 run 内相邻 region 覆盖 + 堆风水。
- [[binary-pwn-heap-jemalloc-chunk-header-corruption-new-arena-overlap]]：溢出落在 chunk 头（arena 边界）时的原语。
- [[binary-pwn-browser-firefox-jemalloc-heap-spray-unescape-array-random-padding-gc]]：Firefox 堆喷与 unmask_jemalloc。
- 变体：直接改 `run->bin` 指向伪 bin 不划算（释放时才解引用、只用 `reg0_offset`）；覆盖 run 头里其它字段（regs 位掩码等）由原文提示可能 crash。

## 检测与防御

- 该原语依赖堆溢出到达 run 边界；缓解思路同相邻 region 覆盖（堆喷随机化、ASLR/DEP 下仍需信息泄漏）。
- 研究/调试：用 GDB 脚本（unmask_jemalloc 的 jeruns/jeregions）查看 run 头与位掩码。
