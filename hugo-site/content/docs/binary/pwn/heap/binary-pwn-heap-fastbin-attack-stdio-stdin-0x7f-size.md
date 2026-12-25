---
id: binary-pwn-heap-fastbin-attack-stdio-stdin-0x7f-size
title: fastbin attack 第三种 0x7f size 来源：std* 结构体（stdin）里 libc 指针的高位字节与相邻 0x0 字段拼出 p64(0x7f)，fd 指向该位置后两次分配即可在 stdin 结构体附近拿到分配
type: scenario
domain: binary
path: binary/pwn/heap
technique: fastbin-attack-stdio-struct-0x7f-fake-size
tags:
- pwn
- heap
- glibc
- fastbin
- fastbin-attack
- stdio
- stdin
- fake-size
- glibc-2.23
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1464
  verified_at: '2026-12-21T09:05:28+08:00'
  notes: 已对照原文「std* 结构体」节与图 02 核对：std* 结构体大量 0 字段与 libc 指针(0x7f…)相邻可拼出 p64(0x7f)、gdb x/28xg stdin 在 _IO_2_1_stdin_+157 处见 0x000000000000007f(图 02 另用 x/4xg 0x7ffff7dd1988-8 复核)、改 0x70 fastbin 块的 fd 到该位置后两次分配、作为「利用 libc 中现有数据」第三种(与 __malloc_hook-0x23、main_arena->fastbinY 并列)均与原文一致；fastbin_index(0x7f)=(0x7f>>4)-2=5 正确。dedup 唯一 duplicate 为卡片自身，related 为 BSS 假块与其它 fastbin 变体，非同链。未在本机复现。
url: /docs/binary/pwn/heap/binary-pwn-heap-fastbin-attack-stdio-stdin-0x7f-size/
draft: false
kb_aliases:
- stdin 结构体 0x7f
- std* 伪造 fastbin size
- _IO_2_1_stdin_ 0x7f
- fastbin attack stdio
- gdb 找 0x7f
---

## 一句话结论

fastbin attack 需要一个地址 `target` 使 `target+8` 处的 qword 能通过 `fastbin_index(chunksize(victim)) == idx`；除了 `__malloc_hook-0x23` 附近现成的 0x7f 之外，`std*`（`_IO_2_1_stdin_`/`_IO_2_1_stdout_` 等 `_IO_FILE_plus`）结构体里也天然存在：结构体内多个字段被置 0，而某些字段是 libc 地址（0x7f……开头），两者相邻时拼出的 qword 恰为 `p64(0x7f)`（原文 gdb 在 `_IO_2_1_stdin_+157` 处找到 0x000000000000007f）。把某 0x70 fastbin 块的 `fd` 改成该位置，分配两次后即可在 stdin 结构体附近拿到分配、改写其字段。

## 原理

- fastbin 取块校验：`if (fastbin_index(chunksize(victim)) != idx) malloc_printerr("malloc(): memory corruption (fast)")`；`fastbin_index(s) = (s >> 4) - 2`（64 位）。请求 malloc(0x60) → nb=0x70 → idx=5；`0x7f >> 4 - 2 = 5` ——一个 qword 值 0x7f 就是合法的 fake chunk size。
- `_IO_FILE_plus`/`_IO_2_1_stdin_` 内存里有 libc 指针（高字节 0x7f…）与大量 0 字段：例如在 `_IO_2_1_stdin_+157` 处（原文 gdb：`x/28xg stdin` 显示 `0x7ffff7dd197d <_IO_2_1_stdin_+157>: 0x000000000000007f`）形成了一个恰好为 0x7f 的 qword；把 fake chunk 的 `size` 字段（base+8）对齐到这里即可过校验，`fd` 则指到该地址——两次分配（一次弹原块、一次返回 fake chunk）后 malloc 返回的指针落在 stdin 结构体内部。
- 由于 stdio 结构体紧邻 vtable 指针/缓冲区指针等关键字段，拿到 stdin 附近分配后可以改写 `_IO_2_1_stdin_` 的 `_IO_buf_base/_IO_buf_end`、flags、乃至 vtable（libc ≤2.23 无 vtable 校验）等，常见后续：借 stdin 溢出/重定向读来覆盖 `__malloc_hook`、或在 libc 2.24+ 走 FSOP。
- 原文把它列为'利用 libc 中现有数据'的第三种（与 `__malloc_hook-0x23`、`main_arena->fastbinY` 数组并列）。

## 触发条件

- 目标 libc 中存在满足 `fastbin_index(0x7f)==idx` 的档位（0x70 fastbin，即 malloc(0x60)）；std* 结构体内有 0x7f 对齐的 qword（不同 libc 版本偏移不同，需 gdb 现场找）。
- 有 fastbin fd 可改写（UAF/堆写）；能按该档位发起至少 2 次 malloc。
- 依赖 `_IO_2_1_stdin_`（或 stdout/stderr）在 libc 中的固定偏移——已知 libc 基址。

## 利用步骤

1. gdb 中 `x/28xg stdin` 之类扫 `_IO_2_1_stdin_`，找形如 `0x000000000000007f` 的 qword（原文在 `_IO_2_1_stdin_+157`）。
2. 把目标 0x70 fastbin 块的 `fd` 改成 `found - 8`（使其 size 字段落在该 0x7f 上）。
3. `malloc(0x60)` 两次：第一次弹原块（fd 生效），第二次返回 fake chunk 用户指针（`found` 附近）。
4. 在返回的分配上改写 stdin 结构体字段（如 `_IO_buf_base`/`_IO_buf_end`/flags 或 vtable），接后续利用（如让下一次 scanf 从可控地址读，覆盖 `__malloc_hook`）。
5. （可选）按 libc 版本选择 FSOP 或 hooks 路线收尾。

## PoC

```text
# 原文 gdb 片段（stdin 结构体里的 0x7f）
pwndbg> x/28xg stdin
0x7ffff7dd1970 <_IO_2_1_stdin_+144>: 0x00007ffff7dd19c0 0x0000000000000000
0x7ffff7dd197d <_IO_2_1_stdin_+157>: 0x000000000000007f   <-- 可作 fake chunk size
0x7ffff7dd1988 <_IO_2_1_stdin_+168>: 0x0000000000000000 0x0000000000000000

# fastbin attack（0x70 fastbin，idx=5）
fastbin_chunk.fd = found_0x7f_addr - 8     # 让 size 字段落在 0x7f 上
p1 = malloc(0x60)                          # 弹原块
p2 = malloc(0x60)                          # 返回 stdin 结构体附近（fake chunk）
edit(p2, ...)                              # 改 stdin 字段 / vtable
```

## 变体与关联

- 另两种'利用 libc 现有数据'的 fastbin size 来源：`__malloc_hook-0x23+8` 的 0x7f（见 [[binary-pwn-heap-fastbin-dup-malloc-hook-double-free-printerr-onegadget]] 等）、`main_arena->fastbinY` 数组相邻空项凑 0x5x（[[binary-pwn-heap-mainarena-fake-fastbin-topchunk-malloc-hook]]）。
- 自己造 size：unsorted bin attack 往 `__free_hook-0x50` 造 0x7f，见 [[binary-pwn-heap-unsorted-bin-attack-freehook-0x50-fake-size-fastbin]]。
- 相关 stdin 利用：[[binary-pwn-heap-unsortedbin-attack-stdin-buf-end-scanf-malloc-hook-onegadget]]（`unsorted bin attack` 改 `_IO_2_1_stdin_._IO_buf_end` 后 scanf 覆盖 `__malloc_hook`）。
- 边界：`0x7f` 的具体偏移随 libc 版本与结构体布局变化，需按题目 libc 用 gdb/hexdump 定位；若 libc 已带 vtable 校验，改 stdin vtable 会被拦截，需换 `_IO_str_jumps` 等段内表。

## 检测与防御

- 检测：fastbin 链表中出现指向 libc 数据段（`_IO_2_1_stdin_` 附近）的 fd；`malloc(): memory corruption (fast)` 报错；stdin 结构体关键字段靠近 libc 边界被改写。
- 防御：升级 glibc（2.26+ tcache 改动分配路径；vtable 校验 2.24+；后续版本加 fastbin 一致性检查）；消除 UAF/任意写；`full RELRO` + ASLR；对 stdio 结构体做只读或完整性校验的加固思路。
